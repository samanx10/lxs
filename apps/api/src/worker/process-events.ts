import type { DecoyEvent, Detection } from '@falsedoor/schema';
import { and, asc, desc, sql as dsql, eq, inArray, isNull, notInArray } from 'drizzle-orm';
import { db, type Tx } from '../db/client.js';
import { aiSummaries, attackers, detections, events, incidents, projects } from '../db/schema.js';
import {
  enqueueAssessIncident,
  enqueueAutoBlock,
  enqueueNarrate,
  enqueueNotifyIncident,
  type ProcessEventsJob,
} from '../jobs/queue.js';
import { sha256hex } from '../lib/crypto.js';
import { baseTokenId } from '../lib/honeytoken-attribution.js';
import { STREAM_CHANNEL, streamPayload } from '../lib/notify.js';
import { compactIncident, type IncidentRow, incidentSummaryCols } from '../lib/serialize.js';
import { detectionLatency } from '../plugins/metrics.js';
import {
  type ChainResult,
  commonCredentials,
  type DetectionContext,
  detectionThresholds,
  loadDetection,
} from './detection.js';
import { buildTemplateSummary } from './narrative.js';
import { llmConfig } from './narrator.js';
import { computeUncovered, needsAssessment } from './uncovered.js';

const INACTIVITY_MS = 24 * 3600 * 1000;
const MAX_PER_RUN = 5000;
const CHAIN_LIMIT = 5000;
/** incidents.event_count is a Postgres integer. */
const MAX_EVENT_COUNT = 2_147_483_647;
/** A coalesced (per-source) job drains at most this many MAX_PER_RUN rounds before leaving the rest to the sweep. */
const MAX_ROUNDS = 4;

type EventRow = typeof events.$inferSelect;

/** Rebuild the agent-side flat `DecoyEvent` from a stored row. `id` is the DB uuid so evidence links resolve. */
export function toDecoyEvent(r: EventRow): DecoyEvent {
  const f = (r.fields ?? {}) as Record<string, unknown>;
  const { sensor_kind, decoy_key, ...rest } = f;
  return {
    ...rest,
    id: r.id,
    schema_version: 1,
    timestamp: r.occurredAt.toISOString(),
    sensor: (sensor_kind as DecoyEvent['sensor']) ?? 'sdk',
    decoy_id: (decoy_key as string | undefined) ?? undefined,
    is_decoy: r.isDecoy,
    session_id: r.sessionId ?? undefined,
    src_ip: r.srcIp,
    src_port: r.srcPort ?? undefined,
    dst_service: r.dstService,
    event_type: r.eventType as DecoyEvent['event_type'],
    outcome: (r.outcome as DecoyEvent['outcome']) ?? undefined,
    count: r.count,
    simulated: r.simulated,
  } as DecoyEvent;
}

/* ------------------------------ context ---------------------------------- */

const ctxCache = new Map<string, { at: number; criticalAssets: string[] }>();

async function loadCriticalAssets(tx: Tx, projectId: string): Promise<string[]> {
  const hit = ctxCache.get(projectId);
  if (hit && Date.now() - hit.at < 30_000) return hit.criticalAssets;
  const rows = (await tx.execute(dsql`
    select a->>'name' as name, a->>'pattern' as pattern
    from sensors s,
         jsonb_array_elements(case when jsonb_typeof(s.manifest->'assets') = 'array' then s.manifest->'assets' else '[]'::jsonb end) a
    where s.project_id = ${projectId}::uuid and a->>'criticality' = 'critical'
  `)) as unknown as { name: string | null; pattern: string | null }[];
  const list = [
    ...new Set(rows.flatMap((r) => [r.name, r.pattern]).filter((x): x is string => !!x)),
  ];
  ctxCache.set(projectId, { at: Date.now(), criticalAssets: list });
  return list;
}

/* ------------------------------ main -------------------------------------- */

export async function processEvents(
  job: ProcessEventsJob = {},
): Promise<{ processed: number; groups: number }> {
  // Coalesced per-source jobs (G5) read whatever is pending for that source when they run.
  // A burst larger than one run is drained here rather than waiting for the next sweep.
  if (job.srcIp && job.projectId && !job.eventIds?.length) {
    let processed = 0;
    let groups = 0;
    for (let round = 0; round < MAX_ROUNDS; round++) {
      const r = await processPending(job);
      processed += r.processed;
      groups += r.groups;
      if (r.fetched < MAX_PER_RUN) break;
    }
    return { processed, groups };
  }
  const { processed, groups } = await processPending(job);
  return { processed, groups };
}

async function processPending(
  job: ProcessEventsJob,
): Promise<{ processed: number; groups: number; fetched: number }> {
  const filters = [isNull(events.processedAt)];
  if (job.eventIds?.length) filters.push(inArray(events.id, job.eventIds));
  if (job.projectId) filters.push(eq(events.projectId, job.projectId));
  if (job.srcIp) filters.push(eq(events.srcIp, job.srcIp));

  const pending = await db
    .select({ id: events.id, projectId: events.projectId, srcIp: events.srcIp })
    .from(events)
    .where(and(...filters))
    // Arrival order: a sensor with a wrong clock must not push everyone else's events back.
    .orderBy(asc(events.receivedAt))
    .limit(MAX_PER_RUN);
  // Nothing new since the last scored event for this source: no chain read at all.
  if (pending.length === 0) return { processed: 0, groups: 0, fetched: 0 };

  const groups = new Map<string, { projectId: string; srcIp: string; ids: string[] }>();
  for (const p of pending) {
    const k = `${p.projectId}|ip:${p.srcIp}`;
    const g = groups.get(k) ?? { projectId: p.projectId, srcIp: p.srcIp, ids: [] };
    g.ids.push(p.id);
    groups.set(k, g);
  }

  let processed = 0;
  let firstError: unknown;
  for (const g of groups.values()) {
    try {
      const { count, incidentId, assess, oldestReceivedAt } = await processGroup(
        g.projectId,
        g.srcIp,
        g.ids,
      );
      processed += count;
      // metrics: ingest -> incident written (committed), measured from the oldest event in the batch.
      if (incidentId && oldestReceivedAt)
        detectionLatency.observe((Date.now() - oldestReceivedAt.getTime()) / 1000);
      // After commit, so a slow narrator can never hold up or roll back a verdict.
      // Queue every touched incident even when this API process lacks provider config.
      // In split API/worker deployments the worker may own the LLM credentials.
      if (incidentId) await enqueueNarrate(incidentId);
      if (incidentId) await enqueueNotifyIncident(incidentId);
      if (incidentId) await enqueueAutoBlock(incidentId);
      if (incidentId && assess && llmConfig) await enqueueAssessIncident(incidentId);
    } catch (err) {
      firstError ??= err;
      console.error('[process-events] group failed', g.projectId, g.srcIp, err);
    }
  }
  if (firstError) throw firstError; // let pg-boss retry; processed rows are already committed
  return { processed, groups: groups.size, fetched: pending.length };
}

async function processGroup(
  projectId: string,
  srcIp: string,
  ids: string[],
): Promise<{
  count: number;
  incidentId: string | null;
  assess?: boolean;
  oldestReceivedAt?: Date;
}> {
  const det = await loadDetection();
  const entityKey = `ip:${srcIp}`;

  return db.transaction(async (tx) => {
    // Serialise all work for one source so two batches can never open two incidents.
    await tx.execute(
      dsql`select pg_advisory_xact_lock(hashtextextended(${`${projectId}|${entityKey}`}, 0))`,
    );

    const rows = await tx
      .select()
      .from(events)
      .where(and(inArray(events.id, ids), isNull(events.processedAt)))
      .orderBy(asc(events.occurredAt), asc(events.id));
    if (rows.length === 0) return { count: 0, incidentId: null };
    // Not `ids`: another job may have processed some of those while this one waited for the
    // lock. They belong to the chain now, so only this batch is left out of it.
    const batchIds = rows.map((r) => r.id);

    // Allowlisted sources are stored but never raise incidents.
    const allow = (await tx.execute(
      dsql`select exists(select 1 from projects where id = ${projectId}::uuid and ${srcIp}::inet <<= any(allowlist)) as hit`,
    )) as unknown as { hit: boolean }[];
    if (allow[0]?.hit) {
      await tx
        .update(events)
        .set({ processedAt: dsql`now()`, tags: dsql`array_append(tags, 'allowlisted')` })
        .where(
          inArray(
            events.id,
            rows.map((r) => r.id),
          ),
        );
      return { count: rows.length, incidentId: null };
    }

    const baseCtx: DetectionContext = {
      now: new Date(),
      commonCredentials: commonCredentials(),
      criticalAssets: await loadCriticalAssets(tx, projectId),
      ...detectionThresholds(det, projectId),
    };

    const tagged = rows.map((row) => {
      const ev = toDecoyEvent(row);
      return { row, ev, tag: det.tagEvent(ev, baseCtx) };
    });
    const firstAt = rows[0]!.occurredAt;
    const lastAt = rows[rows.length - 1]!.occurredAt;

    // Do not create an attacker/incident for every source that merely touches a
    // decoy. Keep those events fully searchable and tagged, then promote their
    // retained evidence if that source becomes meaningful within the window.
    const [priorAttacker] = await tx
      .select({ id: attackers.id })
      .from(attackers)
      .where(and(eq(attackers.projectId, projectId), eq(attackers.entityKey, entityKey)))
      .limit(1);
    if (priorAttacker) {
      await tx
        .update(incidents)
        .set({
          status: 'resolved',
          resolvedAt: dsql`now()`,
          resolvedBy: 'system:inactivity',
          updatedAt: dsql`now()`,
        })
        .where(
          and(
            eq(incidents.projectId, projectId),
            eq(incidents.attackerId, priorAttacker.id),
            inArray(incidents.status, ['open', 'acknowledged']),
            dsql`${incidents.lastEventAt} < ${new Date(firstAt.getTime() - INACTIVITY_MS).toISOString()}::timestamptz`,
          ),
        );
    }
    // One active incident per source: a batch extends it until it is closed or goes quiet for
    // INACTIVITY_MS (resolved just above). Locked so an analyst closing it waits for this batch.
    const [current] = priorAttacker
      ? await tx
          .select()
          .from(incidents)
          .where(
            and(
              eq(incidents.projectId, projectId),
              eq(incidents.attackerId, priorAttacker.id),
              inArray(incidents.status, ['open', 'acknowledged']),
            ),
          )
          .orderBy(desc(incidents.lastEventAt), desc(incidents.number))
          .limit(1)
          .for('update')
      : [];

    // The rest of the chain: the active incident's events, or the retained low-signal ones.
    const priorRows = await tx
      .select()
      .from(events)
      .where(
        current
          ? and(eq(events.incidentId, current.id), notInArray(events.id, batchIds))
          : and(
              eq(events.projectId, projectId),
              eq(events.srcIp, srcIp),
              notInArray(events.id, batchIds),
              isNull(events.attackerId),
              isNull(events.incidentId),
              dsql`${events.processedAt} is not null`,
              dsql`${events.occurredAt} >= ${new Date(firstAt.getTime() - INACTIVITY_MS).toISOString()}::timestamptz`,
              dsql`${events.occurredAt} <= ${lastAt.toISOString()}::timestamptz`,
            ),
      )
      .orderBy(dsql`${events.occurredAt} desc`, dsql`${events.id} desc`)
      // An active incident can outgrow the limit; leave room so the new batch is always scored.
      .limit(current ? Math.max(0, CHAIN_LIMIT - rows.length) : CHAIN_LIMIT);
    priorRows.reverse();
    const evidenceRows = [...priorRows, ...rows].slice(-CHAIN_LIMIT);
    const evidenceEvents = evidenceRows.map(toDecoyEvent);

    if (!current && !shouldOpenIndividualIncident(det.evaluateChain(evidenceEvents, baseCtx))) {
      const payload = tagged.map((t) => ({
        id: t.row.id,
        tags: [t.tag.category, ...t.tag.ruleHints],
        techs: t.tag.techniques.map((x) => x.id),
        stage: t.tag.stage,
      }));
      await tx.execute(dsql`
          update events e set
            processed_at = now(),
            tags = ARRAY(select jsonb_array_elements_text(t.tags)),
            techniques = ARRAY(select jsonb_array_elements_text(t.techs)),
            stage = t.stage
          from jsonb_to_recordset(${JSON.stringify(payload)}::jsonb) as t(id uuid, tags jsonb, techs jsonb, stage text)
          where e.id = t.id
        `);
      await tx.execute(
        dsql`select pg_notify(${STREAM_CHANNEL}, ${streamPayload(projectId, 'event.new', {
          total: rows.length,
          events: tagged.slice(-50).map((t) => ({
            id: t.row.id,
            event_type: t.row.eventType,
            is_decoy: t.row.isDecoy,
            src_ip: t.row.srcIp,
            dst_service: t.row.dstService,
            decoy_id: t.ev.decoy_id ?? null,
            outcome: t.row.outcome,
            occurred_at: t.row.occurredAt.toISOString(),
            incident_id: null,
            stage: t.tag.stage,
            simulated: t.row.simulated,
          })),
        })})`,
      );
      return { count: rows.length, incidentId: null };
    }

    // Attacker upsert
    const [attacker] = await tx
      .insert(attackers)
      .values({ projectId, entityKey, ip: srcIp, firstSeenAt: firstAt, lastSeenAt: lastAt })
      .onConflictDoUpdate({
        target: [attackers.projectId, attackers.entityKey],
        set: {
          firstSeenAt: dsql`least(${attackers.firstSeenAt}, ${firstAt.toISOString()}::timestamptz)`,
          lastSeenAt: dsql`greatest(${attackers.lastSeenAt}, ${lastAt.toISOString()}::timestamptz)`,
        },
      })
      .returning();
    if (!attacker) throw new Error('attacker upsert failed');

    let incident = current;
    if (!incident) {
      const [seq] = await tx
        .update(projects)
        .set({ incidentSeq: dsql`${projects.incidentSeq} + 1` })
        .where(eq(projects.id, projectId))
        .returning({ n: projects.incidentSeq });
      [incident] = await tx
        .insert(incidents)
        .values({
          projectId,
          number: seq!.n,
          attackerId: attacker.id,
          title: `Activity from ${srcIp}`,
          firstEventAt: firstAt,
          lastEventAt: lastAt,
          openedAt: new Date(),
        })
        .returning();
    }
    if (!incident) throw new Error('incident insert failed');
    const incidentId = incident.id;
    // An AI summary stays up while it is refreshed: dropping back to the template on every
    // batch would flicker during a live attack.
    const hasAiSummary = current?.aiStatus === 'ready';

    // A low-signal source can become significant later. Promote its retained
    // events alongside the triggering batch so the incident timeline and
    // detection evidence cover the complete bounded correlation window.
    if (!current && priorRows.length) {
      await tx
        .update(events)
        .set({ attackerId: attacker.id, incidentId })
        .where(
          inArray(
            events.id,
            priorRows.map((r) => r.id),
          ),
        );
    }

    // Attach events (single statement) with their tags.
    const payload = tagged.map((t) => ({
      id: t.row.id,
      tags: [t.tag.category, ...t.tag.ruleHints],
      techs: t.tag.techniques.map((x) => x.id),
      stage: t.tag.stage,
    }));
    await tx.execute(dsql`
      update events e set
        attacker_id = ${attacker.id}::uuid,
        incident_id = ${incidentId}::uuid,
        processed_at = now(),
        tags = ARRAY(select jsonb_array_elements_text(t.tags)),
        techniques = ARRAY(select jsonb_array_elements_text(t.techs)),
        stage = t.stage
      from jsonb_to_recordset(${JSON.stringify(payload)}::jsonb) as t(id uuid, tags jsonb, techs jsonb, stage text)
      where e.id = t.id
    `);

    // Evaluate the whole chain (pure, deterministic).
    //
    // G5: the incident's events are exactly priorRows + rows, both already in memory;
    // buildIncidentChain puts them in (occurred_at, id) order with the techniques just written.
    const chainRows = buildIncidentChain(priorRows, rows, tagged);
    const stored = current
      ? await tx.select().from(detections).where(eq(detections.incidentId, incidentId))
      : [];
    const existing = stickyDetections(stored, new Set(chainRows.map((r) => r.id)));
    const chainEvents = chainRows.map(toDecoyEvent);
    const verdict = det.evaluateChain(chainEvents, {
      ...baseCtx,
      existingDetections: existing,
    });

    const [projectConfig] = await tx
      .select({ aiEnabled: projects.aiEnabled })
      .from(projects)
      .where(eq(projects.id, projectId))
      .limit(1);
    const uncovered = computeUncovered(
      chainEvents.map((event) => ({ event, tag: det.tagEvent(event, baseCtx) })),
      verdict.detections.flatMap((d) => d.evidence_event_ids),
    );
    const assess =
      !!llmConfig &&
      needsAssessment({
        aiEnabled: projectConfig?.aiEnabled ?? false,
        label: verdict.label,
        uncovered,
        events: chainEvents,
      });

    // Write detections, replacing the previous verdict's.
    if (stored.length) await tx.delete(detections).where(eq(detections.incidentId, incidentId));
    const seen = new Set<string>();
    const detRows = verdict.detections
      .filter((d) => {
        const key = `${d.rule_id}|${d.reason}`;
        if (seen.has(key)) return false;
        seen.add(key);
        return true;
      })
      .map((d) => ({
        incidentId,
        ruleId: d.rule_id,
        points: d.points,
        reason: d.reason,
        techniques: d.techniques,
        stage: d.stage,
        floor: d.floor,
        evidenceEventIds: d.evidence_event_ids.filter((x) => /^[0-9a-f-]{36}$/i.test(x)),
      }));
    if (detRows.length) await tx.insert(detections).values(detRows);

    // Update the incident from the verdict.
    const techIds = new Set<string>(current?.techniques);
    for (const d of verdict.detections) for (const t of d.techniques) techIds.add(t.id);
    for (const r of chainRows) for (const t of r.techniques) techIds.add(t);
    // Added to the stored totals, because the chain in memory is capped at CHAIN_LIMIT.
    const chainFirst = chainRows[0]?.occurredAt ?? firstAt;
    const chainLast = chainRows[chainRows.length - 1]?.occurredAt ?? lastAt;
    const first = current && current.firstEventAt < chainFirst ? current.firstEventAt : chainFirst;
    const last = current && current.lastEventAt > chainLast ? current.lastEventAt : chainLast;
    const eventCount = current
      ? Math.min(MAX_EVENT_COUNT, current.eventCount + rows.reduce((s, r) => s + r.count, 0))
      : chainRows.reduce((s, r) => s + r.count, 0);
    const title = makeTitle(srcIp, verdict);
    await tx
      .update(incidents)
      .set({
        score: verdict.score,
        severity: verdict.severity,
        label: verdict.label,
        floor: verdict.floor ?? null,
        stages: verdict.stagesReached,
        techniques: [...techIds],
        realAssetReached: verdict.realAssetReached,
        honeytokenUsed: verdict.honeytokenUsed,
        title,
        eventCount,
        firstEventAt: first,
        lastEventAt: last,
        aiStatus: assess
          ? 'generating'
          : hasAiSummary
            ? 'ready'
            : llmConfig
              ? 'pending'
              : 'fallback',
        updatedAt: dsql`now()`,
      })
      .where(eq(incidents.id, incidentId));

    if (!hasAiSummary) await upsertFallbackSummary(tx, incidentId, srcIp, verdict, eventCount);

    // Attacker rollup.
    const cadence = verdict.detections.some((d) => d.rule_id === 'R13')
      ? 'human'
      : eventCount >= 5
        ? 'bot'
        : 'unknown';
    await tx.execute(dsql`
      update attackers a set
        event_count = s.n,
        session_count = s.sessions,
        decoys_touched = s.kinds,
        first_seen_at = least(a.first_seen_at, s.first_at),
        last_seen_at = greatest(a.last_seen_at, s.last_at),
        label = ${verdict.label},
        cadence = ${cadence},
        fingerprints = s.fp
      from (
        select coalesce(sum(count), 0)::int as n,
               count(distinct session_id)::int as sessions,
               coalesce(array_agg(distinct fields->>'sensor_kind') filter (where is_decoy and fields->>'sensor_kind' is not null), '{}'::text[]) as kinds,
               min(occurred_at) as first_at, max(occurred_at) as last_at,
               jsonb_build_object(
                 'user_agents', coalesce((select jsonb_agg(x) from (select distinct fields->>'user_agent' as x from events where attacker_id = ${attacker.id}::uuid and fields->>'user_agent' is not null limit 5) q), '[]'::jsonb),
                 'client_banners', coalesce((select jsonb_agg(x) from (select distinct fields->>'client_banner' as x from events where attacker_id = ${attacker.id}::uuid and fields->>'client_banner' is not null limit 5) q), '[]'::jsonb)
               ) as fp
        from events where attacker_id = ${attacker.id}::uuid
      ) s
      where a.id = ${attacker.id}::uuid
    `);

    // Honeytoken first use.
    const tokenIds = [
      ...new Set(
        rows
          .filter((r) => r.eventType === 'honeytoken.use')
          .map((r) => (r.fields as { honeytoken_id?: string }).honeytoken_id)
          .filter((x): x is string => !!x)
          // A per-visitor token (<base id>.<tag>) counts as a use of its registered base token.
          .map(baseTokenId),
      ),
    ];
    if (tokenIds.length) {
      await tx.execute(
        dsql`update honeytokens set first_used_at = now() where project_id = ${projectId}::uuid and first_used_at is null and id in (select jsonb_array_elements_text(${JSON.stringify(tokenIds)}::jsonb))`,
      );
    }

    // Stream: NOTIFY is transactional, listeners only hear it if this commits.
    const [row] = (await tx
      .select(incidentSummaryCols)
      .from(incidents)
      .innerJoin(attackers, eq(attackers.id, incidents.attackerId))
      .where(eq(incidents.id, incidentId))) as IncidentRow[];
    const notify = (type: Parameters<typeof streamPayload>[1], data: unknown) =>
      tx.execute(
        dsql`select pg_notify(${STREAM_CHANNEL}, ${streamPayload(projectId, type, data)})`,
      );
    if (row) await notify(current ? 'incident.updated' : 'incident.new', compactIncident(row));
    await notify('event.new', {
      total: rows.length,
      events: tagged.slice(-50).map((t) => ({
        id: t.row.id,
        event_type: t.row.eventType,
        is_decoy: t.row.isDecoy,
        src_ip: t.row.srcIp,
        dst_service: t.row.dstService,
        decoy_id: t.ev.decoy_id ?? null,
        outcome: t.row.outcome,
        occurred_at: t.row.occurredAt.toISOString(),
        incident_id: incidentId,
        stage: t.tag.stage,
        simulated: t.row.simulated,
      })),
    });
    await notify('incident.ai', {
      id: incidentId,
      status: assess ? 'generating' : hasAiSummary ? 'ready' : 'fallback',
    });

    return {
      count: rows.length,
      incidentId,
      assess,
      oldestReceivedAt: rows.reduce(
        (m, r) => (r.receivedAt < m ? r.receivedAt : m),
        rows[0]!.receivedAt,
      ),
    };
  });
}

/**
 * The rows `select * from events where incident_id = $id order by occurred_at, id limit
 * CHAIN_LIMIT` would return right after the attach statements: prior rows as stored,
 * plus this batch with the techniques the attach UPDATE just wrote. Every event row is written
 * from a JS Date (millisecond precision), so ordering by (getTime, id) matches Postgres
 * ordering by (timestamptz, uuid); uuid order equals lowercase-hex string order.
 */
export function buildIncidentChain(
  priorRows: EventRow[],
  rows: EventRow[],
  tagged: { row: EventRow; tag: { techniques: { id: string }[] } }[],
): EventRow[] {
  const techs = new Map(tagged.map((t) => [t.row.id, t.tag.techniques.map((x) => x.id)]));
  const batch = rows.map((r) => ({ ...r, techniques: techs.get(r.id) ?? r.techniques }));
  return [...priorRows, ...batch]
    .sort(
      (a, b) =>
        a.occurredAt.getTime() - b.occurredAt.getTime() || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0),
    )
    .slice(0, CHAIN_LIMIT);
}

/**
 * Stored detections the engine can no longer recompute, because some of their evidence is
 * outside the chain in memory (past CHAIN_LIMIT, or purged). Those stay, so a score never drops
 * as an incident grows; everything else is re-derived with up-to-date counts and evidence.
 */
export function stickyDetections(
  stored: (typeof detections.$inferSelect)[],
  chainIds: Set<string>,
): Detection[] {
  return stored
    .filter((d) => d.evidenceEventIds.some((id) => !chainIds.has(id)))
    .map((d) => ({
      rule_id: d.ruleId,
      points: d.points,
      reason: d.reason,
      techniques: d.techniques as Detection['techniques'],
      stage: d.stage as Detection['stage'],
      floor: d.floor as Detection['floor'],
      evidence_event_ids: d.evidenceEventIds,
    }));
}

/**
 * Noise-only decoy touches remain events, not incidents. Strong outcomes,
 * medium-or-higher scoring, and substantive detector rules still get an
 * incident for that source. R01 alone is the generic decoy-touch signal.
 */
export function shouldOpenIndividualIncident(verdict: ChainResult): boolean {
  return (
    verdict.realAssetReached ||
    verdict.honeytokenUsed ||
    verdict.floor !== null ||
    verdict.score >= 25 ||
    verdict.label === 'targeted' ||
    verdict.detections.some((d) => d.rule_id !== 'R01' && d.points >= 10)
  );
}

function makeTitle(ip: string, v: ChainResult): string {
  const label =
    v.label === 'targeted'
      ? 'Targeted'
      : v.label === 'opportunistic'
        ? 'Opportunistic'
        : 'Noise-level';
  if (v.honeytokenUsed) return `${label} source ${ip} used a honeytoken`;
  if (v.realAssetReached) return `${label} source ${ip} reached a real asset`;
  const last = v.stagesReached[v.stagesReached.length - 1];
  return last
    ? `${label} activity from ${ip}: ${last.replace('_', ' ')}`
    : `${label} activity from ${ip}`;
}

/** The instant summary an incident shows until an AI one is ready. The narrator job then replaces it if an LLM answers. */
async function upsertFallbackSummary(
  tx: Tx,
  incidentId: string,
  ip: string,
  v: ChainResult,
  eventCount: number,
): Promise<void> {
  const output = buildTemplateSummary({
    ip,
    severity: v.severity,
    label: v.label,
    stages: v.stagesReached,
    eventCount,
    realAssetReached: v.realAssetReached,
    honeytokenUsed: v.honeytokenUsed,
    detections: v.detections,
  });
  const fingerprint = sha256hex(
    JSON.stringify({
      incidentId,
      rules: v.detections.map((d) => [d.rule_id, d.points, d.reason]),
      s: v.score,
      l: v.label,
      c: eventCount,
    }),
  );
  await tx
    .insert(aiSummaries)
    .values({
      incidentId,
      fingerprint,
      promptVersion: 'fallback-1',
      output,
      isFallback: true,
      provider: 'template',
      model: 'none',
    })
    .onConflictDoNothing();
}
