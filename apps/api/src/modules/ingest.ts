import { promisify } from 'node:util';
import { gunzip } from 'node:zlib';
import { DecoyEvent } from '@falsedoor/schema';
import { and, desc, sql as dsql, eq, inArray } from 'drizzle-orm';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import { z } from 'zod';
import { db } from '../db/client.js';
import { decoys, events, sensors } from '../db/schema.js';
import { env } from '../env.js';
import { enqueueProcessSources } from '../jobs/queue.js';
import { cleanJson } from '../lib/clean-text.js';
import { HttpError, invalid } from '../lib/errors.js';
import {
  loadAttributions,
  markMintsUsed,
  splitMintEvents,
  storeMints,
  usedMintIds,
} from '../lib/honeytoken-attribution.js';
import { parse } from '../lib/parse.js';
import { isDataError } from '../lib/pg-error.js';
import { requireIngestKey } from '../plugins/bearer-key.js';
import * as metrics from '../plugins/metrics.js';
import { ingestRateLimit, releaseIngestQuota, reserveIngestQuota } from '../plugins/rate-limit.js';

const gunzipAsync = promisify(gunzip);

/**
 * Ceilings for compressed ingest bodies.
 *
 * gzip runs around 675:1 on repetitive JSON, so what a request costs is the
 * decompressed size, not the body limit: at the old 8x the default 2 MB body
 * could expand to 16 MB, with nothing bounding how many did so at once. 4x is
 * still far more than a legitimate batch needs — the envelope caps a batch at
 * 500 events and DecoyEvent caps each field — and the gate bounds how much
 * decompression can be in flight at any moment.
 *
 * `gunzipGate` is exported so the limit can be exercised in tests without
 * racing real requests against each other.
 */
const MAX_DECOMPRESSED_RATIO = 4;
export const gunzipGate = { inFlight: 0, max: 4 };

const Envelope = z.object({
  sensor_id: z.string().max(128).optional(),
  sent_at: z.string().optional(),
  events: z.array(z.unknown()).min(1).max(500),
});

export interface IngestResult {
  accepted: number;
  duplicates: number;
  rejected: { index: number; id?: string; error: string }[];
  eventIds: string[];
}

/** Resolve client-supplied sensor identity only when the authenticated key owns it. */
export async function resolveIngestSensor(opts: {
  projectId: string;
  apiKeyId?: string | null;
  sensorId?: string | null;
}): Promise<string | null> {
  if (opts.sensorId != null) {
    if (!UUID_RE.test(opts.sensorId))
      throw new HttpError(404, 'sensor_not_found', 'Unknown sensor_id for this key');
    const [sensor] = await db
      .select({ id: sensors.id, projectId: sensors.projectId, apiKeyId: sensors.apiKeyId })
      .from(sensors)
      .where(eq(sensors.id, opts.sensorId))
      .limit(1);
    if (!sensor || !ingestSensorOwnedBy(sensor, opts.projectId, opts.apiKeyId))
      throw new HttpError(404, 'sensor_not_found', 'Unknown sensor_id for this key');
    return sensor.id;
  }
  if (!opts.apiKeyId) return null;
  const [sensor] = await db
    .select({ id: sensors.id })
    .from(sensors)
    .where(and(eq(sensors.projectId, opts.projectId), eq(sensors.apiKeyId, opts.apiKeyId)))
    .orderBy(desc(sensors.lastSeenAt))
    .limit(1);
  return sensor?.id ?? null;
}

export function ingestSensorOwnedBy(
  sensor: { projectId: string; apiKeyId: string | null },
  projectId: string,
  apiKeyId?: string | null,
): boolean {
  return sensor.projectId === projectId && (apiKeyId == null || sensor.apiKeyId === apiKeyId);
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function ingestRetryAfterHeader(seconds: number): string {
  return String(Math.max(1, Math.ceil(seconds)));
}

/** Validate, de-duplicate on (project_id, event_uid), store and enqueue. Shared by /v1/ingest and demo replay. */
export async function ingestEvents(opts: {
  projectId: string;
  apiKeyId?: string | null;
  sensorId?: string | null;
  rawEvents: unknown[];
}): Promise<IngestResult> {
  const valid: DecoyEvent[] = [];
  const rejected: IngestResult['rejected'] = [];
  opts.rawEvents.forEach((sent, index) => {
    const raw = cleanJson(sent);
    const r = DecoyEvent.safeParse(raw);
    if (r.success) valid.push(r.data);
    else
      rejected.push({
        index,
        id:
          typeof (raw as { id?: unknown })?.id === 'string'
            ? (raw as { id: string }).id
            : undefined,
        error: r.error.issues[0]
          ? `${r.error.issues[0].path.join('.')}: ${r.error.issues[0].message}`
          : 'invalid event',
      });
  });
  if (valid.length === 0) {
    throw invalid('No valid events in batch', rejected.slice(0, 20));
  }

  const sensorId = await resolveIngestSensor(opts);

  // Per-visitor honeytoken mints go to honeytoken_mints, never into the event stream.
  const split = splitMintEvents(valid);
  const mints = split.mints;
  const streamEvents = split.events;
  const mintedUses = usedMintIds(streamEvents);

  const keys = [...new Set(streamEvents.map((e) => e.decoy_id).filter((k): k is string => !!k))];
  const decoyMap = new Map<string, string>();
  if (keys.length) {
    const rows = await db
      .select({ id: decoys.id, key: decoys.decoyKey, sensorId: decoys.sensorId })
      .from(decoys)
      .where(and(eq(decoys.projectId, opts.projectId), inArray(decoys.decoyKey, keys)));
    for (const r of rows)
      if (!decoyMap.has(r.key) || r.sensorId === sensorId) decoyMap.set(r.key, r.id);
  }

  const rows = streamEvents.map((e) => {
    const fields: Record<string, unknown> = {
      sensor_kind: e.sensor,
      decoy_key: e.decoy_id,
      username: e.username,
      password_clear: e.password_clear,
      password_masked: e.password_masked,
      password_sha256: e.password_sha256,
      command: e.command,
      method: e.method,
      url: e.url,
      status_code: e.status_code,
      user_agent: e.user_agent,
      payload: e.payload,
      file_name: e.file_name,
      file_sha256: e.file_sha256,
      file_size: e.file_size,
      client_banner: e.client_banner,
      asset_name: e.asset_name,
      honeytoken_id: e.honeytoken_id,
    };
    for (const k of Object.keys(fields)) if (fields[k] === undefined) delete fields[k];
    return {
      projectId: opts.projectId,
      sensorId,
      decoyId: e.decoy_id ? (decoyMap.get(e.decoy_id) ?? null) : null,
      eventUid: e.id,
      eventType: e.event_type,
      isDecoy: e.is_decoy,
      srcIp: e.src_ip,
      srcPort: e.src_port ?? null,
      sessionId: e.session_id ?? null,
      dstService: e.dst_service,
      outcome: e.outcome ?? null,
      occurredAt: new Date(e.timestamp),
      fields,
      raw: e.raw ?? null,
      count: e.count,
      simulated: e.simulated,
    };
  });

  // De-dup inside the batch too (same id twice in one request).
  const seen = new Set<string>();
  const unique = rows.filter((r) => {
    if (seen.has(r.eventUid)) return false;
    seen.add(r.eventUid);
    return true;
  });

  const eventIds: string[] = [];
  const inserted: { id: string; srcIp: string }[] = [];
  let mintsStored = 0;
  try {
    await db.transaction(async (tx) => {
      if (mints.length) mintsStored = await storeMints(tx, opts.projectId, mints);
      // A used per-visitor token: attach who it was minted for (evidence only; scores unchanged).
      if (mintedUses.length) {
        const found = await loadAttributions(tx, opts.projectId, mintedUses);
        for (const r of unique) {
          const id = r.fields.honeytoken_id as string | undefined;
          const a = r.eventType === 'honeytoken.use' && id ? found.get(id) : undefined;
          if (a) r.fields.honeytoken_attribution = a;
        }
      }
      const usedNow: Array<{ mintId: string; srcIp: string; at: Date }> = [];
      for (let i = 0; i < unique.length; i += 200) {
        const chunk = unique.slice(i, i + 200);
        if (chunk.length === 0) continue;
        const rowsOut = await tx
          .insert(events)
          .values(chunk)
          .onConflictDoNothing({ target: [events.projectId, events.eventUid] })
          .returning({ id: events.id, srcIp: events.srcIp, eventUid: events.eventUid });
        for (const r of rowsOut) {
          eventIds.push(r.id);
          inserted.push({ id: r.id, srcIp: r.srcIp });
        }
        if (mintedUses.length) {
          const fresh = new Set(rowsOut.map((r) => r.eventUid));
          for (const r of chunk) {
            const a = r.fields.honeytoken_attribution as { mint_id: string } | undefined;
            if (a && fresh.has(r.eventUid))
              usedNow.push({ mintId: a.mint_id, srcIp: r.srcIp, at: r.occurredAt });
          }
        }
      }
      if (usedNow.length) await markMintsUsed(tx, opts.projectId, usedNow);
    });
  } catch (err) {
    // Refused data must not be a 503: the agent would resend the same batch forever and the
    // sensor would go silent. On a 422 it splits the batch and drops only the bad event.
    if (isDataError(err)) throw invalid('The batch holds a value that cannot be stored');
    throw new HttpError(503, 'unavailable', 'Storage unavailable; keep buffering and retry');
  }

  if (keys.length) {
    await db
      .update(decoys)
      .set({ lastEventAt: dsql`now()`, status: 'online' })
      .where(and(eq(decoys.projectId, opts.projectId), inArray(decoys.decoyKey, keys)))
      .catch(() => {});
  }
  // G5: coalesced per (project, source); see enqueueProcessSources.
  if (inserted.length) await enqueueProcessSources(opts.projectId, inserted);

  return {
    accepted: eventIds.length + mintsStored,
    duplicates: valid.length - eventIds.length - mintsStored,
    rejected,
    eventIds,
  };
}

/** JSON parser that also understands `Content-Encoding: gzip`. Must be registered on the ROOT instance. */
export function registerJsonParser(app: FastifyInstance): void {
  app.addContentTypeParser(
    'application/json',
    { parseAs: 'buffer', bodyLimit: env.MAX_BODY_BYTES },
    async (req: FastifyRequest, body: Buffer) => {
      let buf = body;
      const enc = req.headers['content-encoding'];
      if (enc === 'gzip') {
        const maxOutputLength = env.MAX_BODY_BYTES * MAX_DECOMPRESSED_RATIO;
        // 429, not 503: shedding load is a throttle, not a failure. The agent
        // treats both the same (keep the batch, back off with jitter — ship.ts),
        // but the error handler logs >= 500 at error level with a stack, so a
        // burst of 503s floods the API log with alarming traces mid-demo.
        if (gunzipGate.inFlight >= gunzipGate.max)
          throw new HttpError(
            429,
            'too_many_inflight',
            'Too many compressed batches in flight; keep buffering and retry',
          );
        gunzipGate.inFlight += 1;
        try {
          buf = await gunzipAsync(body, { maxOutputLength });
        } catch (err) {
          // A body that expands past the ceiling is a size problem, not a
          // malformed one; reporting it as "Invalid gzip body" sent agents
          // looking for a corruption bug that was not there.
          if ((err as { code?: string }).code === 'ERR_BUFFER_TOO_LARGE')
            throw new HttpError(
              413,
              'payload_too_large',
              `Decompressed body exceeds ${maxOutputLength} bytes; send smaller batches`,
            );
          throw new HttpError(400, 'bad_encoding', 'Invalid gzip body');
        } finally {
          gunzipGate.inFlight -= 1;
        }
      }
      if (buf.length === 0) return {};
      try {
        return JSON.parse(buf.toString('utf8'));
      } catch {
        throw new HttpError(400, 'invalid_json', 'Body is not valid JSON');
      }
    },
  );
}

export async function ingestRoutes(app: FastifyInstance): Promise<void> {
  app.post(
    '/v1/ingest',
    { preHandler: requireIngestKey, config: ingestRateLimit, bodyLimit: env.MAX_BODY_BYTES },
    async (req, reply) => {
      const auth = req.ingest!;
      const body = parse(Envelope, req.body);
      const sensorId = await resolveIngestSensor({
        projectId: auth.projectId,
        apiKeyId: auth.keyId,
        sensorId: body.sensor_id,
      });
      const byteCount = Buffer.byteLength(JSON.stringify(body), 'utf8');
      const quota = await reserveIngestQuota({
        projectId: auth.projectId,
        sensorId,
        eventCount: body.events.length,
        byteCount,
      });
      if (!quota.allowed) {
        // metrics
        metrics.ingestRequests.inc({ outcome: 'quota_exceeded' });
        metrics.ingestEvents.inc({ outcome: 'throttled' }, body.events.length);
        metrics.ingestBytes.inc({ outcome: 'quota_exceeded' }, byteCount);
        return reply
          .header('Retry-After', ingestRetryAfterHeader(quota.retryAfter))
          .status(429)
          .send({
            error: {
              code: 'ingest_quota_exceeded',
              message: `Ingest ${quota.scope} event/byte budget exceeded; retry after ${quota.retryAfter} seconds.`,
            },
          });
      }
      let res: IngestResult;
      try {
        res = await ingestEvents({
          projectId: auth.projectId,
          apiKeyId: auth.keyId,
          sensorId,
          rawEvents: body.events,
        });
      } catch (error) {
        // metrics
        metrics.ingestRequests.inc({ outcome: 'error' });
        metrics.ingestBytes.inc({ outcome: 'error' }, byteCount);
        if (error instanceof HttpError && error.status === 503) {
          await releaseIngestQuota({
            projectId: auth.projectId,
            sensorId,
            eventCount: body.events.length,
            byteCount,
          }).catch(() => {});
        }
        throw error;
      }
      // metrics
      metrics.ingestRequests.inc({ outcome: 'accepted' });
      metrics.ingestBytes.inc({ outcome: 'accepted' }, byteCount);
      metrics.ingestEvents.inc({ outcome: 'accepted' }, res.accepted);
      metrics.ingestEvents.inc({ outcome: 'duplicate' }, res.duplicates);
      metrics.ingestEvents.inc({ outcome: 'rejected' }, res.rejected.length);
      return reply
        .status(202)
        .send({ accepted: res.accepted, duplicates: res.duplicates, rejected: res.rejected });
    },
  );
}
