/**
 * Behaviour that only a real Postgres shows: refused text, index use, upserts, locks and the
 * auto-block SQL. Runs when FALSEDOOR_DB_TESTS=1 and DATABASE_URL names a disposable
 * database (CI does this); skipped otherwise, because it migrates and writes to it.
 */
process.env.LOG_LEVEL = 'silent';

import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { after, before, describe, it } from 'node:test';

const enabled = process.env.FALSEDOOR_DB_TESTS === '1';

describe('against a real Postgres', { skip: !enabled }, () => {
  type Mods = Awaited<ReturnType<typeof load>>;
  let m: Mods;
  let projectId = '';
  const load = async () => ({
    ...(await import('../src/db/client.ts')),
    ...(await import('../src/db/migrate.ts')),
    ...(await import('../src/modules/ingest.ts')),
    ...(await import('../src/worker/process-events.ts')),
    ...(await import('../src/worker/auto-block.ts')),
    ...(await import('../src/worker/maintenance.ts')),
    ...(await import('../src/worker/index.ts')),
    queue: await import('../src/jobs/queue.ts'),
  });

  const project = async () => {
    const [o] = await m.sql`insert into organizations (name, slug)
      values ('t', ${`t-${randomUUID()}`}) returning id`;
    const [p] = await m.sql`insert into projects (org_id, name, slug, password_salt)
      values (${o!.id}, 'p', ${`p-${randomUUID()}`}, ${randomBytes(16)}) returning id`;
    return String(p!.id);
  };
  const event = (over: Record<string, unknown> = {}) => ({
    id: randomUUID().replaceAll('-', ''),
    schema_version: 1,
    timestamp: new Date().toISOString(),
    sensor: 'web',
    is_decoy: true,
    src_ip: '45.155.205.10',
    dst_service: 'http:/.env',
    event_type: 'http.request',
    ...over,
  });

  before(async () => {
    m = await load();
    await m.runMigrations();
    projectId = await project();
  });
  after(async () => {
    await m?.queue.stopBoss();
    await m?.sql.end();
  });

  it('stores an event holding NUL bytes and lone surrogates instead of refusing the batch', async () => {
    const r = await m.ingestEvents({
      projectId,
      rawEvents: [
        event({ url: '/a\u0000b', session_id: 's\u0000', raw: { 'k\u0000': ['\ud800x'] } }),
        event({ url: '/fine' }),
      ],
    });
    assert.equal(r.accepted, 2);
    const [row] = await m.sql`select fields->>'url' as url, session_id, raw from events
      where project_id = ${projectId} and session_id is not null`;
    assert.equal(row!.url, '/a\uFFFDb');
    assert.equal(row!.session_id, 's\uFFFD');
    assert.deepEqual(row!.raw, { 'k\uFFFD': ['\uFFFDx'] });
  });

  it('answers 422, not a retryable 503, when Postgres refuses the data', async () => {
    await assert.rejects(
      m.ingestEvents({ projectId, rawEvents: [event({ timestamp: '0000-01-01T00:00:00Z' })] }),
      { status: 422 },
    );
  });

  it('has an index on every column that references a parent of events', async () => {
    const rows = await m.sql`select indexdef from pg_indexes where tablename = 'events'`;
    for (const c of ['attacker_id', 'decoy_id', 'sensor_id'])
      assert.ok(
        rows.some((r) => String(r.indexdef).endsWith(`(${c})`)),
        c,
      );
  });

  it('keeps honeytokens with the same id apart per project', async () => {
    const other = await project();
    for (const p of [projectId, other])
      await m.sql`insert into honeytokens (id, project_id, kind, value_sha256)
        values ('api-key-1', ${p}, 'api_key', ${randomBytes(32)})`;
    const [n] = await m.sql`select count(*)::int as n from honeytokens
      where id = 'api-key-1' and project_id in ${m.sql([projectId, other])}`;
    assert.equal(n!.n, 2);
  });

  describe('auto-block', () => {
    let pid = '';
    let incidentId = '';
    const ip = '45.155.205.77';
    const addEvent = (at: Date) => m.sql`insert into events
      (project_id, event_uid, event_type, src_ip, occurred_at, received_at, incident_id, processed_at)
      values (${pid}, ${randomUUID()}, 'http.request', ${ip}, ${at.toISOString()}, ${at.toISOString()}, ${incidentId}, now())`;
    /** Move the live block's expiry into the past, then run the real expiry job. */
    const expire = async () => {
      await m.sql`update blocklist_entries set expires_at = now() - interval '1 minute'
        where project_id = ${pid} and removed_at is null`;
      await m.blocklistExpiry();
    };
    const run = async () => {
      const d = await m.autoBlockIncident(incidentId);
      return d?.action === 'skip' ? d.reason : d?.action;
    };

    before(async () => {
      pid = await project();
      await m.sql`insert into response_policies (project_id, enabled, mode) values (${pid}, true, 'enforce')`;
      const [a] = await m.sql`insert into attackers (project_id, entity_key, ip)
        values (${pid}, ${`ip:${ip}`}, ${ip}) returning id`;
      const [i] =
        await m.sql`insert into incidents (project_id, number, attacker_id, severity, label)
        values (${pid}, 1, ${a!.id}, 'critical', 'targeted') returning id`;
      incidentId = String(i!.id);
      await addEvent(new Date(Date.now() - 3_600_000));
    });

    it('blocks once, then blocks again only if the attacker returns after the expiry', async () => {
      assert.equal(await run(), 'block');
      assert.equal(await run(), 'already_blocked');
      await expire();
      assert.equal(await run(), 'already_acted', 'quiet since the expiry');
      await addEvent(new Date());
      assert.equal(await run(), 'block');
    });

    it('never fights a person who removed the block, however long ago', async () => {
      await m.sql`update blocklist_entries
        set removed_at = now() - interval '40 days', removed_by = ${randomUUID()}
        where project_id = ${pid} and removed_at is null`;
      await addEvent(new Date());
      assert.equal(await run(), 'already_acted');
    });

    it('acts after a switch from monitor to enforce', async () => {
      await m.sql`delete from blocklist_entries where project_id = ${pid}`;
      await m.sql`update response_policies set mode = 'monitor', updated_at = now() where project_id = ${pid}`;
      assert.equal(await run(), 'would_block');
      assert.equal(await run(), 'already_acted');
      await m.sql`update response_policies set mode = 'enforce', updated_at = now() where project_id = ${pid}`;
      assert.equal(await run(), 'block');
    });
  });

  it('counts an attack once when overlapping jobs race for the same events', async () => {
    const pid = await project();
    const ids: string[] = [];
    for (let b = 0; b < 4; b++)
      ids.push(
        ...(
          await m.ingestEvents({
            projectId: pid,
            rawEvents: Array.from({ length: 5 }, (_, i) =>
              event({
                event_type: 'auth.attempt',
                username: 'root',
                command: `cat /etc/passwd ${b}${i}`,
                sensor: 'ssh',
                dst_service: 'ssh:22',
              }),
            ),
          })
        ).eventIds,
      );
    await Promise.all([
      m.processEvents({ projectId: pid, eventIds: ids.slice(0, 10) }),
      m.processEvents({ projectId: pid, eventIds: ids }),
      m.processEvents({ projectId: pid, eventIds: ids.slice(5) }),
    ]);
    const incidents = await m.sql`select event_count from incidents where project_id = ${pid}`;
    const [left] = await m.sql`select count(*)::int as n from events
      where project_id = ${pid} and processed_at is null`;
    assert.equal(left!.n, 0);
    assert.ok(incidents.length <= 1);
    if (incidents[0]) assert.equal(incidents[0].event_count, 20);
  });

  it('drains a queue of alerts in seconds and coalesces repeats for one incident', async () => {
    const quiet = { info() {}, warn() {}, error() {} };
    const boss = await m.queue.startBoss(quiet);
    assert.ok(boss);
    const { QUEUES, enqueueNotifyIncident } = m.queue;
    await boss.purgeQueue(QUEUES.notifyIncident);
    const same = randomUUID();
    for (let i = 0; i < 30; i++) await enqueueNotifyIncident(same, 0);
    assert.ok((await boss.getQueueSize(QUEUES.notifyIncident)) <= 4);
    for (let i = 0; i < 100; i++) await enqueueNotifyIncident(randomUUID(), 0);
    const t0 = Date.now();
    await m.startWorker(quiet as never);
    while ((await boss.getQueueSize(QUEUES.notifyIncident, { before: 'completed' })) > 0) {
      assert.ok(Date.now() - t0 < 20_000, 'queue did not drain');
      await new Promise((r) => setTimeout(r, 200));
    }
    m.stopWorker();
  });
});
