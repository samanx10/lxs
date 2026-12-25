/** Small pieces behind the launch audit fixes; the database side is in db.test.ts. */
process.env.LOG_LEVEL = 'silent';

import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { after, before, describe, it } from 'node:test';
import { cleanJson, cleanText } from '../src/lib/clean-text.ts';
import { isDataError } from '../src/lib/pg-error.ts';

const { buildWorld, ORIGIN } = await import('./helpers/tenants.ts');
const { runBatch } = await import('../src/worker/index.ts');
const { hub, stillAllowed } = await import('../src/plugins/sse.ts');

describe('cleanText / cleanJson', () => {
  it('replaces only what Postgres refuses', () => {
    assert.equal(cleanText('a\u0000b\ud800c'), 'a\uFFFDb\uFFFDc');
    assert.equal(cleanText('ok 😀 é\n'), 'ok 😀 é\n');
  });
  it('cleans keys, keeps other types and survives absurd nesting', () => {
    assert.deepEqual(cleanJson({ 'a\u0000': [1, null, true, 'x\u0000'] }), {
      'a\uFFFD': [1, null, true, 'x\uFFFD'],
    });
    assert.doesNotThrow(() => cleanJson(JSON.parse('['.repeat(50_000) + ']'.repeat(50_000))));
  });
});

it('isDataError sees through the drizzle wrapper and ignores outages', () => {
  assert.equal(isDataError({ message: 'x', cause: { code: '22P05' } }), true);
  assert.equal(isDataError({ code: '08006' }), false);
  assert.equal(isDataError({ code: 'ECONNREFUSED' }), false);
});

describe('runBatch', () => {
  it('runs side by side, once per payload, and fails only the broken jobs', async () => {
    let running = 0;
    let peak = 0;
    const ran: string[] = [];
    const failed: string[] = [];
    const jobs = ['a', 'b', 'bad', 'a', 'bad'].map((k, i) => ({ id: `${i}`, data: { k } }));
    await runBatch(
      jobs,
      async ({ k }) => {
        ran.push(k);
        peak = Math.max(peak, ++running);
        await new Promise((r) => setTimeout(r, 10));
        running--;
        if (k === 'bad') throw new Error('boom');
      },
      async (id) => failed.push(id),
    );
    assert.deepEqual(ran, ['a', 'b', 'bad']);
    assert.equal(peak, 3);
    assert.deepEqual(failed, ['2', '4']);
  });
});

describe('with two tenants', () => {
  let w: Awaited<ReturnType<typeof buildWorld>>;
  before(async () => {
    w = await buildWorld();
  });
  after(async () => {
    await w.close();
  });

  const as = (user: string, method: 'POST' | 'PATCH', url: string, payload: object) =>
    w.app.inject({
      method,
      url,
      headers: { origin: ORIGIN, cookie: w.cookie(user) },
      payload,
    });

  it('counts streams per user and forgets them on remove', () => {
    const res = { destroyed: false, writableEnded: false, write: () => true } as never;
    hub.add('p', res, undefined, 'u1');
    assert.equal(hub.countForUser('u1'), 1);
    hub.remove('p', res);
    assert.equal(hub.countForUser('u1'), 0);
  });

  it('ends a stream when access is gone', async () => {
    const req = { method: 'GET', headers: {}, cookies: {} } as never;
    assert.equal(await stillAllowed(req, w.a.project), false);
  });

  it('refuses to reopen an incident while another is active for the source', async () => {
    const rows = w.fake.table('incidents');
    const active = rows.find((r) => r.id === w.a.incident)!;
    active.status = 'open';
    const old = { ...active, id: randomUUID(), number: 99, status: 'resolved' };
    rows.push(old);
    const patch = (id: string, status: string) =>
      as(w.a.owner, 'PATCH', `/v1/incidents/${id}`, { status });
    assert.equal((await patch(old.id as string, 'open')).statusCode, 409);
    active.status = 'resolved';
    // The row is what matters here: publishing the change needs a live database.
    await patch(old.id as string, 'open');
    assert.equal(old.status, 'open');
  });

  it('caps the notification channels of a project', async () => {
    const url = `/v1/projects/${w.a.project}/notification-channels`;
    const add = () =>
      as(w.a.owner, 'POST', url, {
        type: 'slack',
        name: 'c',
        url: 'https://hooks.slack.com/services/T000/B000/XXXX',
      });
    let last = 0;
    for (let i = 0; i < 12; i++) last = (await add()).statusCode;
    assert.equal(last, 409);
    const n = w.fake.table('notification_channels').filter((c) => c.project_id === w.a.project);
    assert.equal(n.length, 10);
  });
});
