import assert from 'node:assert/strict';
import { type ChildProcess, spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import type { DecoyEvent } from '@falsedoor/schema';
import { agentSocketPath, createLocalApi } from '../src/local-api.js';
import { AuthAggregator, createNormalizer } from '../src/normalize.js';
import { PolicyStore, policyEtag, watchKey } from '../src/policy.js';
import { StateFile } from '../src/state.js';
import { type TailLine, TailManager } from '../src/tail.js';
import { Counters } from '../src/telemetry.js';

const tmp = (p: string): string => fs.mkdtempSync(path.join(os.tmpdir(), p));
const until = async (what: string, cond: () => boolean | Promise<boolean>): Promise<void> => {
  const end = Date.now() + 15_000;
  while (!(await cond())) {
    if (Date.now() > end) assert.fail(`timed out: ${what}`);
    await new Promise((r) => setTimeout(r, 40));
  }
};

function call(
  sock: string,
  method: string,
  url: string,
  body = '',
  headers: Record<string, string> = {},
): Promise<{ status: number; body: string; etag?: string }> {
  return new Promise((resolve, reject) => {
    const r = http.request(
      { socketPath: sock, method, path: url, headers, agent: false },
      (res) => {
        let t = '';
        res.on('data', (c) => (t += c));
        res.on('end', () =>
          resolve({ status: res.statusCode ?? 0, body: t, etag: res.headers.etag }),
        );
      },
    );
    r.on('error', reject);
    r.end(body);
  });
}

/* ------------------------------------------------------------------ signals */

test('one over-long or malformed signal never takes the rest of its batch with it', async () => {
  const runDir = tmp('fd-sig-');
  const events: DecoyEvent[] = [];
  const counters = new Counters();
  const api = createLocalApi({
    runDir,
    policy: new PolicyStore({}),
    counters,
    simulated: false,
    onEvent: (e) => events.push(e),
    onSelftest: async () => true,
  });
  const sock = await api.start();
  try {
    const s = (extra: object) => ({
      kind: 'asset.access',
      ip: '203.0.113.9',
      path: '/x',
      ...extra,
    });
    const r = await call(
      sock,
      'POST',
      '/v1/signals',
      JSON.stringify({
        signals: [
          s({ path: '/api/payments' }),
          s({ path: `/${'a'.repeat(5000)}` }),
          s({ method: 'M'.repeat(400) }),
          s({ kind: 'nonsense' }),
          'junk',
        ],
      }),
    );
    assert.equal(r.status, 202);
    assert.deepEqual(JSON.parse(r.body), { accepted: 3 });
    assert.equal(events[0]?.url, '/api/payments');
    assert.equal(events[1]?.url?.length, 2048);
    assert.equal(events[2]?.method?.length, 16);
    assert.equal(counters.snapshot().sdk_signals_invalid, 2);

    // Too big: a real 413, not a reset (which the SDK would retry forever).
    const big = await call(sock, 'POST', '/v1/signals', 'x'.repeat(3 * 1024 * 1024));
    assert.equal(big.status, 413);
  } finally {
    await api.stop();
  }
});

/* ------------------------------------------------------------------ policy */

test('the ETag follows the content: it differs after a restart and when a block expires', () => {
  let now = 1_000_000;
  const store = (blocklist: Array<{ ip: string; expiresAt: number | null }>) => {
    const s = new PolicyStore({}, undefined, () => now);
    s.update({ version: 1, blocklist, watchlist: [], allowlist: [] });
    return s;
  };
  const before = store([{ ip: '203.0.113.7', expiresAt: null }]);
  const restarted = store([]);
  assert.equal(before.snapshot().revision, restarted.snapshot().revision, 'counters repeat');
  assert.notEqual(policyEtag(before.snapshot()), policyEtag(restarted.snapshot()));

  const expiring = store([{ ip: '203.0.113.7', expiresAt: now + 500 }]);
  const tag = policyEtag(expiring.snapshot());
  assert.equal(policyEtag(expiring.snapshot()), tag);
  now += 1000;
  assert.notEqual(policyEtag(expiring.snapshot()), tag);
});

test('seeing known sources again, in any order, does not change the ETag', () => {
  const s = new PolicyStore({});
  s.addLocalWatch('198.51.100.1');
  s.addLocalWatch('198.51.100.2');
  const tag = policyEtag(s.snapshot());
  s.addLocalWatch('198.51.100.1');
  assert.equal(policyEtag(s.snapshot()), tag);
});

test('the local watch list is bounded and one IPv6 /64 is one entry', () => {
  assert.equal(watchKey('2001:DB8:1:2:3:4:5:6'), '2001:db8:1:2::/64');
  assert.equal(watchKey('2001:db8::1'), '2001:db8:0:0::/64');
  assert.equal(watchKey('::ffff:203.0.113.7'), '203.0.113.7');
  assert.equal(watchKey('fe80::1%eth0'), 'fe80:0:0:0::/64');
  assert.equal(watchKey('64:ff9b::192.0.2.1'), '64:ff9b:0:0::/64');
  assert.equal(watchKey('nope'), null);

  const s = new PolicyStore({}, undefined, undefined, 100);
  for (let i = 0; i < 5000; i++) s.addLocalWatch(`2001:db8:1:2::${i.toString(16)}`);
  assert.deepEqual(s.snapshot().watchlist, ['2001:db8:1:2::/64']);
  for (let i = 0; i < 1000; i++) s.addLocalWatch(`10.0.${i >> 8}.${i & 255}`);
  const list = s.snapshot().watchlist;
  assert.equal(list.length, 100);
  assert.ok(list.includes('10.0.3.231'), 'the newest source is kept');
});

test('saved state is bound to the endpoint and key, and never contains the key', () => {
  const dir = tmp('fd-state-');
  const key = 'ds_live_0123456789abcdef';
  const a = new StateFile(dir, 'https://p.test', key);
  assert.equal(a.load(), null);
  a.saveRegistration({ sensor_id: 's1', password_salt: 'salt' });
  a.savePolicy({
    version: 3,
    blocklist: [{ ip: '1.1.1.1', expiresAt: null }],
    watchlist: [],
    allowlist: [],
  });
  const again = new StateFile(dir, 'https://p.test', key).load();
  assert.equal(again?.registration.sensor_id, 's1');
  assert.equal(again?.policy?.version, 3);
  assert.equal(new StateFile(dir, 'https://p.test', 'ds_live_anotherkey0000').load(), null);
  assert.equal(new StateFile(dir, 'https://other.test', key).load(), null);
  const file = path.join(dir, 'agent-state.json');
  assert.ok(!fs.readFileSync(file, 'utf8').includes(key));
  fs.writeFileSync(file, '{broken');
  assert.equal(new StateFile(dir, 'https://p.test', key).load(), null);
});

/* ------------------------------------------------------------------ postgres logs */

test('postgres: numbered log files are followed and deleted ones are let go', async () => {
  const dir = tmp('fd-pg-');
  const lines: TailLine[] = [];
  const tail = new TailManager({
    sources: [
      { kind: 'postgres', dir, match: /^postgres(-\d{8}-\d{6})?\.json$/, decoyId: 'postgres-1' },
    ],
    statePath: path.join(dir, 'offsets.json'),
    onLine: (l) => lines.push(l),
  });
  const first = path.join(dir, 'postgres-20261225-100000.json');
  fs.writeFileSync(first, '{"n":1}\n');
  await tail.pollOnce();
  fs.appendFileSync(first, '{"n":2}\n'); // written just before rotation and pruning
  fs.writeFileSync(path.join(dir, 'postgres-20261225-100500.json'), '{"n":3}\n');
  fs.rmSync(first);
  for (let i = 0; i < 4; i++) await tail.pollOnce();
  assert.deepEqual(lines.map((l) => l.text).sort(), ['{"n":1}', '{"n":2}', '{"n":3}']);
  tail.commit();
  const saved = Object.keys(JSON.parse(fs.readFileSync(path.join(dir, 'offsets.json'), 'utf8')));
  assert.deepEqual(
    saved.map((f) => path.basename(f)),
    ['postgres-20261225-100500.json'],
  );
  await tail.stop();
});

test('postgres: statements become db.command whatever the SQL says, and loops collapse', async () => {
  const n = await createNormalizer({
    salt: 's',
    commonCredsText: '',
    simulated: false,
    sshPorts: new Map([['postgres-1', 5433]]),
    honeyReads: [],
  });
  const ev = (message: string, offset = 0): DecoyEvent[] =>
    n.normalize({
      source: 'postgres',
      decoyId: 'postgres-1',
      fileKey: 'postgres-1/x.json',
      offset,
      text: JSON.stringify({
        timestamp: '2026-12-25 10:00:00.000 GMT',
        user: 'app_readonly',
        remote_host: '203.0.113.7',
        remote_port: 4000,
        message,
      }),
    });
  const kind = (m: string) => ev(m).map((e) => `${e.event_type}:${e.command ?? e.outcome}`);
  assert.deepEqual(kind("statement: select 'login failed; disconnection:'"), ['db.command:SELECT']);
  assert.deepEqual(kind('execute <unnamed>: COPY users TO STDOUT'), ['db.command:COPY']);
  assert.deepEqual(kind('password authentication failed for user "postgres"'), [
    'auth.attempt:failure',
  ]);

  // One login logs both lines: it is one auth.attempt, not two.
  assert.deepEqual(kind('connection authenticated: identity="app" method=scram-sha-256'), []);
  assert.deepEqual(kind('connection authorized: user=app database=shop_prod'), [
    'auth.attempt:success',
  ]);
  assert.deepEqual(kind('role "postgres" is not permitted to log in'), ['auth.attempt:failure']);

  const agg = new AuthAggregator();
  let through = 0;
  for (let i = 0; i < 1000; i++) {
    through += agg.push(ev('statement: SELECT 1', i)[0] as DecoyEvent).length;
  }
  assert.equal(through, 20);
  assert.equal(agg.push(ev('statement: DROP TABLE users', 5000)[0] as DecoyEvent).length, 1);
  assert.equal(
    agg.flush(Date.parse('2026-12-25T10:05:00Z')).find((e) => e.command === 'SELECT')?.count,
    980,
  );
});

/* ------------------------------------------------------------------ restart during an outage */

test('restarted while the platform is down, the agent still enforces and still watches decoys', async () => {
  const root = tmp('fd-boot-');
  const dir = (n: string): string => {
    const d = path.join(root, n);
    fs.mkdirSync(d, { recursive: true });
    return d;
  };
  const web = dir('logs/web');
  fs.writeFileSync(
    path.join(root, 'manifest.json'),
    JSON.stringify({ decoys: [{ id: 'web-bait-env', type: 'web-bait', mount: '/.env' }] }),
  );
  const platform = http.createServer((req, res) => {
    req.resume();
    res.setHeader('content-type', 'application/json');
    if (req.url === '/v1/agent/register')
      return res.end(JSON.stringify({ sensor_id: 'sen_1', password_salt: 'pepper' }));
    if (req.url === '/v1/agent/policy')
      return res.end(
        JSON.stringify({ policy_version: 7, blocklist: ['203.0.113.7'], watchlist: [] }),
      );
    return res.end('{}');
  });
  await new Promise<void>((r) => platform.listen(0, '127.0.0.1', r));
  const port = (platform.address() as net.AddressInfo).port;
  const run = dir('run');
  const sock = agentSocketPath(run);
  const children: ChildProcess[] = [];
  const boot = (): ChildProcess => {
    const c = spawn(
      process.execPath,
      ['--import', 'tsx', path.resolve(import.meta.dirname, '../src/main.ts')],
      {
        env: {
          ...process.env,
          FALSEDOOR_INGEST_KEY: 'ds_live_0123456789abcdef',
          FALSEDOOR_ENDPOINT: `http://127.0.0.1:${port}`,
          FALSEDOOR_RUN_DIR: run,
          FALSEDOOR_LOG_DIR: path.join(root, 'logs'),
          FALSEDOOR_STATE_DIR: dir('state'),
          FALSEDOOR_MANIFEST: path.join(root, 'manifest.json'),
          FALSEDOOR_HONEYTOKENS: path.join(root, 'none.json'),
        },
        stdio: 'ignore',
      },
    );
    children.push(c);
    return c;
  };
  const policy = async (): Promise<{ blocklist: string[]; watchlist: string[] } | null> => {
    try {
      return JSON.parse((await call(sock, 'GET', '/v1/policy')).body);
    } catch {
      return null;
    }
  };
  try {
    const one = boot();
    await until('first policy', async () => (await policy())?.blocklist.length === 1);
    const exited = new Promise((r) => one.once('exit', r));
    one.kill('SIGKILL');
    await exited;
    platform.closeAllConnections();
    await new Promise((r) => platform.close(r));

    boot();
    await until('saved block served', async () => (await policy())?.blocklist.length === 1);
    fs.appendFileSync(
      path.join(web, 'ds-web.jsonl'),
      `${JSON.stringify({
        ts: new Date().toISOString(),
        decoy_id: 'web-bait-env',
        kind: 'bait',
        ip: '198.51.100.23',
        method: 'GET',
        path: '/.env',
        status: 200,
        req_id: 'r1',
      })}\n`,
    );
    await until('decoy hit watched', async () =>
      Boolean((await policy())?.watchlist.includes('198.51.100.23')),
    );
  } finally {
    for (const c of children) c.kill('SIGKILL');
    platform.close();
  }
});

/* ------------------------------------------------------------------ redis decoy */

const python = ['python3', 'python'].find((p) => spawnSync(p, ['--version']).status === 0);

test(
  'redis decoy: keeps logging past any volume of commands, across rotation and restart',
  {
    skip: python ? false : 'python3 not installed',
  },
  async () => {
    const dir = tmp('fd-redis-');
    const log = path.join(dir, 'redis.jsonl');
    // A log that already holds more lines than the old lifetime cap of 20,000.
    fs.writeFileSync(log, `${'{"command":"PING"}\n'.repeat(20_001)}`);
    const free = net.createServer();
    await new Promise<void>((r) => free.listen(0, '127.0.0.1', r));
    const port = (free.address() as net.AddressInfo).port;
    await new Promise((r) => free.close(r));
    const child = spawn(
      python as string,
      [path.resolve(import.meta.dirname, '../../../images/redis-decoy/server.py')],
      {
        env: {
          ...process.env,
          FALSEDOOR_LOG_DIR: dir,
          FALSEDOOR_REDIS_PORT: String(port),
          FALSEDOOR_REDIS_LOG_MAX_BYTES: '20000',
        },
        stdio: 'ignore',
      },
    );
    const send = (cmds: string[][]): Promise<string> =>
      new Promise((resolve, reject) => {
        const s = net.connect(port, '127.0.0.1');
        let out = '';
        s.on('data', (d) => (out += d));
        s.on('error', reject);
        s.on('close', () => resolve(out));
        s.end(
          cmds
            .map((c) => `*${c.length}\r\n${c.map((a) => `$${a.length}\r\n${a}\r\n`).join('')}`)
            .join(''),
        );
      });
    try {
      await until('redis decoy up', () =>
        send([['PING']]).then(
          (r) => r === '+PONG\r\n',
          () => false,
        ),
      );
      const info = await send([['INFO']]);
      const m = /^\$(\d+)\r\n([\s\S]*)\r\n$/.exec(info);
      assert.ok(m, 'INFO is one complete bulk string');
      assert.equal(Buffer.byteLength(m[2] as string), Number(m[1]));
      // The same command typed over a raw connection, as netcat and many scanners send it.
      const inline = await new Promise<string>((resolve, reject) => {
        const s = net.connect(port, '127.0.0.1', () => s.end('ping\r\nGET finance:users\r\n'));
        let out = '';
        s.on('data', (d) => (out += d));
        s.on('error', reject);
        s.on('close', () => resolve(out));
      });
      assert.equal(inline, '+PONG\r\n$1\r\n2\r\n');

      for (let i = 0; i < 4; i++) await send(Array(250).fill(['PING']));
      await send([['FLUSHALL']]);
      const rows = [`${log}.1`, log]
        .filter((f) => fs.existsSync(f))
        .flatMap((f) => fs.readFileSync(f, 'utf8').trim().split('\n'))
        .map((l) => JSON.parse(l) as { command: string; src_ip?: string })
        .filter((r) => r.src_ip !== undefined);
      assert.ok(
        rows.some((r) => r.command === 'FLUSHALL'),
        'a PING flood does not hide FLUSHALL',
      );
      assert.ok(rows.length < 200, `one source is rate limited (${rows.length} lines)`);
      assert.ok(fs.statSync(log).size <= 20_000 && fs.existsSync(`${log}.1`), 'rotated by size');
    } finally {
      child.kill('SIGKILL');
    }
  },
);
