import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { Falsedoor } from '../src/index.js';
import type { Signal } from '../src/middleware/core.js';
import { agentSocketPath } from '../src/socket.js';
import { startFakeAgent } from '../src/testing.js';

const wait = async (cond: () => boolean, ms = 5000): Promise<void> => {
  const end = Date.now() + ms;
  while (!cond() && Date.now() < end) await new Promise((r) => setTimeout(r, 20));
  assert.ok(cond(), 'condition not met in time');
};

interface Harness {
  port: number;
  server: http.Server;
  t: Falsedoor;
  warnings: string[];
  get(p: string, headers?: Record<string, string>): Promise<http.IncomingMessage>;
}

/** An Express-like app (it sets X-Powered-By first) with the middleware in front. `remote` stands in for the TCP peer address. */
async function app(
  runDir: string,
  options: ConstructorParameters<typeof Falsedoor>[0],
  run: (h: Harness) => Promise<void>,
  remote?: string,
): Promise<void> {
  const warnings: string[] = [];
  const logger = { warn: (m: string) => warnings.push(m), error: () => undefined };
  const t = new Falsedoor({ runDir, logger, ...options });
  t.create('web-bait', '/.env');
  t.asset('/api/payments/*', { name: 'Payments API', criticality: 'critical' });
  const mw = t.express();
  const server = http.createServer((req, res) => {
    if (remote)
      Object.defineProperty(req.socket, 'remoteAddress', { value: remote, configurable: true });
    res.setHeader('x-powered-by', 'Express');
    mw(req, res, () => res.end('app'));
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const port = (server.address() as net.AddressInfo).port;
  const get: Harness['get'] = (p, headers = {}) =>
    new Promise((resolve, reject) => {
      http
        .get({ host: '127.0.0.1', port, path: p, headers }, (res) => {
          res.resume();
          res.on('end', () => resolve(res));
        })
        .on('error', reject);
    });
  await new Promise((r) => setTimeout(r, 200)); // first policy poll
  try {
    await run({ port, server, t, warnings, get });
  } finally {
    t.close();
    server.closeAllConnections();
    await new Promise((r) => server.close(r));
  }
}

const tmp = (): string => fs.mkdtempSync(path.join(os.tmpdir(), 'ds-res-'));

/** An agent socket that answers with whatever the test wants. */
async function rawAgent(runDir: string, handler: http.RequestListener): Promise<http.Server> {
  fs.mkdirSync(path.join(runDir, 'agent'), { recursive: true });
  const s = http.createServer(handler);
  await new Promise<void>((r) => s.listen(agentSocketPath(runDir), r));
  return s;
}

test('long paths are cut and batches stay under the agent body cap, so no signal is lost', async () => {
  const runDir = tmp();
  const got: Signal[] = [];
  let biggest = 0;
  const agent = await rawAgent(runDir, (req, res) => {
    if (req.method === 'GET') return res.end(JSON.stringify({ watchlist: ['127.0.0.1'] }));
    const chunks: Buffer[] = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const raw = Buffer.concat(chunks);
      biggest = Math.max(biggest, raw.length);
      got.push(...(JSON.parse(raw.toString()) as { signals: Signal[] }).signals);
      res.writeHead(202).end('{}');
    });
  });
  try {
    await app(runDir, {}, async (h) => {
      await h.get('/api/payments/1');
      await Promise.all(
        Array.from({ length: 200 }, (_, i) => h.get(`/${i}/${'%01'.repeat(2500)}`)),
      );
      await wait(() => got.length === 201);
      assert.ok(got.some((s) => s.asset === 'Payments API'));
      assert.ok(got.every((s) => s.path.length <= 2048));
      assert.ok(biggest <= 256 * 1024, `largest body ${biggest}`);
    });
  } finally {
    agent.closeAllConnections();
    agent.close();
  }
});

test('a batch the agent refuses is counted as dropped and reported', async () => {
  const runDir = tmp();
  const reported: number[] = [];
  const agent = await rawAgent(runDir, (req, res) => {
    if (req.method === 'GET') return res.end(JSON.stringify({ watchlist: ['127.0.0.1'] }));
    const chunks: Buffer[] = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const b = JSON.parse(Buffer.concat(chunks).toString()) as { signals: []; dropped: number };
      reported.push(b.dropped);
      res.writeHead(b.signals.length > 0 ? 400 : 202).end('{}');
    });
  });
  try {
    await app(runDir, {}, async (h) => {
      await h.get('/api/payments/1');
      await wait(() => reported.includes(1));
      assert.match(h.warnings.join('\n'), /refused 1 signals/);
    });
  } finally {
    agent.closeAllConnections();
    agent.close();
  }
});

test('an oversized policy is reported, and polling recovers from it', async () => {
  const runDir = tmp();
  let big = true;
  const agent = await rawAgent(runDir, (_req, res) =>
    res.end(JSON.stringify(big ? { pad: 'x'.repeat(5 << 20) } : { blocklist: ['127.0.0.1'] })),
  );
  try {
    await app(runDir, {}, async (h) => {
      await wait(() => h.warnings.some((w) => /over 4 MB/.test(w)));
      big = false;
      let status = 0;
      for (let i = 0; i < 100 && status !== 403; i++) {
        status = (await h.get('/')).statusCode ?? 0;
        await new Promise((r) => setTimeout(r, 50));
      }
      assert.equal(status, 403);
    });
  } finally {
    agent.closeAllConnections();
    agent.close();
  }
});

test('without trustProxy, a blocked proxy address never takes every visitor down', async () => {
  const runDir = tmp();
  const agent = await startFakeAgent({
    runDir,
    fakeDecoy: true,
    blocklist: ['10.0.0.2', '203.0.113.7'],
  });
  const xff = { 'x-forwarded-for': '198.51.100.1' };
  try {
    await app(
      runDir,
      {},
      async (h) => {
        assert.equal((await h.get('/', xff)).statusCode, 200);
        assert.match(h.warnings.join('\n'), /NOT blocking 10\.0\.0\.2: it is a reverse proxy/);
        assert.equal(
          (await h.get('/')).statusCode,
          403,
          'a direct private client is still blocked',
        );
      },
      '10.0.0.2',
    );
    // A public client cannot dodge its block by sending the header itself.
    await app(
      runDir,
      {},
      async (h) => {
        assert.equal((await h.get('/', xff)).statusCode, 403);
        assert.match(h.warnings.join('\n'), /trustProxy is not set/);
      },
      '203.0.113.7',
    );
    await app(
      runDir,
      { trustProxy: 1 },
      async (h) => {
        assert.equal((await h.get('/', { 'x-forwarded-for': '203.0.113.7' })).statusCode, 403);
        assert.equal((await h.get('/', xff)).statusCode, 200);
        assert.deepEqual(h.warnings, []);
      },
      '10.0.0.2',
    );
  } finally {
    await agent.close();
  }
});

test('refuseUpgrade closes a blocked client’s WebSocket upgrade with 403', async () => {
  const runDir = tmp();
  const agent = await startFakeAgent({ runDir, blocklist: ['127.0.0.1'] });
  const upgrade = (port: number): Promise<string> =>
    new Promise((resolve, reject) => {
      const s = net.connect(port, '127.0.0.1');
      let out = '';
      s.on('data', (d) => (out += d));
      s.on('close', () => resolve(out.split('\r\n')[0] as string));
      s.on('error', reject);
      s.write('GET /ws HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n');
    });
  try {
    await app(runDir, {}, async (h) => {
      h.server.on('upgrade', (req, socket) => {
        if (h.t.refuseUpgrade(req, socket)) return;
        socket.end('HTTP/1.1 101 Switching Protocols\r\n\r\n');
      });
      assert.equal(await upgrade(h.port), 'HTTP/1.1 403 Forbidden');
      await wait(() => agent.signals.some((s) => s.kind === 'asset.blocked' && s.path === '/ws'));
      agent.setPolicy({ blocklist: [] });
      await wait(() => agent.policyServed >= 2);
      await new Promise((r) => setTimeout(r, 50));
      assert.equal(await upgrade(h.port), 'HTTP/1.1 101 Switching Protocols');
    });
  } finally {
    await agent.close();
  }
});

test('assets match whatever the case, IPv6 is watched by /64, decoys do not say Express', async () => {
  const runDir = tmp();
  const agent = await startFakeAgent({
    runDir,
    fakeDecoy: true,
    watchlist: ['2001:db8:1:2::/64', '::/0'],
  });
  try {
    await app(
      runDir,
      {},
      async (h) => {
        await h.get('/API/Payments/x');
        await wait(() => agent.signals.length > 0);
        assert.equal(agent.signals[0]?.asset, 'Payments API');
        assert.equal(agent.signals[0]?.critical, true);
        assert.equal((await h.get('/.env')).headers['x-powered-by'], undefined);
        assert.equal((await h.get('/')).headers['x-powered-by'], 'Express');
      },
      '2001:db8:1:2:9:9:9:9',
    );
    const before = agent.signals.length;
    await app(
      runDir,
      {},
      async (h) => {
        await h.get('/api/payments/x');
        await new Promise((r) => setTimeout(r, 700));
        assert.equal(agent.signals.length, before, 'another /64 is not watched');
      },
      '2001:db8:1:3::1',
    );
  } finally {
    await agent.close();
  }
});
