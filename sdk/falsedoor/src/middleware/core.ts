import { createHash, randomBytes } from 'node:crypto';
import fs from 'node:fs';
import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import type { Duplex } from 'node:stream';
import { AssetMatcher, type DecoyMatch, DecoyMatcher, pathOnly } from '../matcher.js';
import {
  buildIpPredicate,
  type CidrMatcher,
  canonicalIp,
  isMatchAll,
  isValidIp,
  parseCidr,
  parseIp,
  stripMapped,
} from '../netutil.js';
import { agentSocketPath, webSocketPath } from '../socket.js';
import type { ResolvedConfig } from '../types.js';

export type SignalKind = 'asset.access' | 'asset.blocked' | 'honeytoken.use';

export interface Signal {
  kind: SignalKind;
  ip: string;
  method: string;
  path: string;
  ts: string;
  status?: number;
  asset?: string;
  critical?: boolean;
  token_id?: string;
}

export interface Core {
  /** Hot path. 'handled' means the response is owned by the core; 'pass' means call next(). */
  process(req: IncomingMessage, res: ServerResponse): 'pass' | 'handled';
  /**
   * True when this client is on the blocklist (enforce mode). For connections that never pass through
   * the middleware, such as WebSocket upgrades. Reports the refusal like `process` does.
   */
  isBlocked(req: IncomingMessage): boolean;
  /** Answers a blocked client's upgrade with 403 and closes the socket; false means carry on. */
  refuseUpgrade(req: IncomingMessage, socket: Duplex): boolean;
  close(): void;
  stats(): { queued: number; dropped: number; errors: number; active: boolean };
}

export interface CoreOverrides {
  pollMs?: number;
  flushMs?: number;
  decoyTimeoutMs?: number;
}

type Logger = Pick<Console, 'warn' | 'error'>;

const HOP_BY_HOP = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'upgrade',
]);
/** Credentials of real users never reach the attacker-facing container. */
const STRIPPED_REQUEST_HEADERS = new Set(['cookie', 'authorization', 'proxy-authorization']);
/**
 * The one cookie that does reach ds-web: the decoy's own session id, which ds-web issued, scoped to
 * the decoy mount. Only values in ds-web's exact format (26 chars of [0-9a-v]) are forwarded.
 * Keep in sync with SESSION_COOKIE in apps/decoy-web/src/server.ts.
 */
export const DECOY_SESSION_COOKIE = 'PHPSESSID';
const DECOY_SID_RE = /^[0-9a-v]{26}$/;

export function decoySessionCookie(raw: string | string[] | undefined): string | null {
  const text = Array.isArray(raw) ? raw.join('; ') : raw;
  if (typeof text !== 'string' || text.length === 0 || text.length > 8192) return null;
  for (const part of text.split(';')) {
    const eq = part.indexOf('=');
    if (eq < 0 || part.slice(0, eq).trim() !== DECOY_SESSION_COOKIE) continue;
    const v = part.slice(eq + 1).trim();
    if (DECOY_SID_RE.test(v)) return `${DECOY_SESSION_COOKIE}=${v}`;
  }
  return null;
}
const MAX_PROXY_BODY = 64 * 1024;
const QUEUE_MAX = 1000;
const BATCH_MAX = 200;
/** ds-agent refuses larger bodies. */
const BATCH_BYTES = 200 * 1024;
const PATH_MAX = 2048;
const POLICY_MAX_BYTES = 4 * 1024 * 1024;
/** Any of these means a proxy (or a client pretending to be behind one) handled the request. */
const PROXY_HEADERS = ['x-forwarded-for', 'x-real-ip', 'forwarded', 'cf-connecting-ip'];

const NOOP: Core = {
  process: () => 'pass',
  isBlocked: () => false,
  refuseUpgrade: () => false,
  close: () => undefined,
  stats: () => ({ queued: 0, dropped: 0, errors: 0, active: false }),
};

function assertSupportedRuntime(): void {
  const g = globalThis as Record<string, unknown>;
  const env = process.env;
  if (
    typeof g.EdgeRuntime !== 'undefined' ||
    env.NEXT_RUNTIME === 'edge' ||
    env.AWS_LAMBDA_FUNCTION_NAME ||
    env.VERCEL ||
    !process.versions?.node
  ) {
    throw new Error(
      'falsedoor: edge / serverless runtimes are not supported (the middleware needs Unix sockets). ' +
        'Run the app as a container next to the falsedoor sidecars, or set FALSEDOOR_DISABLED=1.',
    );
  }
}

interface PolicyState {
  etag?: string;
  blocklist: Set<string>;
  blockCidrs: CidrMatcher[];
  watchlist: Set<string>;
  /** Watched IPv6 /64s, by their upper 64 bits (what ds-agent sends for an IPv6 source). */
  watch64: Set<bigint>;
  watchCidrs: CidrMatcher[];
  honeytokens: Map<string, string>;
  allow: ((ip: string) => boolean) | null;
}

const emptyPolicy = (): PolicyState => ({
  blocklist: new Set(),
  blockCidrs: [],
  watchlist: new Set(),
  watch64: new Set(),
  watchCidrs: [],
  honeytokens: new Map(),
  allow: null,
});

/** X-Forwarded-For entries, possibly split over several header lines; at most 64 (DoS bound). */
function forwardedFor(req: IncomingMessage): string[] {
  const raw = req.headers['x-forwarded-for'];
  const text = Array.isArray(raw) ? raw.join(',') : raw;
  if (typeof text !== 'string' || text.length === 0) return [];
  const hops = text.split(',').map((s) => stripMapped(s.trim()));
  return hops.length > 64 ? hops.slice(hops.length - 64) : hops;
}

/**
 * Client address from the socket and, when proxies are trusted, X-Forwarded-For walked from the
 * right (nearest hop first). Entries left of the first untrusted hop are never read: they are
 * whatever the client sent. `true` is rejected at config time for exactly that reason.
 */
export function makeClientIp(
  trust: false | number | readonly string[],
  devSim = false,
): (req: IncomingMessage) => string {
  const trusted: ((ip: string) => boolean) | null = Array.isArray(trust)
    ? buildIpPredicate(trust)
    : null;
  const hopCount = typeof trust === 'number' && Number.isInteger(trust) && trust > 0 ? trust : 0;
  const derive = deriveClientIp(trusted, hopCount, devSim);
  return (req) => {
    const ip = derive(req);
    return canonicalIp(ip) ?? ip;
  };
}

function deriveClientIp(
  trusted: ((ip: string) => boolean) | null,
  hopCount: number,
  devSim: boolean,
): (req: IncomingMessage) => string {
  return (req) => {
    const sock = stripMapped(req.socket?.remoteAddress ?? '');
    if (devSim) {
      const h = req.headers['x-ds-sim-ip'];
      if (typeof h === 'string' && isValidIp(h.trim())) return h.trim();
    }
    if (hopCount > 0) {
      // The socket peer is trusted hop 1, the rightmost XFF entry hop 2, ...; the client is the
      // address just beyond the last trusted hop. A shorter chain means fewer proxies appended,
      // so the leftmost entry is the furthest real hop.
      const hops = forwardedFor(req);
      let client = sock;
      for (let k = 1; k <= hopCount && hops.length - k >= 0; k++) {
        const h = hops[hops.length - k] as string;
        if (!isValidIp(h)) return sock;
        client = h;
      }
      return client;
    }
    if (!trusted || !trusted(sock)) return sock;
    const hops = forwardedFor(req);
    if (hops.length === 0) return sock;
    for (let i = hops.length - 1; i >= 0; i--) {
      const h = hops[i] as string;
      if (!isValidIp(h)) return sock;
      if (!trusted(h)) return h;
    }
    // Every entry is one of our proxies: the leftmost is the furthest one we can vouch for.
    return hops[0] ?? sock;
  };
}

const isLocalNet = buildIpPredicate(['loopback', 'uniquelocal', 'linklocal']) as (
  ip: string,
) => boolean;

function sha256(s: string): string {
  return createHash('sha256').update(s).digest('hex');
}

function requestId(): string {
  return Date.now().toString(36) + randomBytes(6).toString('hex');
}

export function createCore(
  cfg: ResolvedConfig,
  logger: Logger = console,
  overrides: CoreOverrides = {},
): Core {
  const { options } = cfg;
  if (options.disabled) return NOOP;
  assertSupportedRuntime();

  const devSim = process.env.FALSEDOOR_DEV_TRUST_SIM_HEADER === '1';
  if (devSim && process.env.NODE_ENV === 'production') {
    throw new Error(
      'falsedoor: FALSEDOOR_DEV_TRUST_SIM_HEADER is refused when NODE_ENV=production.',
    );
  }

  const runDir = options.runDir;
  const webSock = webSocketPath(runDir);
  const agentSock = agentSocketPath(runDir);
  const clientIp = makeClientIp(options.trustProxy, devSim);
  const decoyMatcher = new DecoyMatcher(cfg.decoys);
  const assetMatcher = new AssetMatcher(cfg.assets);
  const staticAllow = buildIpPredicate(options.allowlist);
  const enforce = options.mode === 'enforce';
  const hasWebDecoys = decoyMatcher.size > 0;
  const decoyTimeout = overrides.decoyTimeoutMs ?? 10_000;

  const htCfg = cfg.honeytokens?.apiKey;
  const htHeader = htCfg?.header;
  const htPrefix = htCfg?.prefix ?? '';

  let policy = emptyPolicy();
  let active = process.platform === 'win32' ? true : fs.existsSync(runDir);
  let errors = 0;
  let closed = false;

  const lastWarn = new Map<string, number>();
  const warnOnce = (key: string, msg: string): void => {
    const now = Date.now();
    if (now - (lastWarn.get(key) ?? 0) < 60_000) return;
    lastWarn.set(key, now);
    try {
      logger.warn(`falsedoor: ${msg}`);
    } catch {
      /* never throw into the app */
    }
  };
  if (!active) {
    warnOnce(
      'norundir',
      `${runDir} not found; middleware is a no-op (run via docker compose with falsedoor.compose.yml).`,
    );
  }

  /* ---- signals: bounded queue, flushed to the agent socket ---- */
  let queue: Signal[] = [];
  let dropped = 0;
  const push = (s: Signal): void => {
    if (queue.length >= QUEUE_MAX) {
      queue.shift();
      dropped++;
    }
    if (s.path.length > PATH_MAX) s.path = s.path.slice(0, PATH_MAX);
    queue.push(s);
  };

  /** Up to BATCH_MAX signals and BATCH_BYTES, always at least one. */
  const nextBatch = (): Signal[] => {
    let bytes = 0;
    let n = 0;
    while (n < queue.length && n < BATCH_MAX) {
      bytes += Buffer.byteLength(JSON.stringify(queue[n])) + 1;
      if (n > 0 && bytes > BATCH_BYTES) break;
      n++;
    }
    return queue.splice(0, n);
  };

  const rate = new Map<string, number>();
  const rateAllow = (ip: string, path: string, now: number): boolean => {
    const key = `${ip} ${path}`;
    const last = rate.get(key);
    if (last !== undefined && now - last < 60_000) return false;
    if (rate.size > 10_000) {
      for (const [k, t] of rate) if (now - t >= 60_000) rate.delete(k);
      if (rate.size > 10_000) rate.clear();
    }
    rate.set(key, now);
    return true;
  };

  let flushing = false;
  const flush = (): void => {
    if (flushing || !active || (queue.length === 0 && dropped === 0)) return;
    flushing = true;
    const batch = nextBatch();
    const dropCount = dropped;
    dropped = 0;
    const body = JSON.stringify({ signals: batch, dropped: dropCount });
    const r = http.request(
      {
        socketPath: agentSock,
        method: 'POST',
        path: '/v1/signals',
        headers: { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) },
        timeout: 1500,
      },
      (resp) => {
        resp.resume();
        resp.on('end', () => {
          flushing = false;
          const status = resp.statusCode ?? 500;
          if (status >= 500) requeue(batch, dropCount);
          else if (status >= 400) {
            // The agent will never take this batch: count it, so the loss shows up on the platform.
            dropped += batch.length + dropCount;
            warnOnce('refused', `ds-agent refused ${batch.length} signals (HTTP ${status}).`);
          } else if (queue.length > 0) flush(); // drain a backlog without waiting for the next tick
        });
      },
    );
    r.on('timeout', () => r.destroy(new Error('timeout')));
    r.on('error', () => {
      flushing = false;
      errors++;
      requeue(batch, dropCount);
      warnOnce(
        'agent',
        'agent socket unreachable; failing open (signals are buffered and retried).',
      );
    });
    r.end(body);
  };
  const requeue = (batch: Signal[], dropCount: number): void => {
    queue = batch.concat(queue);
    dropped += dropCount;
    if (queue.length > QUEUE_MAX) {
      dropped += queue.length - QUEUE_MAX;
      queue = queue.slice(queue.length - QUEUE_MAX);
    }
  };

  /* ---- policy cache: refreshed off the hot path every 2 s with ETags ---- */
  let polling = false;
  const refreshPolicy = (): void => {
    if (polling || closed) return;
    if (!active) {
      if (process.platform !== 'win32' && fs.existsSync(runDir)) active = true;
      else return;
    }
    polling = true;
    const headers: Record<string, string> = {};
    if (policy.etag) headers['if-none-match'] = policy.etag;
    const r = http.request(
      { socketPath: agentSock, method: 'GET', path: '/v1/policy', headers, timeout: 1500 },
      (resp) => {
        if (resp.statusCode === 304) {
          resp.resume();
          resp.on('end', () => {
            polling = false;
          });
          return;
        }
        const chunks: Buffer[] = [];
        let size = 0;
        resp.on('data', (c: Buffer) => {
          size += c.length;
          if (size > POLICY_MAX_BYTES) {
            errors++;
            warnOnce(
              'policysize',
              'the policy from ds-agent is over 4 MB and was ignored: new blocks are NOT being applied.',
            );
            resp.destroy();
          } else chunks.push(c);
        });
        resp.on('close', () => {
          polling = false; // also after destroy(), which never emits 'end'
        });
        resp.on('end', () => {
          polling = false;
          if (resp.statusCode !== 200) return;
          try {
            applyPolicy(JSON.parse(Buffer.concat(chunks).toString('utf8')), resp.headers.etag);
          } catch {
            errors++;
          }
        });
        resp.on('error', () => {
          polling = false;
        });
      },
    );
    r.on('timeout', () => r.destroy(new Error('timeout')));
    r.on('error', () => {
      polling = false;
      errors++;
      warnOnce('agent', 'agent socket unreachable; failing open (using last known policy).');
    });
    r.end();
  };

  const applyPolicy = (j: unknown, etag: string | undefined): void => {
    const o = (j ?? {}) as Record<string, unknown>;
    const next = emptyPolicy();
    next.etag = etag;
    const list = (v: unknown): string[] =>
      Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [];
    for (const entry of list(o.blocklist)) {
      if (entry.includes('/')) {
        const m = parseCidr(entry);
        if (m) next.blockCidrs.push(m);
      } else {
        const ip = canonicalIp(entry);
        if (ip) next.blocklist.add(ip);
      }
    }
    for (const entry of list(o.watchlist)) {
      if (entry.includes('/')) {
        const net = isMatchAll(entry) ? null : parseCidr(entry);
        const base = entry.endsWith('/64') ? parseIp(entry.slice(0, -3)) : null;
        if (net && base?.v === 6) next.watch64.add(base.n >> 64n);
        else if (net) next.watchCidrs.push(net);
        continue;
      }
      const ip = canonicalIp(entry);
      if (ip) next.watchlist.add(ip);
    }
    const ht = o.honeytokens;
    if (ht && typeof ht === 'object') {
      for (const [hash, id] of Object.entries(ht as Record<string, unknown>)) {
        if (typeof id === 'string') next.honeytokens.set(hash, id);
      }
    }
    // A /0 entry would switch blocking off for everyone; the platform should never send one, but the
    // SDK refuses it anyway (as it does in the static allowlist).
    const allow = list(o.allowlist);
    const safeAllow = allow.filter((c) => !isMatchAll(c));
    if (safeAllow.length !== allow.length) {
      warnOnce(
        'allow0',
        'ignored a /0 entry in the platform allowlist (it would disable blocking).',
      );
    }
    next.allow = buildIpPredicate(safeAllow);
    policy = next;
  };

  const pollTimer = setInterval(refreshPolicy, overrides.pollMs ?? 2000);
  const flushTimer = setInterval(flush, overrides.flushMs ?? 500);
  pollTimer.unref();
  flushTimer.unref();
  refreshPolicy();

  /* ---- decoy proxy over the web socket ---- */
  const proxyToDecoy = (
    req: IncomingMessage,
    res: ServerResponse,
    decoy: DecoyMatch,
    ip: string,
    target: string,
  ): void => {
    const headers: http.OutgoingHttpHeaders = {};
    for (const [k, v] of Object.entries(req.headers)) {
      if (v === undefined) continue;
      if (HOP_BY_HOP.has(k) || STRIPPED_REQUEST_HEADERS.has(k) || k.startsWith('x-ds-')) continue;
      headers[k] = v;
    }
    const sid = decoySessionCookie(req.headers.cookie);
    if (sid) headers.cookie = sid;
    headers['x-ds-client-ip'] = ip;
    headers['x-ds-decoy-id'] = decoy.id;
    headers['x-ds-request-id'] = requestId();

    let finished = false;
    const fail = (status: number, body: string): void => {
      if (finished) return;
      finished = true;
      if (!res.headersSent) {
        res.statusCode = status;
        res.setHeader('content-type', 'text/plain; charset=utf-8');
        res.end(body);
      } else res.destroy();
    };

    const cl = Number(req.headers['content-length'] ?? 0);
    if (cl > MAX_PROXY_BODY) {
      fail(413, 'Payload Too Large');
      return;
    }

    const preq = http.request(
      { socketPath: webSock, method: req.method, path: target, headers },
      (pres) => {
        if (finished) {
          pres.resume();
          return;
        }
        const out: http.OutgoingHttpHeaders = {};
        for (const [k, v] of Object.entries(pres.headers)) {
          if (v === undefined || HOP_BY_HOP.has(k) || k === 'transfer-encoding') continue;
          out[k] = v;
        }
        res.removeHeader('x-powered-by'); // set by Express before us; the decoy poses as another server
        res.writeHead(pres.statusCode ?? 502, out);
        pres.pipe(res);
        pres.on('end', () => {
          finished = true;
        });
        pres.on('error', () => res.destroy());
      },
    );
    preq.setTimeout(decoyTimeout, () => preq.destroy(new Error('timeout')));
    preq.on('error', (err) => {
      errors++;
      warnOnce('decoy', 'decoy socket unreachable; serving a generic 404 for decoy paths.');
      fail(
        err.message === 'timeout' ? 504 : 404,
        err.message === 'timeout' ? 'Gateway Timeout' : 'Not Found',
      );
    });
    let seen = 0;
    req.on('data', (c: Buffer) => {
      seen += c.length;
      if (seen > MAX_PROXY_BODY) {
        preq.destroy();
        fail(413, 'Payload Too Large');
        req.destroy();
      }
    });
    req.pipe(preq);
  };

  /** On the blocklist, allowlists considered. Reports the refusal (rate limited). */
  const refused = (req: IncomingMessage, ip: string, path: string): boolean => {
    if (!enforce) return false;
    if (!policy.blocklist.has(ip) && !(policy.blockCidrs.length > 0 && isBlockedByCidr(ip)))
      return false;
    if (isUndeclaredProxy(req)) {
      warnOnce(
        'proxyblock',
        `NOT blocking ${ip}: it is a reverse proxy, and blocking it would block every visitor. ` +
          'Set trustProxy (trustProxy: 1 for one proxy) so the real client is blocked instead.',
      );
      return false;
    }
    const now = Date.now();
    if (rateAllow(ip, `blocked ${path}`, now)) {
      const method = req.method ?? 'GET';
      push({ kind: 'asset.blocked', ip, method, path, ts: new Date(now).toISOString() });
    }
    return true;
  };

  /**
   * trustProxy is off, yet the request came through a proxy on this host or private network: the
   * "client" address is the proxy's, shared by every visitor. A public peer can write the header
   * itself, so that case only warns and is still blocked.
   */
  const isUndeclaredProxy = (req: IncomingMessage): boolean => {
    if (options.trustProxy !== false) return false;
    if (!PROXY_HEADERS.some((h) => req.headers[h] !== undefined)) return false;
    const local = isLocalNet(req.socket?.remoteAddress ?? '');
    warnOnce(
      'proxy',
      local
        ? 'requests arrive through a reverse proxy but trustProxy is not set, so every visitor has ' +
            "the proxy's address and none can be blocked. Set trustProxy: 1 (one proxy) or list the proxies."
        : 'a request carried X-Forwarded-For but trustProxy is not set. If a proxy, load balancer or ' +
            'CDN is in front of this app, set trustProxy, or blocking one visitor can block them all.',
    );
    return local;
  };

  const isWatched = (ip: string): boolean => {
    if (policy.watchlist.has(ip)) return true;
    if (policy.watch64.size === 0 && policy.watchCidrs.length === 0) return false;
    const p = parseIp(ip);
    if (p === null) return false;
    return (p.v === 6 && policy.watch64.has(p.n >> 64n)) || policy.watchCidrs.some((m) => m(p));
  };

  const isBlocked = (req: IncomingMessage): boolean => {
    try {
      if (!active) return false;
      const ip = clientIp(req);
      if (staticAllow?.(ip) || policy.allow?.(ip)) return false;
      return refused(req, ip, pathOnly(originForm(req.url)));
    } catch (err) {
      errors++;
      warnOnce('hotpath', `request handling error (failing open): ${(err as Error).message}`);
      return false;
    }
  };

  /* ---- hot path ---- */
  return {
    isBlocked,
    refuseUpgrade(req, socket) {
      if (!isBlocked(req)) return false;
      socket.on('error', () => undefined);
      socket.end(
        'HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\n' +
          'Content-Length: 9\r\nConnection: close\r\n\r\nForbidden',
      );
      return true;
    },
    process(req, res) {
      // Every 'pass' goes through here: the app never sees a client-supplied x-ds-* header, so it
      // cannot be fooled into trusting a forged x-ds-client-ip (or anything else in our namespace).
      const pass = (): 'pass' => {
        stripDsHeaders(req);
        return 'pass';
      };
      try {
        if (!active) return pass();
        const ip = clientIp(req);
        if (staticAllow !== null && staticAllow(ip)) return pass();
        if (policy.allow !== null && policy.allow(ip)) return pass();

        const url = originForm(req.url);
        const path = pathOnly(url);
        const method = req.method ?? 'GET';

        if (options.trustProxy === false) isUndeclaredProxy(req); // warns before the first block
        if (refused(req, ip, path)) {
          res.statusCode = 403;
          res.setHeader('content-type', 'text/plain; charset=utf-8');
          res.end('Forbidden'); // generic body, no product name
          return 'handled';
        }

        if (hasWebDecoys) {
          const decoy = decoyMatcher.match(path);
          if (decoy) {
            proxyToDecoy(req, res, decoy, ip, url);
            return 'handled'; // never next(): the real app must not see decoy paths
          }
        }

        if (htHeader !== undefined) {
          const raw = req.headers[htHeader];
          if (typeof raw === 'string' && raw.length > 0) {
            const token = candidate(raw, htPrefix);
            if (token !== null) {
              const id = policy.honeytokens.get(sha256(token));
              if (id !== undefined) {
                push({
                  kind: 'honeytoken.use',
                  ip,
                  method,
                  path,
                  ts: new Date().toISOString(),
                  token_id: id,
                });
              }
            }
          }
        }

        if (isWatched(ip)) {
          const now = Date.now();
          if (rateAllow(ip, path, now)) {
            const asset = assetMatcher.match(path);
            res.once('finish', () => {
              push({
                kind: 'asset.access',
                ip,
                method,
                path,
                ts: new Date().toISOString(),
                status: res.statusCode,
                ...(asset ? { asset: asset.name, critical: asset.criticality === 'critical' } : {}),
              });
            });
          }
        }
        return pass();
      } catch (err) {
        errors++;
        warnOnce('hotpath', `request handling error (failing open): ${(err as Error).message}`);
        try {
          return pass();
        } catch {
          return 'pass';
        }
      }
    },
    close() {
      closed = true;
      clearInterval(pollTimer);
      clearInterval(flushTimer);
    },
    stats: () => ({ queued: queue.length, dropped, errors, active }),
  };

  function isBlockedByCidr(ip: string): boolean {
    const p = parseIp(ip);
    return p !== null && policy.blockCidrs.some((m) => m(p));
  }
}

/**
 * The request target in origin form. An absolute-form target (`GET http://host/.env`, which Node
 * hands over verbatim and Express/Fastify route by its path) is reduced to its path and query, so it
 * cannot sidestep decoy matching.
 */
export function originForm(url: string | undefined): string {
  if (!url) return '/';
  if (url.charCodeAt(0) === 47) return url;
  const m = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^/?#]*(.*)$/.exec(url);
  if (!m) return url;
  const rest = m[1] ?? '';
  return rest.startsWith('/') ? rest : `/${rest}`;
}

/** Deletes every x-ds-* header (our namespace) from the request the app will see. */
export function stripDsHeaders(req: IncomingMessage): void {
  let found = false;
  for (const k of Object.keys(req.headers)) {
    if (k.startsWith('x-ds-')) {
      delete req.headers[k];
      found = true;
    }
  }
  if (!found) return;
  const raw = req.rawHeaders;
  if (!Array.isArray(raw)) return;
  for (let i = raw.length - 2; i >= 0; i -= 2) {
    if (String(raw[i]).toLowerCase().startsWith('x-ds-')) raw.splice(i, 2);
  }
}

/** Only values that look like the planted key format are hashed, so normal users' tokens are never touched. */
function candidate(raw: string, prefix: string): string | null {
  let v = raw.trim();
  const sp = v.indexOf(' ');
  if (sp > 0 && sp < 10) v = v.slice(sp + 1).trim();
  if (prefix && !v.startsWith(prefix)) return null;
  return v.length > 0 && v.length <= 256 ? v : null;
}
