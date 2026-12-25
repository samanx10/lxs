import { createHash } from 'node:crypto';
import fs from 'node:fs';
import { isIP } from 'node:net';
import { LruMap } from './lru.js';
import type { PlatformClient } from './platform.js';
import type { Counters, Logger } from './telemetry.js';

export interface BlockEntry {
  ip: string;
  expiresAt: number | null;
}

export interface RemotePolicy {
  version: number;
  blocklist: BlockEntry[];
  watchlist: string[];
  allowlist: string[];
  pollIntervalSeconds?: number;
}

export interface PolicySnapshot {
  version: number;
  blocklist: string[];
  watchlist: string[];
  allowlist: string[];
  /** sha256(token) -> honeytoken id. Plaintext tokens never leave the agent. */
  honeytokens: Record<string, string>;
  /** Local revision: bumps on any change (remote policy or locally seen watch IP). Restarts at 1 with the agent. */
  revision: number;
}

/**
 * The SDK's ETag: a hash of what is served. A counter would repeat after a restart (a different policy
 * under the same tag, answered 304) and would not change when a block simply expires.
 */
export function policyEtag(snap: PolicySnapshot): string {
  const { revision: _r, ...served } = snap;
  return `"${createHash('sha256').update(JSON.stringify(served)).digest('hex').slice(0, 32)}"`;
}

/**
 * What to watch for one source. An IPv6 client owns at least a /64, so the whole /64 is one entry:
 * otherwise a single attacker could push every other source off the list by rotating addresses.
 */
export function watchKey(ip: string): string | null {
  const addr = ip.split('%')[0] as string;
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(addr)?.[1];
  if (mapped && isIP(mapped) === 4) return mapped;
  if (isIP(addr) === 4) return addr;
  if (isIP(addr) !== 6) return null;
  const [head = '', tail] = addr.split('::');
  const groups = (s: string): string[] =>
    s === '' ? [] : s.split(':').flatMap((g) => (g.includes('.') ? ['0', '0'] : [g]));
  const h = groups(head);
  const t = tail === undefined ? [] : groups(tail);
  const all = [...h, ...Array<string>(8 - h.length - t.length).fill('0'), ...t];
  const net = all.slice(0, 4).map((g) => Number.parseInt(g, 16).toString(16));
  return `${net.join(':')}::/64`;
}

const MAX_LOCAL_WATCH = 10_000;
/** Same bound as MintRegistry. */
const MAX_MINTED = 20_000;

const isIpOrCidr = (s: string): boolean => {
  const [addr = '', bits] = s.split('/');
  return isIP(addr) !== 0 && (bits === undefined || /^\d{1,3}$/.test(bits));
};

/** Tolerant parser: accepts both the schema package shape and the BREAKDOWN example shape. */
export function parseRemotePolicy(j: unknown): RemotePolicy | null {
  if (!j || typeof j !== 'object') return null;
  const o = j as Record<string, unknown>;
  const version = Number(o.policy_version ?? o.version ?? 0);
  const ttl = Number(o.block_ttl_seconds ?? 0);
  const blocklist: BlockEntry[] = [];
  for (const e of Array.isArray(o.blocklist) ? o.blocklist : []) {
    const ip = typeof e === 'string' ? e : (e as { ip?: unknown })?.ip;
    if (typeof ip !== 'string' || !isIpOrCidr(ip)) continue;
    const exp =
      typeof e === 'object' && e !== null ? (e as { expires_at?: unknown }).expires_at : undefined;
    const expiresAt =
      typeof exp === 'string' && !Number.isNaN(Date.parse(exp))
        ? Date.parse(exp)
        : ttl > 0
          ? Date.now() + ttl * 1000
          : null;
    blocklist.push({ ip, expiresAt });
  }
  const wl = o.watchlist;
  const wlIps = Array.isArray(wl)
    ? wl
    : Array.isArray((wl as { ips?: unknown })?.ips)
      ? (wl as { ips: unknown[] }).ips
      : [];
  const poll = Number(o.poll_interval_seconds);
  return {
    version: Number.isFinite(version) ? version : 0,
    blocklist,
    watchlist: wlIps.filter((x): x is string => typeof x === 'string' && isIpOrCidr(x)),
    // A /0 entry matches every address and would switch blocking off for everyone: never pass it on.
    allowlist: (Array.isArray(o.allowlist) ? o.allowlist : []).filter(
      (x): x is string => typeof x === 'string' && isIpOrCidr(x) && !/\/0+$/.test(x),
    ),
    pollIntervalSeconds: Number.isFinite(poll) && poll > 0 ? poll : undefined,
  };
}

/** Read honeytokens.json (mounted read-only) and keep only hashes. */
export function loadHoneytokenHashes(file: string): Record<string, string> {
  try {
    const j = JSON.parse(fs.readFileSync(file, 'utf8')) as {
      tokens?: Array<{ id: string; kind: string; value: string }>;
    };
    const out: Record<string, string> = {};
    for (const t of j.tokens ?? []) {
      if (t.kind === 'api_key' && typeof t.value === 'string')
        out[createHash('sha256').update(t.value).digest('hex')] = t.id;
    }
    return out;
  } catch {
    return {};
  }
}

/**
 * In-memory policy. The remote part comes from the pull-only poll; the local part is every source this agent
 * has just seen on a decoy (so a real-asset touch seconds later is caught before the platform round-trips).
 */
export class PolicyStore {
  private remote: RemotePolicy = { version: 0, blocklist: [], watchlist: [], allowlist: [] };
  /** IPv4 address or IPv6 /64 -> expiry. The least recently seen source falls off a full list. */
  private readonly local: LruMap<number>;
  /** Per-visitor tokens registered from ds-web mint lines (sha256 -> mint id). */
  private readonly minted = new LruMap<string>(MAX_MINTED);
  private rev = 1;

  constructor(
    private readonly honeytokens: Record<string, string>,
    private readonly localWatchTtlMs = 24 * 3600 * 1000,
    private readonly now: () => number = Date.now,
    maxLocalWatch = MAX_LOCAL_WATCH,
  ) {
    this.local = new LruMap<number>(maxLocalWatch);
  }

  /** The platform's part of the policy, as last applied (saved so a restart can resume from it). */
  get current(): RemotePolicy {
    return this.remote;
  }

  get appliedVersion(): number {
    return this.remote.version;
  }

  update(next: RemotePolicy): void {
    this.remote = next;
    this.rev++;
  }

  addLocalWatch(ip: string): void {
    const key = watchKey(ip);
    if (key === null) return;
    const known = this.local.get(key) !== undefined;
    this.local.set(key, this.now() + this.localWatchTtlMs);
    if (!known) this.rev++;
  }

  /** Recognise one more token (a per-visitor mint). Bumps the revision so the SDK refetches. */
  addHoneytoken(hash: string, id: string): void {
    if (!/^[0-9a-f]{64}$/.test(hash) || this.minted.get(hash) === id) return;
    this.minted.set(hash, id);
    this.rev++;
  }

  private prune(): void {
    const t = this.now();
    for (const [ip, exp] of this.local.entries()) if (exp < t) this.local.delete(ip);
  }

  snapshot(): PolicySnapshot {
    const t = this.now();
    this.prune();
    const watch = new Set(this.remote.watchlist);
    for (const [ip] of this.local.entries()) watch.add(ip);
    return {
      version: this.remote.version,
      blocklist: this.remote.blocklist
        .filter((b) => b.expiresAt === null || b.expiresAt > t)
        .map((b) => b.ip),
      watchlist: [...watch].sort(), // stable order: a source seen again must not change the ETag
      allowlist: this.remote.allowlist,
      honeytokens:
        this.minted.size === 0
          ? this.honeytokens
          : { ...Object.fromEntries(this.minted.entries()), ...this.honeytokens },
      revision: this.rev,
    };
  }
}

export interface PollerOptions {
  client: Pick<PlatformClient, 'policy'>;
  store: PolicyStore;
  intervalSeconds: number;
  counters: Counters;
  log?: Logger;
  /** Called after a new policy version takes effect, so it can be acknowledged at once. */
  onApplied?: () => void;
  /** Called after every policy document received (same version or not), so it can be saved. */
  onUpdate?: () => void;
}

/** Pull-only: the platform never dials in. ETag keeps the common case to a 304. */
export class PolicyPoller {
  private timer: NodeJS.Timeout | null = null;
  private etag: string | undefined;
  private interval: number;
  private running = false;
  private failures = 0;

  constructor(private readonly o: PollerOptions) {
    this.interval = o.intervalSeconds;
  }

  async pollOnce(): Promise<void> {
    const r = await this.o.client.policy(this.etag);
    if (r.status === 304) {
      this.failures = 0;
      return;
    }
    if (r.status === 200) {
      const parsed = parseRemotePolicy(r.body);
      if (parsed) {
        this.etag = r.etag;
        const changed = parsed.version !== this.o.store.appliedVersion;
        this.o.store.update(parsed);
        this.o.onUpdate?.();
        this.failures = 0;
        if (parsed.pollIntervalSeconds) this.interval = parsed.pollIntervalSeconds;
        this.o.counters.inc('policy_updates');
        if (changed) {
          this.o.log?.info('policy updated', {
            version: parsed.version,
            blocked: parsed.blocklist.length,
          });
          this.o.onApplied?.();
        }
        return;
      }
    }
    this.failures++;
    this.o.counters.inc('policy_poll_failures');
    this.o.log?.warn('policy poll failed; keeping last known policy', { status: r.status });
  }

  start(): void {
    if (this.running) return;
    this.running = true;
    const tick = async (): Promise<void> => {
      if (!this.running) return;
      await this.pollOnce().catch(() => undefined);
      const delay = Math.min(60, this.interval * (1 + Math.min(this.failures, 4))) * 1000;
      if (this.running) this.timer = setTimeout(tick, delay);
    };
    void tick();
  }

  stop(): void {
    this.running = false;
    if (this.timer) clearTimeout(this.timer);
  }
}
