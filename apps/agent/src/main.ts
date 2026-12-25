import fs from 'node:fs';
import path from 'node:path';
import type { DecoyEvent } from '@falsedoor/schema';
import { AGENT_VERSION, type AgentConfig, loadConfig, stableHostname } from './config.js';
import { createLocalApi } from './local-api.js';
import { loadMintKeys, MintRegistry } from './mint.js';
import {
  AuthAggregator,
  createNormalizer,
  type HoneyRead,
  type LineNormalizer,
} from './normalize.js';
import { PlatformClient, type RegisterResponse } from './platform.js';
import { loadHoneytokenHashes, PolicyPoller, PolicyStore } from './policy.js';
import { Shipper } from './ship.js';
import { StateFile } from './state.js';
import { TailManager, type TailSource, telemetryTailSources } from './tail.js';
import { Counters, createLogger, registerSecret } from './telemetry.js';

interface ManifestDecoy {
  id: string;
  type: string;
  mount: string | number;
  persona?: string;
}
interface Manifest {
  sdk_version?: string;
  decoys: ManifestDecoy[];
  assets?: unknown[];
  honeytokens?: Array<{ id: string; kind: string; planted_in?: string[] }>;
  posture?: Record<string, unknown>;
  /** Present when decoy.config declares `telemetry`; lists which production logs to tail. */
  telemetry?: { sources?: string[] };
}

/** Postgres starts a new file every 10 MB: postgres-20261225-101500.json. */
const POSTGRES_LOG = /^postgres(-\d{8}-\d{6})?\.json$/;

const readJson = <T>(file: string): T | null => {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8')) as T;
  } catch {
    return null;
  }
};

const COMMON_FALLBACK = [
  'admin',
  'root',
  'password',
  '123456',
  'admin123',
  'ubuntu',
  'postgres',
  'backup',
  'toor',
  'test',
  'user',
  'guest',
  'changeme',
  '12345678',
  'qwerty',
].join('\n');

function delay(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

async function main(): Promise<void> {
  const log = createLogger();
  const cfg: AgentConfig = loadConfig();
  registerSecret(cfg.key);
  const counters = new Counters();
  const manifest: Manifest = readJson<Manifest>(cfg.manifestPath) ?? { decoys: [] };
  const sdkVersion = manifest.sdk_version ?? AGENT_VERSION;
  const client = new PlatformClient(cfg.endpoint, cfg.key, sdkVersion);
  log.info('ds-agent starting', {
    version: AGENT_VERSION,
    endpoint: cfg.endpoint,
    decoys: manifest.decoys.length,
  });

  const hashes = loadHoneytokenHashes(cfg.honeytokensPath);
  const policy = new PolicyStore(hashes);
  // Per-visitor honeytokens (ds-web mint lines): re-derived here and served to the SDK like the
  // static token. Ids persist under the state dir so a restart keeps recognising earlier visitors.
  const mintKeys = loadMintKeys(cfg.honeytokensPath);
  const mints = mintKeys
    ? new MintRegistry(mintKeys, path.join(cfg.stateDir, 'minted-honeytokens.json'))
    : null;
  if (mints) {
    mints.load();
    for (const [hash, id] of Object.entries(mints.entries())) policy.addHoneytoken(hash, id);
  }
  // A restart while the platform is down resumes from the last run: blocks stay enforced and decoy
  // hits are still tailed, watch-listed and spooled.
  const state = new StateFile(cfg.stateDir, cfg.endpoint, cfg.key, log);
  const saved = state.load();
  if (saved?.policy) policy.update(saved.policy);
  let sensorId: string | undefined = saved?.registration.sensor_id;
  let shipper: Shipper | undefined;
  let tail: TailManager | undefined;

  // Local API first: the SDK fails open until policy arrives, but signals must never bounce.
  const pending: DecoyEvent[] = [];
  const emit = (ev: DecoyEvent): void => {
    if (ev.is_decoy && ev.src_ip) policy.addLocalWatch(ev.src_ip); // watch the moment we see a decoy hit
    if (ev.event_type === 'honeytoken.mint' && ev.honeytoken_id) {
      const added = mints?.add(ev.honeytoken_id);
      if (added) policy.addHoneytoken(added.hash, added.id);
    }
    if (shipper) shipper.enqueue(ev);
    else if (pending.length < 5000) pending.push(ev);
  };
  const localApi = createLocalApi({
    runDir: cfg.runDir,
    policy,
    counters,
    simulated: cfg.markSimulated,
    onEvent: emit,
    onSelftest: async (report) => {
      if (!sensorId) return false;
      return (await client.selftestReport({ sensor_id: sensorId, ...report })) < 300;
    },
    log,
  });
  const sock = await localApi.start();
  log.info('local API listening', { socket: sock });

  // Register (retry until the platform is reachable: the agent must survive starting before it).
  const registerBody = {
    hostname: stableHostname(cfg),
    agent_version: AGENT_VERSION,
    sdk_version: sdkVersion,
    manifest: {
      decoys: manifest.decoys.map((d) => ({
        decoy_key: d.id,
        id: d.id,
        type: d.type,
        mount: String(d.mount),
        ...(d.persona ? { persona: d.persona } : {}),
        posture: manifest.posture?.[
          d.type === 'ssh'
            ? 'ds-ssh'
            : d.type === 'redis'
              ? 'ds-redis'
              : d.type === 'postgres'
                ? 'ds-postgres'
                : 'ds-web'
        ] as Record<string, unknown> | undefined,
      })),
      assets: manifest.assets ?? [],
      honeytokens: (manifest.honeytokens ?? []).map((t) => ({
        ...t,
        sha256: Object.entries(hashes).find(([, id]) => id === t.id)?.[0],
      })),
      posture: manifest.posture ?? {},
    },
  };
  const register = async (): Promise<RegisterResponse> => {
    for (let attempt = 0; ; attempt++) {
      try {
        const r = await client.register(registerBody);
        sensorId = r.sensor_id;
        state.saveRegistration(r);
        log.info('registered', { sensor_id: r.sensor_id, project: r.project?.name });
        return r;
      } catch (e) {
        const wait = Math.min(60_000, 1000 * 2 ** Math.min(attempt, 6));
        log.warn('register failed; retrying', { error: (e as Error).message, retry_in_ms: wait });
        await delay(wait);
      }
    }
  };
  // Only the very first run has to wait: without a salt, captured passwords cannot be hashed.
  const registering = register();
  const reg = saved?.registration ?? (await registering);
  const heartbeatMs = (reg.heartbeat_seconds ?? cfg.heartbeatSeconds) * 1000;

  let beat: (() => Promise<void>) | undefined;
  const poller = new PolicyPoller({
    client,
    store: policy,
    intervalSeconds: reg.policy_poll_seconds ?? cfg.policyPollSeconds,
    counters,
    log,
    onApplied: () => void beat?.(), // do not leave a block pending until the next heartbeat
    onUpdate: () => state.savePolicy(policy.current),
  });
  poller.start();

  const spoolDir = path.join(cfg.stateDir, 'spool');
  shipper = new Shipper({
    client,
    spoolDir,
    sensorId: () => sensorId,
    counters,
    log,
    batchSize: Math.min(reg.max_batch ?? cfg.maxBatch, 500),
    onIdle: () => tail?.commit(),
  });
  shipper.start();
  for (const ev of pending.splice(0)) shipper.enqueue(ev);

  // Normalisation.
  const sshPorts = new Map<string, number>();
  for (const d of manifest.decoys)
    if (['ssh', 'redis', 'postgres'].includes(d.type)) sshPorts.set(d.id, Number(d.mount));
  const honeyReads: HoneyRead[] = [];
  for (const t of manifest.honeytokens ?? []) {
    for (const p of t.planted_in ?? []) {
      const i = p.indexOf(':');
      if (i > 0 && !p.startsWith('web:'))
        honeyReads.push({ decoyId: p.slice(0, i), path: p.slice(i + 1), tokenId: t.id });
    }
  }
  let commonText = COMMON_FALLBACK;
  try {
    commonText = fs.readFileSync(cfg.commonCredsPath, 'utf8');
  } catch {
    log.warn('common-credentials list not found; using the built-in minimal list');
  }
  const normalizerWith = (salt: string): Promise<LineNormalizer> =>
    createNormalizer(
      {
        salt,
        commonCredsText: commonText,
        simulated: cfg.markSimulated,
        sshPorts,
        honeyReads,
      },
      log,
    );
  let normalizer = await normalizerWith(reg.password_salt ?? '');
  log.info('normalizer ready', { impl: normalizer.name });
  const aggregator = new AuthAggregator();

  const sources: TailSource[] = [];
  if (manifest.decoys.some((d) => d.type.startsWith('web'))) {
    sources.push({
      kind: 'web',
      dir: path.join(cfg.logDir, 'web'),
      match: /^ds-web\.jsonl$/,
      decoyId: 'ds-web',
    });
  }
  for (const d of manifest.decoys) {
    if (d.type === 'ssh')
      sources.push({
        kind: 'ssh',
        dir: path.join(cfg.logDir, d.id),
        match: /^cowrie\.json$/,
        decoyId: d.id,
      });
    if (d.type === 'redis')
      sources.push({
        kind: 'redis',
        dir: path.join(cfg.logDir, d.id),
        match: /^redis\.jsonl$/,
        decoyId: d.id,
      });
    if (d.type === 'postgres')
      sources.push({
        kind: 'postgres',
        dir: path.join(cfg.logDir, d.id),
        match: POSTGRES_LOG,
        decoyId: d.id,
      });
  }

  const telemetryKinds = Array.isArray(manifest.telemetry?.sources)
    ? manifest.telemetry.sources
    : cfg.telemetryFromEnv
      ? ['firewall', 'auth']
      : [];
  const telemetrySources = telemetryTailSources(telemetryKinds, cfg.telemetryDir);
  sources.push(...telemetrySources);
  if (telemetrySources.length > 0) {
    log.info('tailing production telemetry', {
      dir: cfg.telemetryDir,
      sources: telemetrySources.map((s) => s.telemetry),
    });
  }

  tail = new TailManager({
    sources,
    statePath: path.join(cfg.stateDir, 'offsets.json'),
    counters,
    log,
    onLine: (l) => {
      for (const ev of normalizer.normalize({
        source: l.source.kind,
        ...(l.source.telemetry ? { telemetry: l.source.telemetry } : {}),
        decoyId: l.source.decoyId,
        fileKey: path.basename(path.dirname(l.file)) + '/' + path.basename(l.file),
        offset: l.offset,
        text: l.text,
      })) {
        for (const out of aggregator.push(ev)) emit(out);
      }
    },
  });
  tail.start();
  const flushTimer = setInterval(() => {
    for (const ev of aggregator.flush()) emit(ev);
    mints?.save();
  }, 10_000);

  // Heartbeat.
  const hasPostgresLog = (dir: string): boolean => {
    try {
      return fs.readdirSync(dir).some((n) => POSTGRES_LOG.test(n));
    } catch {
      return false;
    }
  };
  const decoyStatus = (): Array<{ decoy_key: string; status: string }> =>
    manifest.decoys.map((d) => {
      const up =
        d.type === 'postgres'
          ? hasPostgresLog(path.join(cfg.logDir, d.id))
          : fs.existsSync(
              d.type === 'ssh'
                ? path.join(cfg.logDir, d.id, 'cowrie.json')
                : d.type === 'redis'
                  ? path.join(cfg.logDir, d.id, 'redis.jsonl')
                  : path.join(cfg.logDir, 'web', 'ds-web.jsonl'),
            );
      return { decoy_key: d.id, status: up ? 'healthy' : 'degraded' };
    });
  const sendHeartbeat = async (): Promise<void> => {
    const s = shipper?.stats();
    const status = await client.heartbeat({
      sensor_id: sensorId,
      applied_policy_version: policy.appliedVersion,
      stats: {
        ...counters.snapshot(),
        ...normalizer.stats(),
        queue_memory: s?.memory ?? 0,
        queue_spool_events: s?.spoolEvents ?? 0,
        tail_lag_bytes: tail?.lagBytes() ?? 0,
      },
      decoys: decoyStatus(),
    });
    if (status === 0 || status >= 400) counters.inc('heartbeat_failures');
  };
  beat = sendHeartbeat;
  const beatTimer = setInterval(() => void sendHeartbeat(), heartbeatMs);
  void sendHeartbeat();
  if (saved) {
    log.info('resumed from saved state', { policy_version: policy.appliedVersion });
    void registering.then(async (r) => {
      if (r.password_salt !== reg.password_salt)
        normalizer = await normalizerWith(r.password_salt ?? '');
      void sendHeartbeat();
    });
  }

  let stopping = false;
  const shutdown = async (sig: string): Promise<void> => {
    if (stopping) return;
    stopping = true;
    log.info('shutting down', { signal: sig });
    clearInterval(beatTimer);
    clearInterval(flushTimer);
    poller.stop();
    await tail?.stop();
    for (const ev of aggregator.flush(Date.now() + 120_000)) emit(ev);
    await shipper?.stop(5000);
    tail?.commit();
    mints?.save();
    await localApi.stop();
    process.exit(0);
  };
  process.on('SIGTERM', () => void shutdown('SIGTERM'));
  process.on('SIGINT', () => void shutdown('SIGINT'));
}

main().catch((err) => {
  process.stderr.write(`ds-agent: fatal: ${(err as Error).message}\n`);
  process.exit(1);
});
