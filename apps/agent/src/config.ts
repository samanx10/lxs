import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const AGENT_VERSION = '0.1.0';

export interface AgentConfig {
  /** The platform credential. Held in memory only; never logged, never written to disk, never forwarded. */
  key: string;
  endpoint: string;
  runDir: string;
  logDir: string;
  stateDir: string;
  manifestPath: string;
  honeytokensPath: string;
  commonCredsPath: string;
  hostname: string;
  /** LXS_SENSOR_HOSTNAME was set: use it as is. */
  hostnameFromEnv: boolean;
  markSimulated: boolean;
  /** Directory with production firewall.jsonl / auth.jsonl (mounted by `lxs build` when declared). */
  telemetryDir: string;
  /** LXS_TELEMETRY_DIR was set explicitly: tail both files even if the manifest does not declare them. */
  telemetryFromEnv: boolean;
  /** Overrides from the platform's register response may replace these. */
  heartbeatSeconds: number;
  policyPollSeconds: number;
  maxBatch: number;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): AgentConfig {
  const key = env.LXS_INGEST_KEY?.trim() ?? '';
  const endpoint = (env.LXS_ENDPOINT ?? '').trim().replace(/\/+$/, '');
  if (!key) throw new Error('LXS_INGEST_KEY is not set (put it in .env.lxs)');
  if (!endpoint) throw new Error('LXS_ENDPOINT is not set (put it in .env.lxs)');
  if (!/^https?:\/\//.test(endpoint))
    throw new Error('LXS_ENDPOINT must start with http:// or https://');
  return {
    key,
    endpoint,
    runDir: env.LXS_RUN_DIR ?? '/run/lxs',
    logDir: env.LXS_LOG_DIR ?? '/var/log/lxs',
    stateDir: env.LXS_STATE_DIR ?? '/var/lib/lxs',
    manifestPath: env.LXS_MANIFEST ?? '/etc/lxs/manifest.json',
    honeytokensPath: env.LXS_HONEYTOKENS ?? '/etc/lxs/honeytokens.json',
    commonCredsPath: env.LXS_COMMON_CREDS ?? '/etc/lxs/common-creds.txt',
    hostname: env.LXS_SENSOR_HOSTNAME ?? os.hostname(),
    hostnameFromEnv: Boolean(env.LXS_SENSOR_HOSTNAME),
    markSimulated: env.LXS_MARK_SIMULATED === '1',
    telemetryDir: env.LXS_TELEMETRY_DIR?.trim() || '/var/log/lxs/telemetry',
    telemetryFromEnv: Boolean(env.LXS_TELEMETRY_DIR?.trim()),
    heartbeatSeconds: 30,
    policyPollSeconds: 10,
    maxBatch: 500,
  };
}

/**
 * The name this sensor registers under. A container gets a new hostname every time it is
 * recreated, and the platform tells sensors apart by hostname, so the first one is kept in the
 * state volume. Without it every `docker compose up` after a change would add a sensor.
 */
export function stableHostname(
  cfg: Pick<AgentConfig, 'hostname' | 'hostnameFromEnv' | 'stateDir'>,
): string {
  if (cfg.hostnameFromEnv) return cfg.hostname;
  const file = path.join(cfg.stateDir, 'sensor-hostname');
  try {
    const saved = fs.readFileSync(file, 'utf8').trim();
    if (saved) return saved;
  } catch {
    /* first run */
  }
  try {
    fs.mkdirSync(cfg.stateDir, { recursive: true });
    fs.writeFileSync(file, `${cfg.hostname}\n`);
  } catch {
    /* read-only state dir: the hostname still works for this run */
  }
  return cfg.hostname;
}
