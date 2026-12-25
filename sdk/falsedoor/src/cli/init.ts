import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline/promises';
import { MAX_TRUSTED_HOPS } from '../config.js';
import { FalsedoorConfigError } from '../errors.js';
import { isPresetName, PRESET_NAMES, PRESETS, type PresetName } from '../presets/index.js';
import { CONFIG_CANDIDATES } from './build.js';
import { DOCKERIGNORE_ENTRIES, readText } from './dockerignore.js';

/**
 * Where agents send events unless told otherwise (`--endpoint`, env FALSEDOOR_ENDPOINT, or an existing
 * FALSEDOOR_ENDPOINT in .env.falsedoor win, in that order).
 * TODO(owner): confirm the hosted API URL before the first public release; this is a placeholder.
 */
export const DEFAULT_ENDPOINT = 'https://api.falsedoor.example';

/** The env file the generated compose hands to ds-agent (`env_file: [.env.falsedoor]`). The only place the key lives. */
export const ENV_FILE = '.env.falsedoor';

export const GITIGNORE_ENTRIES = [ENV_FILE, '.falsedoor/secrets/'];

/** Same shape the API accepts (plugins/bearer-key.ts). */
export const KEY_PATTERN = /^ds_[a-z]+_[A-Za-z0-9]{8,}$/;
/** The value the .example file ships with; never a real key. */
export const PLACEHOLDER_KEY = 'ds_live_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx';

export interface InitOptions {
  cwd: string;
  service: string;
  force?: boolean;
  preset?: string;
  /** --endpoint */
  endpoint?: string;
  /** --key (also read from env FALSEDOOR_INGEST_KEY). */
  key?: string;
  /** --trust-proxy: how many reverse proxies sit in front of the app. */
  trustProxy?: string;
  /** Asks how many proxies are in front of the app. Injected by tests. */
  promptProxies?: () => Promise<string>;
  /** Prompt for the key when none was given. Defaults to "stdin and stdout are TTYs". */
  interactive?: boolean;
  /** Reads the key without echoing it. Injected by tests. */
  promptKey?: () => Promise<string>;
  env?: NodeJS.ProcessEnv;
  log?: (msg: string) => void;
}

export function configTemplate(service: string): string {
  return `// decoy.config.ts — declares your decoys. Nothing here is secret: commit this file.
import { Falsedoor } from 'falsedoor';

const t = new Falsedoor({
  service: '${service}',          // the app's service name in docker-compose.yml
  mode: 'enforce',          // 'monitor' never blocks, even if the platform asks
  // Behind a reverse proxy? Either count the proxies in front of the app (only if the app is
  // unreachable except through them) or list their addresses. Never true: X-Forwarded-For is
  // client-controlled, so true would let attackers pick their own IP.
  // trustProxy: 1,              // one proxy (nginx, a load balancer) in front of the app
  // trustProxy: ['loopback'],   // or: the proxies' addresses ('loopback' | 'uniquelocal' | CIDRs)
  // allowlist: ['10.0.0.0/8'],  // your own scanners and uptime monitors (never 0.0.0.0/0)
  // telemetry: { dir: './telemetry' }, // firewall.jsonl / auth.jsonl for the agent to tail
});

// Web decoys: the second argument is a path on your own domain.
t.create('web-admin', '/admin', { brand: 'My App', acceptCredentials: [['admin', 'admin']], panel: 'customers' });
t.create('web-bait', '/.env'); // template inferred from the path
t.create('web-bait', '/backup.sql');

// Network decoys: the second argument is a host port (move the real sshd to another port first).
// t.create('ssh', 22, { persona: 'db-backup', hostname: 'db-backup-01', credentials: 'weak-defaults' });

// Real routes worth naming in alerts.
// t.asset('/api/payments/*', { name: 'Payments API', criticality: 'critical' });

// A fake key in the same format as your real keys; planted in /.env and on the SSH box.
// t.honeytokens({ apiKey: { header: 'authorization', prefix: 'myapp_live_' } });

export default t;
`;
}

export function envExample(endpoint = DEFAULT_ENDPOINT): string {
  return `# ${ENV_FILE}  (git-ignored; paste the key from the dashboard)
FALSEDOOR_INGEST_KEY=${PLACEHOLDER_KEY}
FALSEDOOR_ENDPOINT=${endpoint}
`;
}

/** @deprecated kept for callers of 0.1.x; use envExample(). */
export const ENV_EXAMPLE = envExample();

/** Parses KEY=value lines (no interpolation, optional quotes). */
export function parseEnvFile(text: string): Map<string, string> {
  const out = new Map<string, string>();
  for (const line of text.split(/\r?\n/)) {
    const m = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/.exec(line);
    if (!m) continue;
    let v = (m[2] as string).trim();
    if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'")))
      v = v.slice(1, -1);
    out.set(m[1] as string, v);
  }
  return out;
}

/** Sets KEY=value in an env file's text, replacing an existing line or appending one. */
export function upsertEnv(text: string, key: string, value: string): string {
  const re = new RegExp(`^\\s*(?:export\\s+)?${key}\\s*=.*$`, 'm');
  if (re.test(text)) return text.replace(re, `${key}=${value}`);
  const sep = text.length > 0 && !text.endsWith('\n') ? '\n' : '';
  return `${text}${sep}${key}=${value}\n`;
}

/** The endpoint is used inside the ds-agent container, where localhost is the container itself. */
export function isLocalhostUrl(url: string): boolean {
  try {
    const h = new URL(url).hostname;
    return h === 'localhost' || h === '[::1]' || h === '0.0.0.0' || /^127\./.test(h);
  } catch {
    return false;
  }
}
export const LOCALHOST_HINT =
  'ds-agent runs in a container, where localhost is the container itself. For a platform on this ' +
  'machine use --endpoint http://host.docker.internal:8080';

export function isPlaceholderKey(v: string | undefined): boolean {
  return !v || v === PLACEHOLDER_KEY || /^ds_live_x+$/.test(v);
}

function appendIgnore(file: string, entries: string[]): string[] {
  const existing = fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : '';
  const lines = new Set(existing.split(/\r?\n/).map((l) => l.trim()));
  const missing = entries.filter((e) => !lines.has(e));
  if (missing.length > 0) {
    const prefix = existing.length > 0 && !existing.endsWith('\n') ? '\n' : '';
    fs.appendFileSync(
      file,
      `${prefix}${existing.length > 0 ? '\n' : ''}# falsedoor\n${missing.join('\n')}\n`,
    );
  }
  return missing;
}

/**
 * Reads one line from a TTY without echoing it (raw mode). Handles paste, backspace, Ctrl-C.
 */
export function promptHidden(
  question: string,
  input: NodeJS.ReadStream = process.stdin,
  output: NodeJS.WriteStream = process.stdout,
): Promise<string> {
  return new Promise((resolve, reject) => {
    output.write(question);
    const wasRaw = input.isRaw;
    input.setRawMode?.(true);
    input.setEncoding('utf8');
    input.resume();
    let buf = '';
    const finish = (err?: Error): void => {
      input.off('data', onData);
      input.setRawMode?.(wasRaw ?? false);
      input.pause();
      output.write('\n');
      if (err) reject(err);
      else resolve(buf.trim());
    };
    const onData = (chunk: string): void => {
      for (const ch of chunk) {
        if (ch === '\r' || ch === '\n' || ch === '\u0004' || ch === '\u0003') {
          finish(ch === '\u0003' ? new Error('cancelled') : undefined);
          return;
        }
        if (ch === '\u007f' || ch === '\b') buf = buf.slice(0, -1);
        else if (ch >= ' ') buf += ch;
      }
    };
    input.on('data', onData);
  });
}

/** Reads one visible line from the terminal. */
async function promptLine(question: string): Promise<string> {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  try {
    return await rl.question(question);
  } finally {
    rl.close();
  }
}

function proxyCount(v: string | undefined): number {
  const t = (v ?? '').trim();
  if (/^\d+$/.test(t || '0') && Number(t) <= MAX_TRUSTED_HOPS) return Number(t);
  throw new FalsedoorConfigError(
    'E_TRUST_PROXY',
    `'${t}' is not a number of proxies (0 to ${MAX_TRUSTED_HOPS}).`,
    'Use 0 when clients connect to the app directly, 1 for one nginx, load balancer or CDN in front.',
  );
}

/**
 * The config file to write: the existing one, or decoy.config.ts, or for a package.json project
 * without TypeScript a .cjs / .mjs file that plain Node can load.
 */
export function configFileName(cwd: string): { name: string; exists: boolean } {
  const found = CONFIG_CANDIDATES.find((c) => fs.existsSync(path.join(cwd, c)));
  if (found) return { name: found, exists: true };
  const text = readText(path.join(cwd, 'package.json'));
  if (text === null || fs.existsSync(path.join(cwd, 'tsconfig.json')))
    return { name: 'decoy.config.ts', exists: false };
  let pkg: { type?: string; dependencies?: object; devDependencies?: object } = {};
  try {
    pkg = JSON.parse(text) as typeof pkg;
  } catch {
    /* treat as plain CommonJS */
  }
  const deps = { ...pkg.dependencies, ...pkg.devDependencies };
  if (['typescript', 'tsx', 'ts-node'].some((d) => d in deps))
    return { name: 'decoy.config.ts', exists: false };
  return { name: `decoy.config.${pkg.type === 'module' ? 'mjs' : 'cjs'}`, exists: false };
}

/** Adapts a rendered decoy.config.ts to the file it is written to and the proxies in front of the app. */
function adaptConfig(source: string, name: string, esm: boolean, proxies: number): string {
  let out = source.replaceAll('decoy.config.ts', name);
  if (proxies > 0)
    out = out.replace(
      /^( *)\/\/ trustProxy: 1,.*$/m,
      `$1trustProxy: ${proxies}, // proxies in front`,
    );
  if (esm) return out;
  return out
    .replace(
      "import { Falsedoor } from 'falsedoor';",
      "const { Falsedoor } = require('falsedoor');",
    )
    .replace('export default t;', 'module.exports = t;');
}

function resolvePreset(name: string | undefined): PresetName | undefined {
  if (name === undefined) return undefined;
  if (!isPresetName(name))
    throw new FalsedoorConfigError(
      'E_PRESET_UNKNOWN',
      `unknown preset '${name}'.`,
      `Use one of: ${PRESET_NAMES.join(', ')}.`,
    );
  return name;
}

function checkKey(key: string): string {
  const k = key.trim();
  if (!KEY_PATTERN.test(k))
    throw new FalsedoorConfigError(
      'E_KEY_FORMAT',
      'that does not look like an ingest key (expected ds_live_ followed by letters and digits).',
      'Copy it again from the dashboard: Settings → Ingest keys.',
    );
  return k;
}

export async function runInit(opts: InitOptions): Promise<number> {
  const log = opts.log ?? console.log;
  const env = opts.env ?? process.env;
  const preset = resolvePreset(opts.preset);

  const interactive = opts.interactive ?? Boolean(process.stdin.isTTY && process.stdout.isTTY);
  let proxies = proxyCount(opts.trustProxy);
  const { name: cfgName, exists } = configFileName(opts.cwd);
  const pkgType = /"type"\s*:\s*"module"/.test(readText(path.join(opts.cwd, 'package.json')) ?? '');
  const esm = cfgName.endsWith('.js') ? pkgType : !cfgName.endsWith('.cjs');
  if (exists && !opts.force) {
    log(`  ${cfgName} already exists, leaving it alone (use --force to overwrite)`);
  } else {
    if (interactive && opts.trustProxy === undefined) {
      log('  How many reverse proxies are in front of the app (nginx, a load balancer, a CDN)?');
      log('  Without this, all visitors share the proxy address and none of them can be blocked.');
      proxies = proxyCount(await (opts.promptProxies ?? (() => promptLine('  Proxies [0]: ')))());
    }
    const source = preset ? PRESETS[preset].render(opts.service) : configTemplate(opts.service);
    fs.writeFileSync(path.join(opts.cwd, cfgName), adaptConfig(source, cfgName, esm, proxies));
    if (proxies === 0)
      log(`  ! behind a reverse proxy, load balancer or CDN? Set trustProxy in ${cfgName}`);
    log(
      `  ✔ created ${cfgName}${preset ? ` (preset: ${preset}, ${PRESETS[preset].summary})` : ''}`,
    );
  }

  // .gitignore first, so the key never sits in an unignored file even for a moment.
  const added = appendIgnore(path.join(opts.cwd, '.gitignore'), GITIGNORE_ENTRIES);
  if (added.length > 0) log(`  ✔ .gitignore: added ${added.join(', ')}`);
  const kept = appendIgnore(path.join(opts.cwd, '.dockerignore'), DOCKERIGNORE_ENTRIES);
  if (kept.length > 0) log(`  ✔ .dockerignore: added ${kept.join(', ')}`);

  const envPath = path.join(opts.cwd, ENV_FILE);
  let envText = fs.existsSync(envPath) ? fs.readFileSync(envPath, 'utf8') : '';
  const current = parseEnvFile(envText);

  const endpoint = (
    opts.endpoint ??
    env.FALSEDOOR_ENDPOINT ??
    current.get('FALSEDOOR_ENDPOINT') ??
    DEFAULT_ENDPOINT
  ).replace(/\/+$/, '');
  try {
    const u = new URL(endpoint);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') throw new Error('protocol');
  } catch {
    throw new FalsedoorConfigError(
      'E_ENDPOINT_INVALID',
      `'${endpoint}' is not an http(s) URL.`,
      'Pass --endpoint https://your-falsedoor-host',
    );
  }

  let key = opts.key ?? env.FALSEDOOR_INGEST_KEY;
  const haveKey = !isPlaceholderKey(current.get('FALSEDOOR_INGEST_KEY'));
  if (!key && !haveKey && interactive) {
    log('');
    log('  Paste your ingest key (dashboard → Settings → Ingest keys). Input is hidden;');
    log('  press Enter to skip and add it to .env.falsedoor later.');
    const prompt = opts.promptKey ?? (() => promptHidden('  Ingest key: '));
    key = (await prompt()).trim() || undefined;
  }
  if (key) key = checkKey(key);

  const before = envText;
  envText = upsertEnv(envText, 'FALSEDOOR_ENDPOINT', endpoint);
  if (key) envText = upsertEnv(envText, 'FALSEDOOR_INGEST_KEY', key);
  else if (!current.has('FALSEDOOR_INGEST_KEY'))
    envText = upsertEnv(envText, 'FALSEDOOR_INGEST_KEY', PLACEHOLDER_KEY);
  if (envText !== before || !fs.existsSync(envPath)) {
    fs.writeFileSync(envPath, envText, { mode: 0o600 });
    try {
      fs.chmodSync(envPath, 0o600); // writeFileSync's mode only applies on create
    } catch {
      /* best effort (Windows) */
    }
  }
  log(`  ✔ ${ENV_FILE}: FALSEDOOR_ENDPOINT=${endpoint}`);
  if (endpoint === DEFAULT_ENDPOINT)
    log(`  ! ${endpoint} is a placeholder: pass --endpoint with your platform's API URL`);
  else if (isLocalhostUrl(endpoint)) log(`  ! ${LOCALHOST_HINT}`);
  if (key) log(`  ✔ ${ENV_FILE}: ingest key saved (not shown; the file is git-ignored)`);
  else if (haveKey) log(`  ✔ ${ENV_FILE}: keeping the ingest key already there`);
  else
    log(
      `  ! ${ENV_FILE}: no ingest key yet. Paste it as FALSEDOOR_INGEST_KEY=... or run  npx falsedoor init --key <key>`,
    );

  const examplePath = path.join(opts.cwd, `${ENV_FILE}.example`);
  if (!fs.existsSync(examplePath)) {
    fs.writeFileSync(examplePath, envExample(endpoint));
    log(`  ✔ created ${ENV_FILE}.example`);
  }

  log('');
  log(
    esm
      ? `Next: import decoys from './${cfgName.replace(/\.ts$/, '')}' and call app.use(decoys.express()) first, then`
      : `Next: app.use(require('./${cfgName}').express()) first in your server, then`,
  );
  log('  npx falsedoor build     compile the config into falsedoor.compose.yml');
  log('  npx falsedoor doctor    check Docker, ports, the key and the endpoint before you start');
  return 0;
}
