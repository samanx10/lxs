#!/usr/bin/env node
/**
 * demo.mjs — brings the whole Falsedoor demo up, in order, and checks each step.
 *
 *   node scripts/demo.mjs up        build images, start everything, verify the chain
 *   node scripts/demo.mjs status    what is running and healthy
 *   node scripts/demo.mjs down      stop the containers
 *
 * Flags for `up`:
 *   --dev           serve the dashboard with `next dev` (hot reload, 5-20x slower)
 *   --no-images     skip the Docker image build (they are already built)
 *   --no-sensors    platform + dashboard only, no decoy containers
 *   --no-attacker   skip the attacker console
 *
 * The decoy containers need Docker. Everything else runs on the host.
 */
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const EXAMPLE = join(ROOT, 'examples/acme-shop');
const PLATFORM_COMPOSE = join(ROOT, 'infra/platform/docker-compose.platform.yml');
let API = process.env.API_URL ?? 'http://localhost:8081';
const DEV_KEY = 'ds_dev_0000000000000000000000000000000000000000';
// attacker-api now requires a control token on /run, /http, /ssh and /reset.
// Both processes must get the same value or every scenario click 401s while
// /health still reports healthy. Override with ATTACKER_API_TOKEN.
const ATTACKER_TOKEN = process.env.ATTACKER_API_TOKEN ?? 'demo-local-attacker-control-token';
const DEMO_EMAIL = process.env.FALSEDOOR_DEMO_EMAIL ?? 'demo@falsedoor.example';
// Log in by email by default: it is unique and survives DB volumes that predate the
// `demo-analyst` username. FALSEDOOR_DEMO_USERNAME still overrides the login identifier.
const DEMO_LOGIN = process.env.FALSEDOOR_DEMO_USERNAME ?? DEMO_EMAIL;
const DEMO_PASSWORD = process.env.FALSEDOOR_DEMO_PASSWORD ?? 'demo1234';
const WIN = process.platform === 'win32';
const npm = WIN ? 'npm.cmd' : 'npm';
const pnpm = WIN ? 'pnpm.cmd' : 'pnpm';

const cmd = process.argv[2] ?? 'up';
const flags = new Set(process.argv.slice(3));

const C = {
  dim: '\x1b[90m',
  ok: '\x1b[32m',
  warn: '\x1b[33m',
  bad: '\x1b[31m',
  b: '\x1b[1m',
  r: '\x1b[0m',
};
const step = (s) => console.log(`\n${C.b}> ${s}${C.r}`);
const ok = (s) => console.log(`  ${C.ok}OK${C.r}   ${s}`);
const warn = (s) => console.log(`  ${C.warn}WARN${C.r} ${s}`);
const fail = (s) => console.log(`  ${C.bad}FAIL${C.r} ${s}`);
const note = (s) => console.log(`  ${C.dim}${s}${C.r}`);

function run(bin, args, opts = {}) {
  return spawnSync(bin, args, {
    stdio: opts.quiet ? 'pipe' : 'inherit',
    shell: WIN,
    encoding: 'utf8',
    ...opts,
  });
}

function parsePids(output = '') {
  return output
    .trim()
    .split(/\s+/)
    .filter(Boolean)
    .map(Number)
    .filter((pid) => Number.isSafeInteger(pid) && pid > 0);
}

function canListen(port) {
  return new Promise((resolve) => {
    const server = createServer();
    server.once('error', () => resolve(false));
    server.listen({ port, host: '0.0.0.0', exclusive: true }, () => {
      server.close(() => resolve(true));
    });
  });
}

async function prepareApiPort() {
  if (await httpOk(`${API}/healthz`)) return Number(new URL(API).port || 8081);
  const current = new URL(API);
  const requested = Number(current.port || 8081);
  if (await canListen(requested)) return requested;
  if (process.env.API_URL)
    throw new Error(`API_URL port ${requested} is occupied and the API is not healthy`);
  for (let port = requested + 1; port <= requested + 20; port++) {
    if (await canListen(port)) {
      current.port = String(port);
      API = current.origin;
      note(`port ${requested} is occupied; using API port ${port}`);
      return port;
    }
  }
  throw new Error(`No free API port found between ${requested} and ${requested + 20}`);
}

function clearStalePort(port) {
  const pids = [];

  if (WIN) {
    const out = run(
      'powershell',
      [
        '-NoProfile',
        '-Command',
        `Get-NetTCPConnection -LocalPort ${port} -State Listen -ErrorAction SilentlyContinue | Select-Object -ExpandProperty OwningProcess -Unique`,
      ],
      // Keep PowerShell's `|` inside its own command instead of letting cmd.exe consume it.
      { quiet: true, shell: false },
    );
    pids.push(...parsePids(out.stdout));
  } else {
    const hasLsof = run('lsof', ['-ti', `tcp:${port}`], { quiet: true });
    if (hasLsof.stdout) {
      pids.push(...parsePids(hasLsof.stdout));
    } else {
      const hasFuser = run('fuser', [`${port}/tcp`], { quiet: true });
      pids.push(...parsePids(hasFuser.stdout));
    }
  }

  if (!pids.length) return false;

  note(
    `releasing port ${port} from stale process${pids.length > 1 ? 'es' : ''}: ${pids.join(', ')}`,
  );
  for (const pid of [...new Set(pids)]) {
    if (WIN) run('taskkill', ['/PID', String(pid), '/F'], { quiet: true });
    else run('kill', ['-9', String(pid)], { quiet: true });
  }
  return true;
}

function detach(name, bin, args, cwd, env) {
  const child = spawn(bin, args, {
    cwd,
    shell: WIN,
    detached: !WIN,
    stdio: 'ignore',
    env: { ...process.env, ...env },
  });
  child.unref();
  note(`${name} started (pid ${child.pid})`);
}

async function waitFor(label, check, seconds = 60) {
  for (let i = 0; i < seconds; i++) {
    if (await check()) {
      ok(`${label} (after ${i}s)`);
      return true;
    }
    await new Promise((r) => setTimeout(r, 1000));
  }
  fail(`${label} did not come up within ${seconds}s`);
  return false;
}

const httpOk = (url, init) =>
  fetch(url, { signal: AbortSignal.timeout(2000), ...init })
    .then((r) => r.ok)
    .catch(() => false);

let auth = { headers: {} };

const dockerUp = () => run('docker', ['info'], { quiet: true }).status === 0;

/**
 * Environment for the dashboard. FALSEDOOR_* are read per request by app/api/config/route.js,
 * so they work the same whether the build happened here or on a CI box. The
 * NEXT_PUBLIC_* twins are the pre-boot defaults baked into the bundle.
 */
const dashEnv = () => ({
  FALSEDOOR_API_URL: API,
  FALSEDOOR_PROJECT_ID: process.env.FALSEDOOR_PROJECT_ID ?? '',
  NEXT_PUBLIC_API_URL: API,
  NEXT_PUBLIC_PROJECT_ID: process.env.FALSEDOOR_PROJECT_ID ?? '',
});

/** True when the Postgres container actually publishes 5432 to the host. */
function hostPortBound() {
  const r = run('docker', ['compose', '-f', PLATFORM_COMPOSE, 'port', 'postgres', '5432'], {
    quiet: true,
  });
  return r.status === 0 && (r.stdout ?? '').trim().length > 0;
}

/** Keep a user's Settings-created key while making this local demo point at its API. */
function configureAgentEnv() {
  const envFile = join(EXAMPLE, '.env.falsedoor');
  const lines = existsSync(envFile) ? readFileSync(envFile, 'utf8').split(/\r?\n/) : [];
  const getEnvValue = (name) => {
    const line = lines.find((entry) => entry.startsWith(`${name}=`));
    return line?.slice(name.length + 1).trim() ?? '';
  };
  const set = (name, value, force = false) => {
    const i = lines.findIndex((entry) => entry.startsWith(`${name}=`));
    if (i < 0) lines.push(`${name}=${value}`);
    else if (force || !lines[i].slice(name.length + 1).trim()) lines[i] = `${name}=${value}`;
  };

  const existingKey = getEnvValue('FALSEDOOR_INGEST_KEY');
  const key = existingKey || DEV_KEY;
  set('FALSEDOOR_INGEST_KEY', key);
  const apiPort = new URL(API).port || '8081';
  set(
    'FALSEDOOR_ENDPOINT',
    process.env.FALSEDOOR_ENDPOINT ?? `http://host.docker.internal:${apiPort}`,
    true,
  );
  writeFileSync(envFile, `${lines.filter((line, i) => line || i < lines.length - 1).join('\n')}\n`);
  return { key, isCustomKey: key !== DEV_KEY };
}

async function resolveProject() {
  const login = await fetch(`${API}/v1/auth/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ identifier: DEMO_LOGIN, password: DEMO_PASSWORD }),
  }).catch(() => null);
  if (!login?.ok) {
    const detail = login ? `HTTP ${login.status}` : 'API connection failed';
    fail(`could not log in as ${DEMO_LOGIN} (${detail})`);
    return null;
  }
  const cookies = login.headers.getSetCookie?.() ?? [login.headers.get('set-cookie') ?? ''];
  const session = cookies
    .map((cookie) => cookie.split(';', 1)[0])
    .find((cookie) => cookie.startsWith('ds_session='));
  if (!session) {
    fail('API login succeeded but did not return a session cookie');
    return null;
  }
  auth = { headers: { cookie: session } };
  if (process.env.FALSEDOOR_PROJECT_ID) return process.env.FALSEDOOR_PROJECT_ID;
  const r = await fetch(`${API}/v1/projects`, auth).catch(() => null);
  if (!r?.ok) {
    fail(
      `could not list projects for ${DEMO_EMAIL} (${r ? `HTTP ${r.status}` : 'API connection failed'})`,
    );
    return null;
  }
  const body = await r.json();
  const list = body.items ?? body.projects ?? [];
  return (list.find((p) => p.slug === 'acme-shop') ?? list[0])?.id ?? null;
}

// ------------------------------------------------------------------ up

async function up() {
  console.log(`${C.b}Falsedoor demo${C.r}`);

  step('Checking Docker');
  if (!dockerUp()) {
    fail('Docker is not running. Start Docker Desktop, then re-run.');
    process.exit(1);
  }
  ok('docker daemon reachable');

  step('Starting Postgres');
  run('docker', ['compose', '-f', PLATFORM_COMPOSE, 'up', '-d', 'postgres']);
  // Readiness means "reachable from the host on the published port", not just
  // "the container is running". A container that lost its port binding (a stale
  // stack held 5432 when it first started) is healthy inside and useless outside,
  // so check the binding and recreate once if it is missing.
  const pgUser = process.env.POSTGRES_USER ?? 'falsedoor';
  const pgReachable = () =>
    run(
      'docker',
      ['compose', '-f', PLATFORM_COMPOSE, 'exec', '-T', 'postgres', 'pg_isready', '-U', pgUser],
      {
        quiet: true,
      },
    ).status === 0 && hostPortBound();
  if (!(await waitFor('Postgres accepting connections', async () => pgReachable(), 45))) {
    warn('recreating the Postgres container (its host port is probably not published)');
    run('docker', ['compose', '-f', PLATFORM_COMPOSE, 'up', '-d', '--force-recreate', 'postgres']);
    if (!(await waitFor('Postgres accepting connections', async () => pgReachable(), 60))) {
      fail('Postgres never became reachable on 5432 — is another container holding the port?');
      note('check: docker ps --filter publish=5432');
      process.exit(1);
    }
  }

  step('Migrating and seeding');
  if (!existsSync(join(ROOT, '.env'))) {
    writeFileSync(join(ROOT, '.env'), readFileSync(join(ROOT, '.env.example'), 'utf8'));
    note('.env created from .env.example');
  }
  run(pnpm, ['--filter', '@falsedoor/api', 'db:migrate'], { cwd: ROOT });
  run(pnpm, ['--filter', '@falsedoor/api', 'db:seed'], { cwd: ROOT });
  let apiPort;
  try {
    apiPort = await prepareApiPort();
  } catch (err) {
    fail(err instanceof Error ? err.message : String(err));
    process.exit(1);
  }
  const agentConfig = configureAgentEnv();
  if (agentConfig.isCustomKey) {
    note('preserving the configured ingest key; the API assigns its events to that key’s project');
  }

  step('Starting the platform API');
  if (!(await httpOk(`${API}/healthz`))) {
    detach('api', pnpm, ['--filter', '@falsedoor/api', 'dev'], ROOT, { PORT: String(apiPort) });
  }
  if (!(await waitFor(`API ready at ${API}`, () => httpOk(`${API}/readyz`), 60))) process.exit(1);

  const projectId = agentConfig.isCustomKey ? null : await resolveProject();
  if (!agentConfig.isCustomKey && !projectId) {
    fail('could not resolve the demo project — did the seed run?');
    process.exit(1);
  }
  if (projectId) ok(`demo project = ${projectId}`);

  // The dashboard is served from a PRODUCTION build by default. `next dev` compiles
  // each route the first time it is opened, which costs 0.6-2.6 s per screen — in
  // front of whoever is watching. Production serves the same screens in 120-290 ms.
  // Pass --dev when you are actually editing the dashboard and want hot reload.
  const dashDir = join(ROOT, 'apps/dashboard');
  const devMode = flags.has('--dev');

  if (!(await httpOk('http://localhost:3000'))) {
    if (devMode) {
      step('Starting the SOC dashboard (dev mode — slower, hot reload)');
      detach('dashboard', npm, ['run', 'dev'], dashDir, dashEnv(projectId));
    } else {
      step('Building the SOC dashboard');
      if (!existsSync(join(dashDir, 'node_modules'))) {
        note('npm install in apps/dashboard');
        run(npm, ['install'], { cwd: dashDir, quiet: true });
      }
      if (
        run(npm, ['run', 'build'], { cwd: dashDir, env: { ...process.env, ...dashEnv() } })
          .status !== 0
      ) {
        fail('dashboard build failed — falling back to dev mode');
        detach('dashboard', npm, ['run', 'dev'], dashDir, dashEnv());
      } else {
        ok('production build ready');
        step('Starting the SOC dashboard');
        detach('dashboard', npm, ['run', 'start'], dashDir, dashEnv());
      }
    }
  } else {
    step('Starting the SOC dashboard');
    note('something is already serving :3000 — leaving it alone');
  }
  await waitFor('Dashboard at http://localhost:3000', () => httpOk('http://localhost:3000'), 180);

  if (!flags.has('--no-sensors') && !(await sensors(projectId, agentConfig.isCustomKey)))
    process.exit(1);
  if (!flags.has('--no-attacker')) await attacker();

  banner(projectId, agentConfig.isCustomKey);
}

// ------------------------------------------------------------- sensors

/** Absolute path of the built `falsedoor` CLI, read from sdk/falsedoor/package.json "bin". */
function falsedoorCliEntry() {
  const pkgDir = join(ROOT, 'sdk/falsedoor');
  const { bin } = JSON.parse(readFileSync(join(pkgDir, 'package.json'), 'utf8'));
  const rel = typeof bin === 'string' ? bin : bin?.falsedoor;
  const entry = rel ? join(pkgDir, rel) : null;
  return entry && existsSync(entry) ? entry : null;
}

async function sensors(projectId, customKey = false) {
  step('Building the decoy images');
  if (flags.has('--no-images')) {
    note('skipped (--no-images)');
  } else {
    const images = [
      ['images/agent.Dockerfile', 'falsedoor/agent:0.1.0'],
      ['images/decoy-web.Dockerfile', 'falsedoor/decoy-web:0.1.0'],
      ['images/cowrie-personas.Dockerfile', 'falsedoor/cowrie-personas:0.1.0'],
      ['images/redis-decoy.Dockerfile', 'falsedoor/decoy-redis:0.1.0'],
      ['images/postgres-decoy.Dockerfile', 'falsedoor/decoy-postgres:0.1.0'],
    ];
    for (const [file, tag] of images) {
      note(`building ${tag}`);
      if (run('docker', ['build', '-f', file, '-t', tag, '.'], { cwd: ROOT }).status !== 0) {
        fail(`image build failed: ${tag}`);
        note('the platform and dashboard are still up — drive the demo with `pnpm demo:simulate`');
        return;
      }
    }
    ok('sensor images built');
  }

  step('Building the Falsedoor CLI from the workspace sources');
  if (run(pnpm, ['--filter', 'falsedoor', 'build'], { cwd: ROOT }).status !== 0) {
    fail('Falsedoor CLI build failed');
    return false;
  }

  step('Generating the decoy stack from decoy.config.ts');
  ok('.env.falsedoor key preserved and local API endpoint configured');
  // Run the CLI entry directly instead of `npx falsedoor`: on a fresh clone the bin target
  // (sdk/falsedoor/dist) did not exist at `pnpm install` time, so pnpm never linked
  // examples/acme-shop/node_modules/.bin/falsedoor and `npx falsedoor` fails on Windows.
  const cli = falsedoorCliEntry();
  if (!cli) {
    fail('Falsedoor CLI entry not found in sdk/falsedoor/dist — did the build step succeed?');
    return false;
  }
  if (run(process.execPath, [cli, 'build'], { cwd: EXAMPLE, shell: false }).status !== 0) {
    fail('`falsedoor build` failed');
    return false;
  }

  step('Starting the shop app and its decoys');
  const composeEnv = {
    ...process.env,
    SHOP_NODE_ENV: 'development',
    // Local demo only: lets the attacker console choose its source IP.
    // The SDK refuses to honour it when NODE_ENV=production.
    DS_DEV_SIM: '1',
    FALSEDOOR_AGENT_IMAGE: 'falsedoor/agent:0.1.0',
    FALSEDOOR_WEB_IMAGE: 'falsedoor/decoy-web:0.1.0',
    FALSEDOOR_COWRIE_IMAGE: 'falsedoor/cowrie-personas:0.1.0',
    FALSEDOOR_REDIS_IMAGE: 'falsedoor/decoy-redis:0.1.0',
    FALSEDOOR_POSTGRES_IMAGE: 'falsedoor/decoy-postgres:0.1.0',
  };
  const r = run(
    'docker',
    ['compose', '-f', 'docker-compose.yml', '-f', 'falsedoor.compose.yml', 'up', '-d', '--build'],
    { cwd: EXAMPLE, env: composeEnv },
  );
  if (r.status !== 0) {
    fail('the decoy stack did not start — see the compose output above');
    note('the platform and dashboard are still up — drive the demo with `pnpm demo:simulate`');
    return false;
  }
  step('Reloading the agent with the current .env.falsedoor key');
  const agentRestart = run(
    'docker',
    [
      'compose',
      '-f',
      'docker-compose.yml',
      '-f',
      'falsedoor.compose.yml',
      'up',
      '-d',
      '--force-recreate',
      'ds-agent',
    ],
    { cwd: EXAMPLE, env: composeEnv },
  );
  if (agentRestart.status !== 0) {
    fail('could not restart the agent with the configured ingest key');
    return false;
  }
  const shopReady = await waitFor(
    'Shop app at http://localhost:3001',
    () => httpOk('http://localhost:3001/health'),
    90,
  );
  if (!shopReady) return false;

  step('Checking agent registration with the platform');
  const agentRegistered = await waitFor(
    'agent authenticated and registered',
    async () => {
      const logs = run(
        'docker',
        [
          'compose',
          '-f',
          'docker-compose.yml',
          '-f',
          'falsedoor.compose.yml',
          'logs',
          '--no-color',
          '--tail=100',
          'ds-agent',
        ],
        { cwd: EXAMPLE, quiet: true },
      );
      return logs.status === 0 && /"msg":"registered"/.test(logs.stdout ?? '');
    },
    45,
  );
  if (!agentRegistered) {
    fail(
      'the agent did not register; check the ingest key and FALSEDOOR_ENDPOINT in examples/acme-shop/.env.falsedoor',
    );
    return false;
  }

  if (customKey) {
    note('the ingest key selects the project; sign in as that project’s owner to view its events');
    return true;
  }

  step('Thin-slice check: does a decoy hit reach the platform?');
  const probeStartedAt = new Date().toISOString();
  await fetch('http://localhost:3001/.env').catch(() => {});
  const landed = await waitFor(
    'decoy event stored',
    async () => {
      const since = encodeURIComponent(probeStartedAt);
      const res = await fetch(
        `${API}/v1/projects/${projectId}/events?since=${since}&limit=20`,
        auth,
      ).catch(() => null);
      if (!res?.ok) return false;
      const body = await res.json();
      return (body.items ?? []).some((e) => e.is_decoy);
    },
    45,
  );
  if (!landed) {
    fail(
      'no decoy event reached the local project — check the agent endpoint/key and `docker compose logs ds-agent`',
    );
    return false;
  }
  return true;
}

// ------------------------------------------------------------ attacker

async function attacker() {
  step('Starting the attacker console');
  const api = join(ROOT, 'attacker-demo/attacker-api');
  const web = join(ROOT, 'attacker-demo/attacker-web');

  for (const dir of [api, web]) {
    if (!existsSync(join(dir, 'node_modules'))) {
      note(`npm install in ${dir.replace(ROOT, '.')}`);
      run(npm, ['install'], { cwd: dir, quiet: true });
    }
  }

  if (!(await httpOk('http://localhost:6060/health'))) {
    detach('attacker-api', npm, ['start'], api, {
      ATTACK_MODE: 'live',
      TARGET_APP_URL: 'http://localhost:3001',
      TARGET_SSH_HOST: 'localhost',
      TARGET_SSH_PORT: '2222',
      ALLOW_TARGETS: 'localhost,127.0.0.1',
      ATTACKER_API_TOKEN: ATTACKER_TOKEN,
      PLATFORM_URL: API,
      PLATFORM_KEY: DEV_KEY,
    });
  }
  await waitFor(
    'attacker-api at http://localhost:6060',
    () => httpOk('http://localhost:6060/health'),
    45,
  );

  if (!(await httpOk('http://localhost:3002'))) {
    detach('attacker-web', npm, ['run', 'dev'], web, {
      ATTACKER_API_URL: 'http://127.0.0.1:6060',
      ATTACKER_API_TOKEN: ATTACKER_TOKEN,
    });
  }
  await waitFor(
    'attacker console at http://localhost:3002',
    () => httpOk('http://localhost:3002'),
    120,
  );

  const control = await fetch('http://localhost:3002/api/attacker/http', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: '{}',
  }).catch(() => null);
  if (control?.status !== 400) {
    fail('attacker console could not authenticate to attacker-api through its server-side proxy');
    process.exit(1);
  }
  ok('attacker console control channel authenticated');
}

// -------------------------------------------------------------- status

async function status() {
  console.log(`${C.b}Falsedoor demo — status${C.r}\n`);
  const checks = [
    [
      'Postgres',
      async () =>
        (
          run('docker', ['compose', '-f', PLATFORM_COMPOSE, 'ps', '-q', 'postgres'], {
            quiet: true,
          }).stdout ?? ''
        ).trim().length > 0,
    ],
    [`Platform API       :${new URL(API).port || 8081}`, () => httpOk(`${API}/readyz`)],
    ['SOC dashboard      :3000', () => httpOk('http://localhost:3000')],
    ['Shop app + decoys  :3001', () => httpOk('http://localhost:3001')],
    ['Attacker API       :6060', () => httpOk('http://localhost:6060/health')],
    ['Attacker console   :3002', () => httpOk('http://localhost:3002')],
  ];
  for (const [label, check] of checks) {
    if (await check()) ok(label);
    else warn(`${label} — not running`);
  }

  const pid = await resolveProject();
  if (!pid) return;
  const r = await fetch(`${API}/v1/projects/${pid}/incidents?limit=100`, auth).catch(() => null);
  if (!r?.ok) return;
  const items = (await r.json()).items ?? [];
  const by = (s) => items.filter((i) => i.severity === s).length;
  console.log(
    `\n  incidents: ${items.length} total · ${by('critical')} critical · ${by('high')} high · ` +
      `${by('medium')} medium · ${by('low')} low`,
  );
}

// ---------------------------------------------------------------- down

function down() {
  step('Stopping the decoy stack');
  run('docker', ['compose', '-f', 'docker-compose.yml', '-f', 'falsedoor.compose.yml', 'down'], {
    cwd: EXAMPLE,
  });
  step('Stopping Postgres');
  run('docker', ['compose', '-f', PLATFORM_COMPOSE, 'down']);
  const ports = [Number(new URL(API).port || 8081), 3000, 3001, 3002, 6060];
  for (const port of ports) clearStalePort(port);
  note(
    'The API, dashboard and attacker console were started detached — close their windows or kill those node processes.',
  );
}

function banner(projectId, customKey = false) {
  console.log(`
${C.b}Everything is up.${C.r}

  SOC dashboard       ${C.b}http://localhost:3000${C.r}
  Attacker console    ${C.b}http://localhost:3002${C.r}
  Shop (the real app) http://localhost:3001
  Platform API        ${API}   ·  ${customKey ? 'project selected by ingest key' : `project ${projectId}`}

${C.b}The three-beat demo${C.r}  (docs/DEMO-SCRIPT.md has the words)
  1. Attacker console -> Run ${C.b}noise${C.r}         dashboard labels it Noise, suppressed, nobody paged
  2. Attacker console -> Run ${C.b}ps-attacker${C.r}   one incident climbs Low -> ... -> CRITICAL
  3. Dashboard -> ${C.b}Block source${C.r}             the next attacker request is refused

  No containers? Drive the same chain from the simulator:
    ${C.b}pnpm demo:simulate${C.r}
`);
}

switch (cmd) {
  case 'up':
    await up();
    break;
  case 'status':
    await status();
    break;
  case 'down':
    down();
    break;
  default:
    console.log('usage: node scripts/demo.mjs [up|status|down]');
    process.exit(2);
}
