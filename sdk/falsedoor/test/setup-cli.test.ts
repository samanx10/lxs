import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { runBuild } from '../src/cli/build.js';
import { isDockerIgnored } from '../src/cli/dockerignore.js';
import { checkEndpoint, checkImageSecrets, checkProxy, resolveDeps } from '../src/cli/doctor.js';
import { DEFAULT_ENDPOINT, runInit } from '../src/cli/init.js';
import { generateAll } from '../src/generate/index.js';
import { Falsedoor } from '../src/index.js';

const quiet = () => undefined;
const repo = path.resolve(import.meta.dirname, '../../..');
const tmp = (): string => fs.mkdtempSync(path.join(os.tmpdir(), 'fd-cli-'));
const project = (files: Record<string, string>): string => {
  const dir = tmp();
  for (const [f, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, f)), { recursive: true });
    fs.writeFileSync(path.join(dir, f), text);
  }
  return dir;
};
const init = (cwd: string, extra: object = {}) =>
  runInit({ cwd, service: 'app', interactive: false, env: {}, log: quiet, ...extra });

/** `falsedoor` in node_modules, backed by this checkout, for both import and require. */
function linkSdk(dir: string): void {
  const pkg = path.join(dir, 'node_modules', 'falsedoor');
  fs.mkdirSync(pkg, { recursive: true });
  fs.writeFileSync(
    path.join(pkg, 'package.json'),
    JSON.stringify({ name: 'falsedoor', main: 'index.cjs' }),
  );
  const src = path.join(repo, 'sdk/falsedoor/src/index.ts');
  fs.writeFileSync(
    path.join(pkg, 'index.cjs'),
    `module.exports = require(${JSON.stringify(src)});\n`,
  );
}

const CASES: Array<[string, Record<string, string>, string]> = [
  ['CommonJS', { 'package.json': '{}' }, 'decoy.config.cjs'],
  ['ES module', { 'package.json': '{"type":"module"}' }, 'decoy.config.mjs'],
  ['TypeScript', { 'package.json': '{"devDependencies":{"typescript":"5"}}' }, 'decoy.config.ts'],
  ['tsconfig only', { 'package.json': '{}', 'tsconfig.json': '{}' }, 'decoy.config.ts'],
  ['no package.json', {}, 'decoy.config.ts'],
];
for (const [what, files, expected] of CASES) {
  test(`init writes ${expected} for a project with ${what}, and it builds`, async () => {
    const dir = project({ ...files, 'docker-compose.yml': 'services:\n  app:\n    image: app\n' });
    linkSdk(dir);
    for (const preset of [undefined, 'shop']) {
      await init(dir, { preset, force: true, trustProxy: '2' });
      const configs = fs.readdirSync(dir).filter((f) => f.startsWith('decoy.config'));
      assert.deepEqual(configs, [expected]);
      const text = fs.readFileSync(path.join(dir, expected), 'utf8');
      assert.match(text, /^ {2}trustProxy: 2,/m);
      const logs: string[] = [];
      assert.equal(await runBuild({ cwd: dir, log: (m) => logs.push(m) }), 0, logs.join('\n'));
    }
  });
}

test('init asks about proxies only when it writes the config, and refuses nonsense', async () => {
  const dir = tmp();
  let asked = 0;
  const ask = {
    interactive: true,
    promptKey: async () => '',
    promptProxies: async () => String(++asked),
  };
  await init(dir, ask);
  await init(dir, ask);
  assert.equal(asked, 1);
  assert.match(fs.readFileSync(path.join(dir, 'decoy.config.ts'), 'utf8'), /^ {2}trustProxy: 1,/m);
  await assert.rejects(init(tmp(), { trustProxy: 'yes' }), /E_TRUST_PROXY/);
});

test('.dockerignore matching follows Docker: globs, parents, last match wins', () => {
  const f = 'apps/shop/.env.falsedoor';
  for (const ok of ['**/.env.falsedoor', '**/.env*', 'apps', 'apps/*/.env.*', '/apps/shop/', '*'])
    assert.ok(isDockerIgnored(ok, f), ok);
  for (const no of ['.env.falsedoor', '.env*', '# **', '', '**/.env.*\n!**/.env.falsedoor'])
    assert.ok(!isDockerIgnored(no, f), no);
});

test('init keeps secrets out of the app image; build warns and doctor fails when they are not', async () => {
  const dir = project({
    'docker-compose.yml': 'services:\n  app:\n    build: .\n    ports: ["80:80"]\n',
  });
  linkSdk(dir);
  await init(dir);
  const logs: string[] = [];
  await runBuild({ cwd: dir, log: (m) => logs.push(m) });
  assert.doesNotMatch(logs.join('\n'), /dockerignore/);
  const cfg = new Falsedoor({ service: 'app' }).create('web-bait', '/.env').resolve();
  assert.equal(checkImageSecrets(resolveDeps(dir), cfg).status, 'ok');

  fs.writeFileSync(path.join(dir, '.dockerignore'), 'node_modules\n');
  await runBuild({ cwd: dir, log: (m) => logs.push(m) });
  assert.match(logs.join('\n'), /\.env\.falsedoor.*would be copied into the 'app' image/);
  assert.equal(checkImageSecrets(resolveDeps(dir), cfg).status, 'fail');
});

test('doctor: a proxy without trustProxy is a warning; localhost and the placeholder fail', async () => {
  const cfg = (trustProxy: false | number) =>
    new Falsedoor({ service: 'app', trustProxy }).create('web-bait', '/.env').resolve();
  const at = (yaml: string) => resolveDeps(project({ 'docker-compose.yml': yaml }));
  const behind = at(
    'services:\n  app:\n    ports: ["3000:3000"]\n  edge:\n    image: nginx:1.27\n',
  );
  assert.equal(checkProxy(behind, cfg(false)).status, 'warn');
  assert.equal(checkProxy(behind, cfg(1)).status, 'ok');
  assert.equal(checkProxy(at('services:\n  app:\n    image: a\n'), cfg(false)).status, 'warn');
  assert.equal(
    checkProxy(at('services:\n  app:\n    ports: ["80:3000"]\n'), cfg(false)).status,
    'ok',
  );
  const d = resolveDeps(tmp(), { http: async () => ({ status: 200, body: null }) });
  for (const url of ['http://localhost:8080', 'http://127.0.0.1:8080', DEFAULT_ENDPOINT])
    assert.equal((await checkEndpoint(d, url)).status, 'fail', url);
  assert.equal((await checkEndpoint(d, 'http://host.docker.internal:8080')).status, 'ok');
});

test('the CLI refuses typos and answers --help without side effects', () => {
  const dir = tmp();
  const run = (...args: string[]) =>
    spawnSync(
      process.execPath,
      [
        '--import',
        import.meta.resolve('tsx'),
        path.join(repo, 'sdk/falsedoor/src/cli/index.ts'),
        ...args,
      ],
      { cwd: dir, encoding: 'utf8' },
    );
  const typo = run('build', '--chekc');
  assert.equal(typo.status, 1);
  assert.match(typo.stderr, /unknown option '--chekc' for 'build'/);
  for (const bad of [
    ['init', '--preset'],
    ['doctor', '--json=1'],
    ['build', 'extra'],
  ])
    assert.equal(run(...bad).status, 1, bad.join(' '));
  const help = run('init', '--help');
  assert.equal(help.status, 0);
  assert.match(help.stdout, /Usage:/);
  assert.equal(run('--version').status, 0);
  assert.deepEqual(fs.readdirSync(dir), []);
});

/* ---------------------------------------------------------------- decoy disk limits */

test('the Postgres decoy logs statements to files its entrypoint can prune', () => {
  const g = generateAll(new Falsedoor().create('postgres', 5433).resolve());
  const compose = g.committed.get('falsedoor.compose.yml') as string;
  assert.match(compose, /"log_statement=all"/);
  // The agent runs as another user: with Postgres's default 0600 it could not read a single line.
  assert.match(compose, /"log_file_mode=0644"/);
  assert.match(compose, /subnet: \$\{FALSEDOOR_TRAP_SUBNET:-172\.31\.250\.0\/24\}/);
  assert.match(compose, /"log_filename=postgres-%Y%m%d-%H%M%S\.log"/);
});

const posix = process.platform !== 'win32';
const age = (file: string, bytes: number, secondsAgo: number): void => {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, 'x'.repeat(bytes));
  const t = Date.now() / 1000 - secondsAgo;
  fs.utimesSync(file, t, t);
};

test('postgres entrypoint prunes the oldest logs and never the live one', { skip: !posix }, () => {
  const dir = tmp();
  for (let i = 1; i <= 6; i++) {
    age(path.join(dir, `postgres-20261225-10000${i}.json`), 1000, 100 - i);
    age(path.join(dir, `postgres-20261225-10000${i}.log`), 0, 100 - i);
  }
  const run = (max: string) =>
    spawnSync('sh', [path.join(repo, 'images/postgres-decoy/entrypoint.sh'), 'prune-once'], {
      env: { ...process.env, FALSEDOOR_LOG_DIR: dir, FALSEDOOR_LOG_MAX_BYTES: max },
    });
  assert.equal(run('2500').status, 0);
  assert.deepEqual(fs.readdirSync(dir).sort(), [
    'postgres-20261225-100005.json',
    'postgres-20261225-100006.json',
    'postgres-20261225-100006.log',
  ]);
  run('1');
  assert.ok(fs.existsSync(path.join(dir, 'postgres-20261225-100006.json')));
});

const python = spawnSync('python3', ['--version']).status === 0;
test(
  'cowrie guard bounds recordings, downloads and the log, and spares host keys',
  {
    skip: !python,
  },
  () => {
    const dir = tmp();
    const at = (f: string): string => path.join(dir, f);
    for (let i = 1; i <= 5; i++) {
      age(at(`lib/cowrie/tty/${i}`), 100, 100 - i);
      age(at(`lib/cowrie/downloads/${i}`), 100, 100 - i);
    }
    age(at('lib/cowrie/ssh_host_rsa_key'), 5000, 9999);
    age(at('log/cowrie/cowrie.json'), 5000, 0);
    const r = spawnSync(
      'python3',
      [path.join(repo, 'images/cowrie-personas/guard.py'), 'check-once'],
      {
        encoding: 'utf8',
        env: {
          ...process.env,
          FALSEDOOR_COWRIE_VAR: dir,
          FALSEDOOR_COWRIE_LOG_MAX_BYTES: '4000',
          FALSEDOOR_COWRIE_TTY_MAX_BYTES: '250',
          FALSEDOOR_COWRIE_DOWNLOADS_MAX_BYTES: '1000',
        },
      },
    );
    assert.equal(r.status, 0, r.stderr);
    assert.deepEqual(fs.readdirSync(at('lib/cowrie/tty')).sort(), ['4', '5']);
    assert.equal(fs.readdirSync(at('lib/cowrie/downloads')).length, 5);
    assert.equal(fs.statSync(at('log/cowrie/cowrie.json')).size, 0);
    assert.ok(fs.existsSync(at('lib/cowrie/ssh_host_rsa_key')));
  },
);
