import { FalsedoorConfigError } from '../errors.js';
import { SDK_VERSION } from '../version.js';
import { runBuild } from './build.js';
import { runDoctor } from './doctor.js';
import { runInit } from './init.js';
import { runSelftest } from './selftest.js';

interface Parsed {
  command: string | undefined;
  flags: Map<string, string | true>;
  positionals: string[];
}

/** Tiny hand-rolled parser: `--flag`, `--flag value`, `--flag=value`. Keeps the dependency list short. */
export function parseArgs(argv: string[], valueFlags: ReadonlySet<string>): Parsed {
  const flags = new Map<string, string | true>();
  const positionals: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i] as string;
    if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      const name = (eq > 0 ? a.slice(2, eq) : a.slice(2)).trim();
      if (eq > 0) flags.set(name, a.slice(eq + 1));
      else if (valueFlags.has(name) && i + 1 < argv.length) flags.set(name, argv[++i] as string);
      else flags.set(name, true);
    } else positionals.push(a);
  }
  return { command: positionals.shift(), flags, positionals };
}

const HELP = `falsedoor ${SDK_VERSION} — honeypots as code

Usage:
  falsedoor init [--service <name>] [--preset shop|saas-api|wordpress] [--endpoint <url>] [--key <key>]
           [--trust-proxy <n>] [--no-input] [--force]
                                                       Scaffold the decoy config, .env.falsedoor (endpoint + key),
                                                       .gitignore and .dockerignore. --trust-proxy: proxies in front of the app
                                                       Prompts for the key (hidden) on a TTY; --key or env
                                                       FALSEDOOR_INGEST_KEY for CI. The key only goes to .env.falsedoor
  falsedoor doctor [--json]                          Check Docker, compose, ports, config, .env.falsedoor, endpoint, key,
                                                       images and build freshness; one fix per failure
  falsedoor build [--config <file>] [--out <file>] [--check] [--reseed]
                                                       Compile decoy.config.ts or falsedoor.yaml into falsedoor.compose.yml + .falsedoor/
                                                       --check exits 1 if committed output is stale (for CI)
                                                       --reseed draws new per-build bait values (banners, keys, dates)
  falsedoor selftest [--report]                      Prove containment with docker inspect / docker exec probes
  falsedoor --version
`;

const FLAGS: Record<string, readonly string[]> = {
  init: ['service', 'preset', 'endpoint', 'key', 'trust-proxy', 'no-input', 'force'],
  doctor: ['json'],
  build: ['config', 'out', 'check', 'reseed'],
  selftest: ['report'],
  version: [],
  help: [],
};
const VALUE_FLAGS = new Set([
  'service',
  'config',
  'out',
  'preset',
  'endpoint',
  'key',
  'trust-proxy',
]);

/** A mistyped flag must fail: `build --chekc` in CI would otherwise build and always pass. */
function usageError(p: Parsed): string | null {
  const known = FLAGS[p.command ?? 'version'];
  if (!known) return null; // unknown command: reported by main
  for (const [name, value] of p.flags) {
    if (p.command === undefined && (name === 'version' || name === 'v')) continue;
    if (!known.includes(name))
      return `unknown option '--${name}' for '${p.command ?? 'falsedoor'}'`;
    if (VALUE_FLAGS.has(name) && (value === true || value === '')) return `--${name} needs a value`;
    if (!VALUE_FLAGS.has(name) && value !== true) return `--${name} takes no value`;
  }
  return p.positionals.length > 0 ? `unexpected argument '${p.positionals[0]}'` : null;
}

export async function main(argv: string[]): Promise<number> {
  const parsed = parseArgs(argv, VALUE_FLAGS);
  const { command, flags } = parsed;
  if (flags.has('help') || argv.includes('-h')) {
    console.log(HELP); // before anything runs: `init --help` must not create files
    return 0;
  }
  const wrong = usageError(parsed);
  if (wrong) {
    console.error(`${wrong}\n\n${HELP}`);
    return 1;
  }
  const str = (k: string): string | undefined => {
    const v = flags.get(k);
    return typeof v === 'string' ? v : undefined;
  };
  try {
    switch (command) {
      case 'init':
        return await runInit({
          cwd: process.cwd(),
          service: str('service') ?? 'app',
          force: flags.has('force'),
          preset: str('preset'),
          endpoint: str('endpoint'),
          key: str('key'),
          trustProxy: str('trust-proxy'),
          ...(flags.has('no-input') ? { interactive: false } : {}),
        });
      case 'doctor':
        return await runDoctor({ cwd: process.cwd(), json: flags.has('json') });
      case 'build':
        return await runBuild({
          cwd: process.cwd(),
          config: str('config'),
          out: str('out'),
          check: flags.has('check'),
          reseed: flags.has('reseed'),
        });
      case 'selftest': {
        const r = await runSelftest({ cwd: process.cwd(), report: flags.has('report') });
        return r.passed ? 0 : 1;
      }
      case 'version':
      case undefined:
        if (command === undefined && !flags.has('version') && !flags.has('v')) {
          console.log(HELP);
          return 1;
        }
        console.log(SDK_VERSION);
        return 0;
      case 'help':
        console.log(HELP);
        return 0;
      default:
        console.error(`unknown command '${command}'\n\n${HELP}`);
        return 1;
    }
  } catch (err) {
    if (err instanceof FalsedoorConfigError) {
      console.error(`✘ ${err.message}`);
      return 1;
    }
    console.error(`✘ ${(err as Error).message}`);
    return 1;
  }
}

main(process.argv.slice(2)).then((code) => {
  process.exitCode = code;
});
