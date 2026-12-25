import fs from 'node:fs';
import path from 'node:path';
import { parse as parseYaml } from 'yaml';

/** Files that hold secrets and must stay out of the app's own image. */
const SECRET_PATHS = ['.env.falsedoor', '.falsedoor/secrets/honeytokens.json'];
/** `**` so the entries also work when the build context is a parent directory's copy of this file. */
export const DOCKERIGNORE_ENTRIES = ['**/.env.falsedoor', '**/.falsedoor/secrets'];

/** One .dockerignore pattern as a regex over a context-relative path; it also covers everything below. */
function patternRegex(pattern: string): RegExp {
  const p = path.posix.normalize(pattern).replace(/^\/+|\/+$/g, '');
  let re = '';
  for (let i = 0; i < p.length; i++) {
    const c = p[i] as string;
    if (p.startsWith('**', i)) {
      if (p[i + 2] === '/') {
        re += '(?:.*/)?';
        i += 2;
      } else {
        re += '.*';
        i++;
      }
    } else if (c === '*') re += '[^/]*';
    else if (c === '?') re += '[^/]';
    else re += c.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }
  return new RegExp(`^${re}(?:/.*)?$`);
}

/** Docker's rule: the last matching line wins, `!` re-includes. */
export function isDockerIgnored(text: string, file: string): boolean {
  let ignored = false;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const negated = line.startsWith('!');
    if (patternRegex(negated ? line.slice(1).trim() : line).test(file)) ignored = !negated;
  }
  return ignored;
}

/**
 * Secret files that `COPY . .` would put into the app's image, given the service's `build:` section in
 * the compose file. Empty when the service is not built from here.
 */
export function secretsInBuildContext(
  cwd: string,
  composeFile: string,
  service: string,
  readFile: (file: string) => string | null,
): { ignoreFile: string; exposed: string[] } | null {
  const text = readFile(path.join(cwd, composeFile));
  if (text === null) return null;
  let build: unknown;
  try {
    const doc = parseYaml(text) as { services?: Record<string, { build?: unknown }> } | null;
    build = doc?.services?.[service]?.build;
  } catch {
    return null;
  }
  const spec = (typeof build === 'string' ? { context: build } : build) as
    | { context?: string; dockerfile?: string }
    | null
    | undefined;
  if (!spec) return null;
  const context = path.resolve(cwd, spec.context ?? '.');
  const rel = path.relative(context, cwd).split(path.sep).join('/');
  if (rel.startsWith('..') || path.isAbsolute(rel)) return null; // a Git URL, or a context elsewhere
  // BuildKit prefers <Dockerfile>.dockerignore over the context's .dockerignore.
  const own = path.resolve(context, `${spec.dockerfile ?? 'Dockerfile'}.dockerignore`);
  const ignoreFile = readFile(own) !== null ? own : path.join(context, '.dockerignore');
  const rules = readFile(ignoreFile) ?? '';
  const exposed = SECRET_PATHS.filter((f) => !isDockerIgnored(rules, rel ? `${rel}/${f}` : f));
  return { ignoreFile, exposed };
}

export const readText = (file: string): string | null => {
  try {
    return fs.readFileSync(file, 'utf8');
  } catch {
    return null;
  }
};
