import fs from 'node:fs';
import path from 'node:path';
import { parse as parseYaml } from 'yaml';
import { type DeclarativeConfig, defineConfig } from './config.js';
import type { Falsedoor } from './create.js';
import { FalsedoorConfigError } from './errors.js';
import { FalsedoorFileSchema } from './file-schema.js';

/**
 * Parses and validates an falsedoor.yaml text into the same Falsedoor instance the equivalent
 * `export default defineConfig({...})` would produce.
 */
export function loadYamlConfig(text: string, name = 'falsedoor.yaml'): Falsedoor {
  let doc: unknown;
  try {
    doc = parseYaml(text, { prettyErrors: true });
  } catch (e) {
    throw new FalsedoorConfigError(
      'E_CONFIG_INVALID',
      `${name} is not valid YAML: ${(e as Error).message}`,
    );
  }
  const r = FalsedoorFileSchema.safeParse(doc ?? {});
  if (!r.success) {
    const msg = r.error.issues
      .map((i) => `${i.path.join('.') || '(root)'}: ${i.message}`)
      .join('; ');
    throw new FalsedoorConfigError(
      'E_CONFIG_INVALID',
      `${name}: ${msg}.`,
      'See sdk/falsedoor/schema/falsedoor.schema.json (add `# yaml-language-server: $schema=...` for editor checks).',
    );
  }
  // Pass the user's values, not zod's defaults: defineConfig applies the same defaults itself.
  const { $schema: _s, ...config } = doc as Record<string, unknown>;
  return defineConfig(config as DeclarativeConfig);
}

/**
 * Reads an falsedoor.yaml file and returns the Falsedoor instance to mount, e.g.
 * `app.use(loadFalsedoorYaml('falsedoor.yaml').express())`.
 */
export function loadFalsedoorYaml(file: string): Falsedoor {
  return loadYamlConfig(fs.readFileSync(file, 'utf8'), path.basename(file));
}
