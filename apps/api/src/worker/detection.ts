import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import type { DecoyEvent } from '@falsedoor/schema';
import type { ChainResult, DetectionContext, EventTag } from './detection-fallback.js';

export type { ChainResult, DetectionContext, EventTag };

export interface DetectionModule {
  tagEvent(event: DecoyEvent, ctx: DetectionContext): EventTag;
  evaluateChain(events: DecoyEvent[], ctx: DetectionContext): ChainResult;
  /** Present in @falsedoor/detection; the fallback has none (published thresholds only). */
  jitterThresholds?: (seed: string, pct?: number) => Record<string, number>;
}

/**
 * Opt-in per-deployment threshold jitter. Unset FALSEDOOR_DETECTION_JITTER_SEED (tests, the demo, the
 * default): no `thresholds` in the context, so every rule uses the published values. Set: each
 * project gets its own thresholds, +/- FALSEDOOR_DETECTION_JITTER_PCT (0.10-0.20, default 0.15).
 */
export function detectionThresholds(
  mod: DetectionModule,
  projectId: string,
  env: NodeJS.ProcessEnv = process.env,
): Pick<DetectionContext, 'thresholds'> {
  const seed = env.FALSEDOOR_DETECTION_JITTER_SEED?.trim();
  if (!seed || !mod.jitterThresholds) return {};
  const pct = Number(env.FALSEDOOR_DETECTION_JITTER_PCT);
  return {
    thresholds: mod.jitterThresholds(
      `${seed}|${projectId}`,
      Number.isFinite(pct) && pct > 0 ? pct : undefined,
    ),
  };
}

let mod: DetectionModule | null = null;
export let detectionSource: 'package' | 'fallback' | 'unloaded' = 'unloaded';

/** Prefer the real `@falsedoor/detection` package; fall back to the local thin module. */
export async function loadDetection(): Promise<DetectionModule> {
  if (mod) return mod;
  try {
    const spec = '@falsedoor/detection'; // variable specifier: no compile-time dependency
    const real = (await import(spec)) as Partial<DetectionModule>;
    if (typeof real.tagEvent === 'function' && typeof real.evaluateChain === 'function') {
      mod = real as DetectionModule;
      detectionSource = 'package';
      return mod;
    }
  } catch {
    /* fall through */
  }
  mod = (await import('./detection-fallback.js')) as DetectionModule;
  detectionSource = 'fallback';
  return mod;
}

const BUILTIN_CREDS = [
  'admin',
  'password',
  '123456',
  'root',
  'admin/admin',
  'root/root',
  'root/toor',
  'admin/password',
  'test/test',
];

let creds: Set<string> | null = null;
export function commonCredentials(): Set<string> {
  if (creds) return creds;
  const set = new Set<string>(BUILTIN_CREDS);
  const candidates = [
    process.env.COMMON_CREDS_PATH,
    fileURLToPath(new URL('../../../../data/wordlists/common-creds.txt', import.meta.url)),
    '/app/data/wordlists/common-creds.txt',
  ];
  for (const p of candidates) {
    if (!p) continue;
    try {
      for (const raw of readFileSync(p, 'utf8').split(/\r?\n/)) {
        const line = raw.trim();
        if (line && !line.startsWith('#')) set.add(line);
      }
      break;
    } catch {
      /* try next */
    }
  }
  creds = set;
  return set;
}
