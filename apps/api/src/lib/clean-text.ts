/** Nesting beyond this is cut: nothing real is this deep, and serialising it could overflow the stack. */
const MAX_DEPTH = 32;

/**
 * Text Postgres can store. NUL bytes and lone surrogates are legal in JSON but refused by
 * text and jsonb columns; attackers control these strings, so they become U+FFFD (same
 * length) instead of failing the batch they arrived in.
 */
export const cleanText = (s: string): string =>
  s.replaceAll('\u0000', '\uFFFD').replace(/\p{Surrogate}/gu, '\uFFFD');

/** `cleanText` on every string and key of a parsed JSON value. */
export function cleanJson(v: unknown, depth = 0): unknown {
  if (typeof v === 'string') return cleanText(v);
  if (v === null || typeof v !== 'object') return v;
  if (depth >= MAX_DEPTH) return null;
  if (Array.isArray(v)) return v.map((x) => cleanJson(x, depth + 1));
  return Object.fromEntries(
    Object.entries(v).map(([k, x]) => [cleanText(k), cleanJson(x, depth + 1)]),
  );
}
