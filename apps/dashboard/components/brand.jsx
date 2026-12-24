/**
 * The mark: a closed door whose gap of light is an F. One path in the current text colour, on a
 * 32-unit grid that lands on whole pixels at 16 px. Source files: docs/brand.
 */
export function FalsedoorMark({ className }) {
  return (
    <svg viewBox="0 0 32 32" fill="currentColor" aria-hidden="true" className={className}>
      <path d="M6 30V8a6 6 0 0 1 6-6h8a6 6 0 0 1 6 6v22H14V20h6v-4h-6v-4h8V8H10v22z" />
    </svg>
  );
}
