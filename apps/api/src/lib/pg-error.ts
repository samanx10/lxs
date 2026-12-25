interface PgErr {
  code?: string;
  cause?: PgErr;
}

/** The Postgres error inside `err` (drizzle wraps it in `cause`), if there is one. */
export function pgError(err: unknown): PgErr | undefined {
  let e = err as PgErr | undefined;
  for (let i = 0; e && i < 4; i++, e = e.cause) {
    if (typeof e.code === 'string' && /^[0-9A-Z]{5}$/.test(e.code)) return e;
  }
  return undefined;
}

/**
 * SQLSTATE classes 22 (data exception) and 23 (integrity violation): the data itself is
 * refused, so sending it again can never work.
 */
export const isDataError = (err: unknown): boolean => /^2[23]/.test(pgError(err)?.code ?? '');
