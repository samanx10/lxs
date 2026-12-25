import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { describe, it } from 'node:test';

/** env.ts exits the process on bad settings, so each case runs in its own one. */
function boot(extra: Record<string, string>) {
  const r = spawnSync(
    process.execPath,
    [
      '--import',
      'tsx',
      '--input-type=module',
      '-e',
      "const { env } = await import('./src/env.ts'); console.log(JSON.stringify(env));",
    ],
    {
      cwd: `${import.meta.dirname}/..`,
      env: { PATH: process.env.PATH, ...extra },
      encoding: 'utf8',
    },
  );
  return { code: r.status, err: r.stderr, env: r.status === 0 ? JSON.parse(r.stdout) : null };
}

const PROD = {
  NODE_ENV: 'production',
  SESSION_SECRET: 'x'.repeat(32),
  ENCRYPTION_KEY: 'ab'.repeat(32),
  CREDENTIAL_PEPPER: 'y'.repeat(32),
  APP_URL: 'https://app.example.com',
  DASHBOARD_URL: 'https://app.example.com',
  MAIL_TRANSPORT: 'smtp',
  SMTP_URL: 'smtp://mail.example.com',
};

describe('production settings', () => {
  it('boots with secure cookies on by default', () => {
    const r = boot(PROD);
    assert.equal(r.code, 0, r.err);
    assert.equal(r.env.COOKIE_SECURE, true);
    assert.equal(boot({}).env.COOKIE_SECURE, false);
  });

  it('refuses localhost links and SMTP without a server', () => {
    assert.match(boot({ ...PROD, APP_URL: 'http://localhost:3000' }).err, /APP_URL/);
    assert.match(boot({ ...PROD, DASHBOARD_URL: 'http://localhost:3000' }).err, /DASHBOARD_URL/);
    assert.match(boot({ ...PROD, SMTP_URL: '' }).err, /SMTP_URL/);
  });

  it('warns when mail only goes to the log', () => {
    const r = boot({ ...PROD, MAIL_TRANSPORT: 'console' });
    assert.equal(r.code, 0);
    assert.match(r.err, /only written to this log/);
  });
});
