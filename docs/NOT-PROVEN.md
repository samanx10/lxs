# Not proven yet

What Falsedoor has **not** demonstrated, as of 2026-12-25. Start the next review here. Each item says what
is known, how to prove it, and what counts as proof. When an item is proven, move it to `docs/STATUS.md`
with the date and the evidence, and delete it here. Do not claim any of these in public before then.

| # | Item | Risk if wrong | Needs |
|---|---|---|---|
| 1 | Decoys cannot reach out (Linux firewall) | A captured decoy becomes a pivot | A run on Linux |
| 2 | Blocking behind a CDN or public load balancer | One block stops every visitor | A real CDN, or a design change |
| 3 | Production on a real host | Launch-day outage | Server, domain |
| 4 | Release, deploy and self-test workflows | Customers cannot pull the images | A first run of each |
| 5 | Slack, mail and AI against real providers | Alerts silently missing | Accounts and keys |
| 6 | `cron-parser` advisory | Low | A pg-boss major upgrade |
| 7 | Smaller known limits | Low | See below |

## 1. Containment on Linux

**Known.** On Docker Desktop, `falsedoor selftest` on `examples/acme-shop` gave 20/33 on 2026-12-25. All 13
failures are outbound connections from the ssh, redis and postgres decoys (internet, platform, customer app;
for redis also the cloud metadata address). The host firewall is what should stop them, and Docker Desktop
cannot apply it. Container hardening, the isolated web decoy and "no route by name" passed.

**Prove it.** Actions → **Selftest (containment)** → Run workflow, or `infra/victim/DEPLOY-EC2.md` by hand.

**Proof.** `Containment: PASS (n/n)` with the `DOCKER-USER + INPUT rules` check counted, not skipped. Save the
output as `docs/containment/selftest-<date>.txt`. Also run it on a cloud VM: a CI runner does not show that the
metadata service (169.254.169.254) of a real cloud is unreachable.

## 2. Blocking behind a public proxy

**Known.** Tested live with a proxy on a private address: undeclared, it is never blocked and the SDK warns;
declared in `trustProxy`, only the attacker is blocked, even with a forged `X-Forwarded-For`. A proxy with a
**public** address looks like any visitor, so without `trustProxy` blocking its address blocks everyone behind it.
The SDK only warns.

**Prove it.** Put the sample shop behind a real CDN. Without `trustProxy`, attack it and block the source; then
set `trustProxy` and repeat.

**Proof.** The second run blocks only the attacker. For the first, decide whether a warning is enough or whether
the SDK should refuse to enforce until `trustProxy` is set.

## 3. Production on a real host

**Known.** `infra/platform/docker-compose.prod.yml` ran end to end on Docker Desktop: migration, HTTPS through
Caddy with a local certificate, signup, and mail to a test SMTP server.

**Prove it.** Follow `docs/OPERATIONS.md` on a clean server with public DNS.

**Proof.** A public certificate is issued, signup and mail work from outside, a reboot brings everything back, and
a backup restores with `scripts/ops/restore-test.sh`. Load on production-sized hardware is also unmeasured.

## 4. Workflows that have never run

`selftest.yml`, `release-images.yml` and `deploy.yml`. **Proof:** one green run of each; the five images can be
pulled by a logged-out user on amd64 and arm64; `falsedoor init`, `build` and `docker compose up` work on a clean
machine using only published packages. Before that, replace the placeholder `DEFAULT_ENDPOINT`
(`https://api.falsedoor.example`) in the SDK.

## 5. Real outside providers

| Provider | Tested so far | Proof |
|---|---|---|
| Slack | Signed requests in tests only | An alert arrives in a real channel and its "Block 24h" button works |
| Mail | Local SMTP server | Verification and reset mails reach a Gmail and an Outlook inbox, not spam |
| AI narrator | Template and mocked replies | One incident summary with a real key, and the daily cap stops at its limit |
| Turnstile | Unit tests | Signup with real keys |

## 6. `cron-parser` advisory (GHSA-r9w7-75q6-r884)

`pnpm audit --prod` reports one moderate advisory, reached through pg-boss 10. We pass it only our own fixed
schedules, never user input, so we judge it not exploitable here. The fix needs a pg-boss major upgrade, which also changes its
tables. **Proof:** pg-boss upgraded, `pnpm --filter @falsedoor/api test:db` green, a clean audit. Until then, check
that no schedule ever comes from a user.

## 7. Smaller known limits

- **SSH log truncation.** The agent reads logs every 0.5 s. Lines written just before the Cowrie log is truncated
  can be lost; this was seen when truncating by hand right after a session.
- **Upgrading a Postgres decoy.** Log files made before `log_file_mode=0644` stay unreadable. The agent warns once
  for each; new files are fine.
- **One stack per host.** The firewall rules name the bridge `br-ds-trap`, so two stacks on one host cannot coexist.
- **Browsers.** Every dashboard page was checked at 1440 and 390 px in Chromium only, not Safari or Firefox.
