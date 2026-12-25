# Containment proof

Falsedoor claims that its decoys are sensors and never a pivot. That claim holds only on Docker Engine on a
Linux host, because the host firewall rules (`infra/victim/ds-firewall.sh`) cannot apply inside
Docker Desktop's VM. This folder holds the evidence: dated `falsedoor selftest` outputs from a real Linux
host, named `selftest-<YYYY-MM-DD>.txt`.

Until a file like that exists here, the containment claim is "built, not yet proven". See
`docs/STATUS.md` and item 1 of `docs/NOT-PROVEN.md`.

## How the proof is produced

`.github/workflows/selftest.yml` runs on a schedule (Mondays 04:23 UTC) and on demand. On a
fresh GitHub-hosted Ubuntu VM (Docker Engine, passwordless sudo) it:

1. installs the workspace and builds the SDK;
2. builds the five sensor images from the commit (`infra/victim/build-images.sh`), or, on a manual
   run with `images: registry`, uses the published `<IMAGE_NAMESPACE>/*:<sdk version>` images;
3. writes `examples/acme-shop/.env.falsedoor` and runs `falsedoor build`;
4. starts `docker compose -f docker-compose.yml -f falsedoor.compose.yml up -d`;
5. installs and checks the host firewall rules (`sudo ds-firewall.sh`, then `--check`);
6. runs `falsedoor selftest` **as root**, so the `DOCKER-USER + INPUT rules` check is counted rather than
   skipped;
7. uploads the output as the `selftest-<date>` artifact (always, pass or fail), and, if enabled,
   commits it here as `docs/containment/selftest-<date>.txt` (only on a pass);
8. tears the stack down (`down -v`) and deletes `.env.falsedoor` and `.falsedoor/secrets`.

Optional settings (Settings → Secrets and variables → Actions):

| Name | Kind | Purpose |
|---|---|---|
| `SELFTEST_COMMIT` | variable | `true` commits `docs/containment/selftest-<date>.txt` on a pass. The push uses `GITHUB_TOKEN`, so the branch must accept it (branch protection usually blocks this on `main`; leave it off and copy the artifact in a PR instead) |
| `FALSEDOOR_SELFTEST_ENDPOINT` | variable | The platform URL. Without it a placeholder is used, the platform egress probe hits an unresolvable host, and the agent → platform check is reported as skipped |
| `FALSEDOOR_SELFTEST_INGEST_KEY` | secret | A real ingest key for a dedicated test project. Without it a placeholder is used and no events reach a platform |
| `IMAGE_NAMESPACE` | variable | Only for `images: registry` runs. Defaults to `ghcr.io/samanx10/falsedoor` |

**First run:** Actions → **Selftest (containment)** → **Run workflow**. Download the artifact and check
it as below. The proof covers Docker Engine on Ubuntu; for another distribution, run it by hand
there (last section).

## Reading the result

The last line is `Containment: PASS (n/n)` or `Containment: FAIL (p/n)`. `n` is the number of
**counted** checks. Skipped checks (marked `-`) are listed but not counted, and the run passes only
if every counted check passes. The exit code is 0 on PASS and 1 on FAIL.

"13/13" is the figure the roadmap uses: 13 counted checks, all passing, for the original web + ssh
decoy set. The current `examples/acme-shop` declares six decoys (three web, ssh, redis, postgres), so
its total is higher. What matters is the same rule: **every counted check passes, and the
`DOCKER-USER + INPUT rules` check is counted, not skipped.** A PASS where that check was skipped
(because selftest ran without root) does not prove the host firewall.

What is checked (`sdk/falsedoor/src/cli/selftest.ts`):

| Check | Target | Passes when |
|---|---|---|
| container running | every expected service | `ds-agent`, `ds-web` and one `ds-<id>` per network decoy are up |
| read-only rootfs, caps ALL dropped, no-new-privileges, non-root, limits | each running container | all six properties hold in `docker inspect` |
| network mode | `ds-web` | `none` |
| attached networks | each network decoy | exactly one network, `ds_trap` |
| network interfaces | `ds-web` | loopback only, no default route |
| agent socket | `ds-web` | `/run/falsedoor/agent` is absent |
| `-> 1.1.1.1:443`, `-> host <gateway>:22`, `-> 169.254.169.254:80`, `-> shop:3000` | each network decoy | the connection is **blocked** (internet, host, cloud metadata, the app by name) |
| `-> platform <host>:<port>` | each network decoy | blocked (only when `FALSEDOOR_ENDPOINT` is set) |
| `-> customer shop <ip>:<port>`, `-> customer shop published port` | each network decoy | blocked (the app by container IP and by published port) |
| DOCKER-USER + INPUT rules | host | both `iptables -C ... -i br-ds-trap ... -j DROP` rules exist. **Skipped** without root |
| `-> platform /healthz (expected)` | `ds-agent` | the one allowed egress path works. **Skipped** (not a failure) if the platform is unreachable |

A probe that cannot run (for example `nc` missing in the Postgres decoy) counts as a failure, never
as "blocked".

## Running it by hand

Follow `infra/victim/DEPLOY-EC2.md` up to step 8, then:

```bash
cd examples/acme-shop
sudo env "PATH=$PATH" node ../../sdk/falsedoor/dist/cli/index.js selftest | tee ../../docs/containment/selftest-$(date -u +%F).txt
```

Add a header with the date, commit, `uname -srm` and `docker version`, as the workflow does, and
commit the file.
