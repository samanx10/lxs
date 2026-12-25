# syntax=docker/dockerfile:1
# ds-web: static HTTP decoys on a Unix socket. Runs with network_mode: none. Build context: the monorepo root.
#   docker build -f images/decoy-web.Dockerfile -t ghcr.io/samanx10/falsedoor/decoy-web:0.1.0 .

# The build stage emits one self-contained JS bundle (tsup, noExternal), which is architecture-independent,
# so it runs on the build host natively. Multi-arch builds then avoid running pnpm and esbuild under QEMU.
# Base images are pinned to multi-arch digests so a release can be rebuilt; bump them on purpose.
FROM --platform=$BUILDPLATFORM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400 AS build
RUN corepack enable
WORKDIR /repo
COPY pnpm-workspace.yaml package.json tsconfig.base.json ./
COPY pnpm-lock.yaml ./
COPY apps/decoy-web apps/decoy-web
RUN pnpm install --frozen-lockfile --filter @falsedoor/decoy-web...
RUN pnpm --filter @falsedoor/decoy-web build
RUN mkdir -p /rootfs/app /rootfs/run/falsedoor/web /rootfs/var/log/falsedoor /rootfs/etc/falsedoor \
 && cp apps/decoy-web/dist/main.js /rootfs/app/main.js \
 && chown -R 10002:10002 /rootfs/run/falsedoor /rootfs/var/log/falsedoor

FROM gcr.io/distroless/nodejs22-debian12:nonroot@sha256:13593b7570658e8477de39e2f4a1dd25db2f836d68a0ba771251572d23bb4f8e
COPY --from=build /rootfs/ /
WORKDIR /app
USER 10002:10002
ENV NODE_ENV=production
LABEL org.opencontainers.image.title="falsedoor-decoy-web" \
      org.opencontainers.image.description="Falsedoor web decoys (no network, no child processes)" \
      org.opencontainers.image.version="0.1.0"
# Config and honeytokens are mounted read-only at /etc/falsedoor; logs go to the /var/log/falsedoor volume.
CMD ["main.js"]
