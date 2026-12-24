# syntax=docker/dockerfile:1
# ds-agent: the only container that holds the platform key. Build context: the monorepo root.
#   docker build -f images/agent.Dockerfile -t ghcr.io/samanx10/falsedoor/agent:0.1.0 .

# The build stage emits one self-contained JS bundle (tsup, noExternal), which is architecture-independent,
# so it runs on the build host natively. Multi-arch builds then avoid running pnpm and esbuild under QEMU.
FROM --platform=$BUILDPLATFORM node:22-alpine AS build
RUN corepack enable
WORKDIR /repo
COPY pnpm-workspace.yaml package.json tsconfig.base.json ./
COPY pnpm-lock.yaml* ./
COPY packages/schema packages/schema
COPY packages/normalizer packages/normalizer
COPY apps/agent apps/agent
COPY data/wordlists/common-creds.txt /tmp/common-creds.txt
RUN pnpm install --no-frozen-lockfile --filter @falsedoor/agent...
RUN pnpm --filter @falsedoor/agent build
# Pre-create the writable mount points owned by the runtime uid: named volumes inherit this ownership.
RUN mkdir -p /rootfs/app /rootfs/run/falsedoor/agent /rootfs/var/lib/falsedoor /rootfs/var/log/falsedoor /rootfs/etc/falsedoor \
 && cp apps/agent/dist/main.js /rootfs/app/main.js \
 && cp /tmp/common-creds.txt /rootfs/etc/falsedoor/common-creds.txt \
 && chown -R 10001:10001 /rootfs/run/falsedoor /rootfs/var/lib/falsedoor

# Distroless: no shell, no package manager, nothing for an intruder to use. The bundle is a single file.
FROM gcr.io/distroless/nodejs22-debian12:nonroot
COPY --from=build /rootfs/ /
WORKDIR /app
USER 10001:10001
ENV NODE_ENV=production
LABEL org.opencontainers.image.title="falsedoor-agent" \
      org.opencontainers.image.description="Falsedoor sensor agent (the only component holding the ingest key)" \
      org.opencontainers.image.version="0.1.0"
# Entrypoint is /nodejs/bin/node; the key arrives via env_file at runtime and is never baked into the image.
CMD ["main.js"]
