import type { PostgresSpec, RedisSpec, ResolvedConfig, SshSpec } from '../types.js';
import { GENERATED_HEADER, IMAGE_TAG } from '../version.js';
import { COWRIE_BASE } from './cowrie.js';

export const COMPOSE_FILE = 'falsedoor.compose.yml';
/** Where ds-agent finds firewall.jsonl / auth.jsonl (its FALSEDOOR_TELEMETRY_DIR default). */
export const TELEMETRY_MOUNT = '/var/log/falsedoor/telemetry';

const sanitize = (id: string): string => id.replace(/[^a-z0-9]+/g, '_');

export interface ComposeNames {
  sshLogs(spec: SshSpec): string;
  sshData(spec: SshSpec): string;
}

/** One SSH decoy keeps the short names from the worked example; several get per-decoy volumes. */
export function volumeNames(cfg: ResolvedConfig): ComposeNames {
  const single = cfg.decoys.filter((d) => d.type === 'ssh').length === 1;
  return {
    sshLogs: (s) => (single ? 'ds_ssh_logs' : `ds_${sanitize(s.id)}_logs`),
    sshData: (s) => (single ? 'ds_ssh_data' : `ds_${sanitize(s.id)}_data`),
  };
}

/** Rendered as text (not via a YAML library) so anchors, comments and key order match BREAKDOWN 5.4 exactly. */
export function renderCompose(cfg: ResolvedConfig): string {
  const ssh = cfg.decoys.filter((d): d is SshSpec => d.type === 'ssh');
  const redis = cfg.decoys.filter((d): d is RedisSpec => d.type === 'redis');
  const postgres = cfg.decoys.filter((d): d is PostgresSpec => d.type === 'postgres');
  const netDecoys = [...ssh, ...redis, ...postgres];
  const hasWeb = cfg.decoys.some((d) => d.type === 'web-admin' || d.type === 'web-bait');
  const names = volumeNames(cfg);
  const L: string[] = [];
  const push = (...lines: string[]): void => {
    L.push(...lines);
  };

  push(
    '# falsedoor.compose.yml',
    GENERATED_HEADER,
    '#',
    '# Use:  docker compose -f docker-compose.yml -f falsedoor.compose.yml up -d',
    '# Images are tagged for this SDK version. For production, pin digests by exporting',
    '# FALSEDOOR_AGENT_IMAGE / FALSEDOOR_WEB_IMAGE / FALSEDOOR_COWRIE_IMAGE as name:tag@sha256:<digest>.',
    '',
    'x-ds-hardened: &ds-hardened',
    '  read_only: true',
    '  cap_drop: [ALL]',
    '  security_opt: ["no-new-privileges:true"]',
    '  restart: unless-stopped',
    '  logging: { driver: local, options: { max-size: "10m", max-file: "3" } }',
    '',
    'services:',
    `  ${cfg.options.service}:                                     # merged into the customer's own service`,
    '    volumes:',
  );
  if (hasWeb) push('      - ds_web_sock:/run/falsedoor/web');
  push(
    '      - ds_agent_sock:/run/falsedoor/agent',
    '    environment:',
    '      FALSEDOOR_RUN_DIR: /run/falsedoor',
    '',
    '  ds-agent:',
    '    <<: *ds-hardened',
    `    image: \${FALSEDOOR_AGENT_IMAGE:-ghcr.io/samanx10/falsedoor/agent:${IMAGE_TAG}}`,
    '    user: "10001:10001"',
    '    env_file: [.env.falsedoor]            # the only place the key exists',
    '    networks: [ds_uplink]',
    '    extra_hosts: ["host.docker.internal:host-gateway"]   # a platform on this machine (Linux)',
    '    mem_limit: 256m',
    '    cpus: 0.5',
    '    pids_limit: 128',
    '    tmpfs: ["/tmp:size=16m,noexec,nosuid"]',
    '    volumes:',
    '      - ds_agent_sock:/run/falsedoor/agent',
    '      - ds_agent_state:/var/lib/falsedoor',
  );
  if (hasWeb) push('      - ds_web_logs:/var/log/falsedoor/web:ro');
  for (const s of ssh) push(`      - ${names.sshLogs(s)}:/var/log/falsedoor/${s.id}:ro`);
  for (const s of redis) push(`      - ds_${sanitize(s.id)}_logs:/var/log/falsedoor/${s.id}:ro`);
  for (const s of postgres) push(`      - ds_${sanitize(s.id)}_logs:/var/log/falsedoor/${s.id}:ro`);
  push(
    '      - ./.falsedoor/manifest.json:/etc/falsedoor/manifest.json:ro',
    '      - ./.falsedoor/secrets/honeytokens.json:/etc/falsedoor/honeytokens.json:ro',
  );
  const tel = cfg.options.telemetry;
  if (tel) {
    // A bare relative name would be a named volume to compose, so anchor it to the project dir.
    const host = /^[./~]/.test(tel.dir) ? tel.dir : `./${tel.dir}`;
    push(
      `      - ${host}:${TELEMETRY_MOUNT}:ro   # production telemetry (${tel.sources.join(', ')})`,
    );
  }

  if (hasWeb) {
    push(
      '',
      '  ds-web:',
      '    <<: *ds-hardened',
      `    image: \${FALSEDOOR_WEB_IMAGE:-ghcr.io/samanx10/falsedoor/decoy-web:${IMAGE_TAG}}`,
      '    user: "10002:10002"',
      '    network_mode: none                      # no network interface at all',
      '    mem_limit: 128m',
      '    cpus: 0.25',
      '    pids_limit: 64',
      '    tmpfs: ["/tmp:size=8m,noexec,nosuid"]',
      '    volumes:',
      '      - ds_web_sock:/run/falsedoor/web',
      '      - ds_web_logs:/var/log/falsedoor',
      '      - ./.falsedoor/web-decoys.json:/etc/falsedoor/web-decoys.json:ro',
      '      - ./.falsedoor/secrets/honeytokens.json:/etc/falsedoor/honeytokens.json:ro',
    );
  }

  for (const s of ssh) {
    push(
      '',
      `  ds-${s.id}:`,
      '    <<: *ds-hardened',
      `    image: \${FALSEDOOR_COWRIE_IMAGE:-ghcr.io/samanx10/falsedoor/cowrie-personas:${IMAGE_TAG}}`,
      '    networks: [ds_trap]',
      `    ports: ["${s.port}:2222"]                      # host port configured in decoy.config.ts`,
      '    mem_limit: 256m',
      '    cpus: 0.5',
      '    pids_limit: 128',
      `    tmpfs: ["/tmp:size=16m,noexec,nosuid", "${COWRIE_BASE}/var/run:size=1m"]`,
      '    volumes:',
      `      - ${names.sshLogs(s)}:${COWRIE_BASE}/var/log/cowrie`,
      `      - ${names.sshData(s)}:${COWRIE_BASE}/var/lib/cowrie`,
      `      - ./.falsedoor/${s.id}/cowrie.cfg:${COWRIE_BASE}/etc/cowrie.cfg:ro`,
      `      - ./.falsedoor/secrets/${s.id}/userdb.txt:${COWRIE_BASE}/etc/userdb.txt:ro`,
      `      - ./.falsedoor/secrets/${s.id}/honeyfs:/cowrie/honeyfs-live:ro`,
      '    healthcheck:',
      `      test: ["CMD", "python3", "-c", "import socket; socket.create_connection(('127.0.0.1', 2222), 2)"]`,
      '      interval: 30s',
      '      timeout: 5s',
      '      retries: 3',
    );
  }

  for (const s of redis) {
    push(
      '',
      `  ds-${s.id}:`,
      '    <<: *ds-hardened',
      `    image: \${FALSEDOOR_REDIS_IMAGE:-ghcr.io/samanx10/falsedoor/decoy-redis:${IMAGE_TAG}}`,
      '    networks: [ds_trap]',
      `    ports: ["${s.port}:6379"]`,
      '    mem_limit: 128m',
      '    cpus: 0.25',
      '    pids_limit: 64',
      '    tmpfs: ["/tmp:size=8m,noexec,nosuid"]',
      '    volumes:',
      `      - ds_${sanitize(s.id)}_logs:/var/log/falsedoor:rw`,
      '    environment:',
      `      FALSEDOOR_DECOY_ID: "${s.id}"`,
      `      FALSEDOOR_REDIS_SEED: "${s.seed}"`,
      `      FALSEDOOR_REDIS_REQUIRE_PASSWORD: "${s.requirePassword ? '1' : '0'}"`,
    );
  }
  for (const s of postgres) {
    push(
      '',
      `  ds-${s.id}:`,
      '    <<: *ds-hardened',
      `    image: \${FALSEDOOR_POSTGRES_IMAGE:-ghcr.io/samanx10/falsedoor/decoy-postgres:${IMAGE_TAG}}`,
      '    networks: [ds_trap]',
      `    ports: ["${s.port}:5432"]`,
      '    user: "70:70"',
      '    mem_limit: 256m',
      '    cpus: 0.5',
      '    pids_limit: 128',
      '    environment:',
      '      POSTGRES_USER: postgres',
      '      POSTGRES_PASSWORD: postgres_fake_only',
      `      POSTGRES_HOST_AUTH_METHOD: "${s.requirePassword ? 'scram-sha-256' : 'trust'}"`,
      `      POSTGRES_DB: "${s.seed === 'shop' ? 'shop_prod' : 'finance'}"`,
      '      PGDATA: /var/lib/postgresql/data',
      '    command: ["postgres", "-c", "log_destination=jsonlog", "-c", "logging_collector=on", "-c", "log_directory=/var/log/falsedoor", "-c", "log_filename=postgres-%Y%m%d-%H%M%S.log", "-c", "log_file_mode=0644", "-c", "log_rotation_size=10MB", "-c", "log_statement=all", "-c", "log_connections=on", "-c", "log_disconnections=on", "-c", "log_min_messages=log", "-c", "max_connections=16", "-c", "shared_buffers=32MB", "-c", "work_mem=2MB", "-c", "temp_file_limit=16MB", "-c", "statement_timeout=10s"]',
      '    tmpfs: ["/tmp:size=16m,noexec,nosuid", "/var/run/postgresql:size=1m,uid=70,gid=70,mode=0700", "/var/lib/postgresql/data:size=128m,uid=70,gid=70,mode=0700"]',
      '    volumes:',
      `      - ds_${sanitize(s.id)}_logs:/var/log/falsedoor`,
      `      - ./.falsedoor/${s.id}/init.sql:/docker-entrypoint-initdb.d/10-falsedoor-seed.sql:ro`,
      '    healthcheck:',
      `      test: ["CMD-SHELL", "pg_isready -U app_readonly -d ${s.seed === 'shop' ? 'shop_prod' : 'finance'}"]`,
      '      interval: 30s',
      '      timeout: 5s',
      '      retries: 3',
    );
  }

  push('', 'networks:');
  if (netDecoys.length > 0) {
    push(
      '  ds_trap:',
      '    driver: bridge',
      '    driver_opts:',
      '      com.docker.network.bridge.name: br-ds-trap',
      '      com.docker.network.bridge.enable_ip_masquerade: "false"',
      '      com.docker.network.bridge.enable_icc: "false"',
      '    ipam:',
      '      config:',
      '        # Overlaps one of your networks? Set FALSEDOOR_TRAP_SUBNET to a free private /24.',
      '        - subnet: ${FALSEDOOR_TRAP_SUBNET:-172.31.250.0/24}',
    );
  }
  push('  ds_uplink:', '    driver: bridge', '', 'volumes:');
  if (hasWeb) push('  ds_web_sock: {}');
  push('  ds_agent_sock: {}');
  if (hasWeb) push('  ds_web_logs: {}');
  for (const s of ssh) push(`  ${names.sshLogs(s)}: {}`, `  ${names.sshData(s)}: {}`);
  for (const s of redis) push(`  ds_${sanitize(s.id)}_logs: {}`);
  for (const s of postgres) push(`  ds_${sanitize(s.id)}_logs: {}`);
  push('  ds_agent_state: {}', '');
  return L.join('\n');
}
