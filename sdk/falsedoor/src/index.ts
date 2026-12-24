export type { DeclarativeConfig, DeclarativeDecoy } from './config.js';
export { defineConfig } from './config.js';
export { Falsedoor, isFalsedoor } from './create.js';
export { FalsedoorConfigError } from './errors.js';
export type {
  AssetOptions,
  AssetSpec,
  DecoySpec,
  FalsedoorOptions,
  HoneytokenOptions,
  HoneytokenSpec,
  NetDecoyType,
  Path,
  PostgresOptions,
  PostgresSpec,
  RedisOptions,
  RedisSpec,
  ResolvedConfig,
  SshOptions,
  SshSpec,
  TelemetryOptions,
  TelemetrySource,
  TrustProxyOption,
  WebAdminOptions,
  WebAdminSpec,
  WebBaitOptions,
  WebBaitSpec,
  WebBaitTemplate,
  WebDecoyType,
} from './types.js';
export { SDK_VERSION } from './version.js';
export { loadFalsedoorYaml, loadYamlConfig } from './yaml-config.js';
