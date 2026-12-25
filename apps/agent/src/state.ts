import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { RegisterResponse } from './platform.js';
import type { RemotePolicy } from './policy.js';
import type { Logger } from './telemetry.js';

export interface SavedState {
  registration: RegisterResponse;
  policy?: RemotePolicy;
}

/**
 * What the agent needs to keep protecting the app when it restarts while the platform is down: its
 * registration (sensor id, password salt) and the last policy. Kept in the agent's own state volume.
 * The ingest key is never written: only a fingerprint of endpoint + key, so state saved for another
 * project or platform is ignored.
 */
export class StateFile {
  private readonly file: string;
  private readonly binding: string;
  private state: SavedState | null = null;

  constructor(
    dir: string,
    endpoint: string,
    key: string,
    private readonly log?: Logger,
  ) {
    this.file = path.join(dir, 'agent-state.json');
    this.binding = createHash('sha256').update(`${endpoint}\n${key}`).digest('hex').slice(0, 32);
  }

  load(): SavedState | null {
    try {
      const j = JSON.parse(fs.readFileSync(this.file, 'utf8')) as Partial<SavedState> & {
        version?: number;
        binding?: string;
      };
      if (j.version !== 1 || j.binding !== this.binding) return null;
      const r = j.registration;
      if (typeof r?.sensor_id !== 'string' || typeof r.password_salt !== 'string') return null;
      const p = j.policy;
      const usable =
        p !== undefined &&
        Number.isFinite(p.version) &&
        [p.blocklist, p.watchlist, p.allowlist].every(Array.isArray);
      this.state = { registration: r, ...(usable ? { policy: p } : {}) };
      return this.state;
    } catch {
      return null; // first run, or unreadable: start from the platform
    }
  }

  saveRegistration(registration: RegisterResponse): void {
    this.state = { ...this.state, registration };
    this.write();
  }

  savePolicy(policy: RemotePolicy): void {
    if (!this.state) return; // nothing to resume without a registration
    this.state = { ...this.state, policy };
    this.write();
  }

  private write(): void {
    try {
      fs.mkdirSync(path.dirname(this.file), { recursive: true });
      const tmp = `${this.file}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify({ version: 1, binding: this.binding, ...this.state }), {
        mode: 0o600,
      });
      fs.renameSync(tmp, this.file);
    } catch (e) {
      this.log?.warn('could not save agent state', { error: (e as Error).message });
    }
  }
}
