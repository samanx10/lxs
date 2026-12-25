import type { FastifyBaseLogger } from 'fastify';
import {
  type AssessIncidentJob,
  type AutoBlockJob,
  digestCron,
  type ExportProjectJob,
  getBoss,
  type NarrateIncidentJob,
  type NotifyIncidentJob,
  type ProcessEventsJob,
  QUEUES,
  setInProcessAssessor,
  setInProcessAutoBlocker,
  setInProcessExporter,
  setInProcessNarrator,
  setInProcessNotifier,
  setInProcessProcessor,
} from '../jobs/queue.js';
import { timeJob } from '../plugins/metrics.js';
import { assessIncident } from './assess-incident.js';
import { autoBlockIncident } from './auto-block.js';
import { loadDetection } from './detection.js';
import { exportProject } from './export-project.js';
import {
  autoCloseNoise,
  blocklistExpiry,
  dailyDataMaintenance,
  exportCleanup,
  sensorStaleness,
} from './maintenance.js';
import { llmConfig, narrateIncident } from './narrator.js';
import { notifyIncident } from './notify-incident.js';
import { processEvents } from './process-events.js';
import { weeklyDigest } from './weekly-digest.js';

const timers: NodeJS.Timeout[] = [];

/** pg-boss's minimum. Its default (2 s, one job at a time) drained half a job per second for everyone. */
const POLL_SECONDS = 0.5;

/**
 * Run a batch of jobs side by side. Jobs with the same payload run once (two jobs for one
 * incident must not both act on it). A failed job is reported on its own, so it is retried
 * without repeating the others: pg-boss only completes jobs that are still active.
 */
export async function runBatch<T extends object>(
  jobs: { id: string; data: T }[],
  run: (data: T) => Promise<unknown>,
  fail: (id: string, err: unknown) => Promise<unknown>,
): Promise<void> {
  const byPayload = new Map<string, { id: string; data: T }[]>();
  for (const j of jobs) {
    const key = JSON.stringify(j.data);
    byPayload.set(key, [...(byPayload.get(key) ?? []), j]);
  }
  await Promise.all(
    [...byPayload.values()].map(async (same) => {
      try {
        await run(same[0]!.data);
      } catch (err) {
        for (const j of same) await fail(j.id, err);
      }
    }),
  );
}

/** Register queue handlers + schedules (ROLE=worker|all). Falls back to timers when pg-boss is unavailable. */
export async function startWorker(log: FastifyBaseLogger): Promise<void> {
  const det = await loadDetection();
  void det;
  setInProcessProcessor(processEvents);
  setInProcessNarrator(narrateIncident);
  setInProcessAssessor(assessIncident);
  setInProcessNotifier(notifyIncident);
  setInProcessAutoBlocker(autoBlockIncident);
  setInProcessExporter((id) => exportProject(id));
  log.info(
    llmConfig
      ? `worker: LLM narrator on (${llmConfig.provider}, ${llmConfig.model})`
      : 'worker: LLM narrator off (no usable LLM_API_KEY); incidents keep template summaries',
  );

  const guard = (name: string, fn: () => Promise<unknown>) => async () => {
    try {
      await fn();
    } catch (err) {
      log.error({ err, job: name }, 'job failed');
    }
  };

  const boss = getBoss();
  if (boss) {
    const work = <T extends object>(
      queue: string,
      batchSize: number,
      run: (data: T) => Promise<unknown>,
    ) =>
      boss.work<T>(queue, { batchSize, pollingIntervalSeconds: POLL_SECONDS }, (jobs) =>
        runBatch(
          jobs,
          (data) => timeJob(queue, () => run(data)),
          async (id, err) => {
            log.warn({ err, job: queue, id }, 'job failed; pg-boss will retry it');
            await boss.fail(queue, id, { message: String((err as Error)?.message ?? err) });
          },
        ),
      );
    // Batch sizes stay well under the database pool (10): processing holds a connection per
    // job, the alert and block jobs mostly wait on short queries or on webhooks.
    await work<ProcessEventsJob>(QUEUES.processEvents, 4, processEvents);
    await work<NarrateIncidentJob>(QUEUES.narrateIncident, 4, (d) => narrateIncident(d.incidentId));
    await work<AssessIncidentJob>(QUEUES.assessIncident, 4, (d) => assessIncident(d.incidentId));
    await work<NotifyIncidentJob>(QUEUES.notifyIncident, 20, (d) => notifyIncident(d.incidentId));
    await work<AutoBlockJob>(QUEUES.autoBlock, 20, (d) => autoBlockIncident(d.incidentId));
    await work<ExportProjectJob>(QUEUES.exportProject, 1, (d) => exportProject(d.exportId));
    const cron = async (queue: string, expr: string, fn: () => Promise<unknown>) => {
      await boss.schedule(queue, expr);
      await boss.work(queue, async () => {
        await timeJob(queue, fn);
      });
    };
    await cron(QUEUES.sweep, '* * * * *', () => processEvents({}));
    await cron(QUEUES.blocklistExpiry, '* * * * *', blocklistExpiry);
    await cron(QUEUES.autoCloseNoise, '0 * * * *', async () => {
      await autoCloseNoise();
      await exportCleanup();
    });
    // Retention, credential hashing, project hard-delete and export expiry (data handling).
    await cron(QUEUES.retentionPurge, '0 3 * * *', dailyDataMaintenance);
    const digest = digestCron();
    if (digest) await cron(QUEUES.weeklyDigest, digest, () => weeklyDigest(new Date(), log));
    else await boss.unschedule(QUEUES.weeklyDigest).catch(() => {});
    log.info('worker: pg-boss handlers registered');
  } else {
    // Degraded mode: plain timers (single instance only).
    timers.push(
      setInterval(
        guard('sweep', () => processEvents({})),
        10_000,
      ),
    );
    timers.push(setInterval(guard('blocklist-expiry', blocklistExpiry), 60_000));
    timers.push(setInterval(guard('auto-close-noise', autoCloseNoise), 3_600_000));
    timers.push(
      setInterval(
        guard('export-cleanup', () => exportCleanup()),
        3_600_000,
      ),
    );
    timers.push(
      setInterval(
        guard('retention-purge', async () =>
          new Date().getUTCHours() === 3 ? dailyDataMaintenance() : undefined,
        ),
        3_600_000,
      ),
    );
    // Digest: an hourly check (DIGEST_CRON is not parsed here). It reports the last complete
    // week, so any hour from Monday 09:00 UTC on is right; the per-project, per-week claim in
    // digest_runs turns the repeats into no-ops.
    if (digestCron())
      timers.push(
        setInterval(
          guard('weekly-digest', async () => {
            const now = new Date();
            return now.getUTCDay() === 1 && now.getUTCHours() < 9
              ? undefined
              : weeklyDigest(now, log);
          }),
          3_600_000,
        ),
      );
    log.warn('worker: running in degraded timer mode (no pg-boss)');
  }
  timers.push(setInterval(guard('sensor-staleness', sensorStaleness), 30_000));
  // Pick up anything left unprocessed from before this boot.
  void guard('boot-sweep', () => processEvents({}))();
}

export function stopWorker(): void {
  for (const t of timers) clearInterval(t);
  timers.length = 0;
}
