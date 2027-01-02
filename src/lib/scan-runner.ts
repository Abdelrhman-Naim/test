import { runCombinedJob } from './combined-job';
import { getStore } from './db';
import { runJob } from './jobs';
import { runRepositoryJob } from './repository/job';
import { redact } from './redaction';
import { redactText } from '../../packages/findings/redact';

function scrub(text: string): string {
  return redact(redactText(text));
}

export async function runScanInBackground(scanId: string): Promise<void> {
  let store: Awaited<ReturnType<typeof getStore>> | null = null;
  let job: Awaited<ReturnType<Awaited<ReturnType<typeof getStore>>['startScan']>> = null;
  try {
    store = await getStore();
    job = await store.startScan(scanId);
    if (!job) return;
    if (job.kind === 'combined') {
      await runCombinedJob(store, job);
    } else if (job.kind === 'repository') {
      await runRepositoryJob(store, job);
    } else {
      await runJob(store, job);
    }
  } catch (error) {
    if (!store || !job) return;
    const msg = scrub(error instanceof Error ? error.message : 'Scan execution failed');
    const current = await store.ownedScan(job.owner_id, job.id).catch(() => null);
    if (current && ['queued', 'running'].includes(current.status)) {
      await store
        .finishScan(
          job.id,
          'failed',
          current.result ?? {
            findings: [],
            services: [],
            coverage: [],
            pages: [],
            errors: [msg],
            scope: scrub(
              job.repository
                ? `https://github.com/${job.repository.owner}/${job.repository.name}`
                : '',
            ),
            engine:
              job.kind === 'combined'
                ? 'kestrel-combined@0.12.0'
                : job.kind === 'repository'
                  ? 'aegis-repository-security@0.12.0'
                  : 'aegis-link-audit@0.12.0',
          },
          msg,
        )
        .catch(() => {});
    }
  }
}
