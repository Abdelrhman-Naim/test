import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { getStore } from '@/lib/db';
import { runJob } from '@/lib/jobs';
import { runRepositoryJob } from '@/lib/repository/job';
import {
  fail,
  readJsonBody,
  requireOwnedProject,
  requireUser,
  scheduleAfter,
  scrubText,
  validateOrigin,
  withApiError,
} from '../../../_shared';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';
export const maxDuration = 300;

const scanSchema = z.object({
  authorized: z.boolean(),
  kind: z.enum(['url', 'repository']).optional(),
  dependencyAudit: z.boolean().optional(),
  runtimeSecurity: z.boolean().optional(),
  apiTests: z.boolean().optional(),
  mode: z.enum(['full', 'quick']).optional(),
  maxPages: z.number().int().min(1).max(10000).optional(),
});

async function runScanInBackground(scanId: string): Promise<void> {
  let store: Awaited<ReturnType<typeof getStore>> | null = null;
  let job: Awaited<ReturnType<Awaited<ReturnType<typeof getStore>>['startScan']>> = null;
  try {
    store = await getStore();
    job = await store.startScan(scanId);
    if (!job) return;
    if (job.kind === 'repository') {
      await runRepositoryJob(store, job);
    } else {
      await runJob(store, job);
    }
  } catch (error) {
    if (!store || !job) return;
    const msg = scrubText(error instanceof Error ? error.message : 'تعذر تنفيذ الفحص');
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
            scope: scrubText(
              job.repository
                ? `https://github.com/${job.repository.owner}/${job.repository.name}`
                : ''
            ),
            engine:
              job.kind === 'repository'
                ? 'aegis-repository-security@0.12.0'
                : 'aegis-link-audit@0.12.0',
          },
          msg
        )
        .catch(() => {});
    }
  }
}

export async function POST(
  req: NextRequest,
  ctx: { params: Promise<{ id: string }> }
) {
  return withApiError(async () => {
    validateOrigin(req);
    const { id } = await ctx.params;
    const store = await getStore();
    const { owner } = await requireUser(req, store);
    const project = await requireOwnedProject(store, owner, id);
    if (!(await store.allow('scan:' + owner, 30, 3600000))) {
      fail(429, 'محاولات فحص كثيرة؛ حاول لاحقًا');
    }

    const input = scanSchema.parse(await readJsonBody(req));
    if (input.authorized !== true) {
      fail(400, 'يلزم إقرار صلاحية فحص الهدف المختار');
    }

    const scan = await store.queueScan(owner, project.id, {
      kind: input.kind,
      dependencyAudit: input.dependencyAudit,
      runtimeSecurity: input.runtimeSecurity,
      apiTests: input.apiTests,
      mode: input.mode,
      maxPages: input.maxPages,
    });

    scheduleAfter(() => runScanInBackground(scan.id));
    return NextResponse.json({ scan }, { status: 202 });
  });
}
