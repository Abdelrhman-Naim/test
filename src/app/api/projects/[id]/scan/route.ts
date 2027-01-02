import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { getStore } from '@/lib/db';
import { runScanInBackground } from '@/lib/scan-runner';
import {
  fail,
  readJsonBody,
  requireOwnedProject,
  requireUser,
  scheduleAfter,
  validateOrigin,
  withApiError,
} from '../../../_shared';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';
export const maxDuration = 300;

const scanSchema = z.object({
  authorized: z.boolean(),
  kind: z.enum(['url', 'repository', 'combined']).optional(),
  dependencyAudit: z.boolean().optional(),
  runtimeSecurity: z.boolean().optional(),
  apiTests: z.boolean().optional(),
  mode: z.enum(['full', 'quick']).optional(),
  maxPages: z.number().int().min(1).max(50).optional(),
});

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
