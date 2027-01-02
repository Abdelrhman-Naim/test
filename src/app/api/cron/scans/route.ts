import { timingSafeEqual } from 'node:crypto';
import { NextRequest, NextResponse } from 'next/server';
import { getStore } from '@/lib/db';
import { listDueSchedules, markScheduleExecuted } from '@/lib/db-extensions';
import { runScanInBackground } from '@/lib/scan-runner';
import { scheduleAfter } from '@/app/api/_shared';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

function isCronAuthorized(req: NextRequest): boolean {
  const secret = process.env.CRON_SECRET?.trim();
  if (!secret || secret.length < 12) return false;
  const auth = req.headers.get('authorization') ?? '';
  const expected = `Bearer ${secret}`;
  const a = Buffer.from(auth, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

export async function GET(req: NextRequest) {
  if (!isCronAuthorized(req)) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }

  const store = await getStore();
  const due = await listDueSchedules(store, Date.now(), 3);
  const queued: { scheduleId: string; scanId: string | null; skipped?: string }[] = [];

  for (const item of due) {
    const project = await store.ownedProject(item.owner_id, item.project_id);
    if (!project) {
      await markScheduleExecuted(store, item.id, item.cadence, null);
      queued.push({ scheduleId: item.id, scanId: null, skipped: 'project_missing' });
      continue;
    }
    if ((item.kind === 'url' || item.kind === 'combined') && project.verified_until <= Date.now()) {
      await markScheduleExecuted(store, item.id, item.cadence, null);
      queued.push({ scheduleId: item.id, scanId: null, skipped: 'verification_expired' });
      continue;
    }
    const repo =
      item.kind === 'repository' || item.kind === 'combined'
        ? await store.repository(item.owner_id, item.project_id)
        : undefined;
    if ((item.kind === 'repository' || item.kind === 'combined') && !repo) {
      await markScheduleExecuted(store, item.id, item.cadence, null);
      queued.push({ scheduleId: item.id, scanId: null, skipped: 'repository_missing' });
      continue;
    }
    const scan = await store.queueScan(item.owner_id, item.project_id, {
      kind: item.kind,
      dependencyAudit: true,
      runtimeSecurity: true,
    });
    await markScheduleExecuted(store, item.id, item.cadence, scan.id);
    scheduleAfter(() => runScanInBackground(scan.id));
    queued.push({ scheduleId: item.id, scanId: scan.id });
  }

  return NextResponse.json({ ok: true, processed: queued.length, queued });
}
