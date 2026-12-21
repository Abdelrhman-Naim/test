import { NextRequest, NextResponse } from 'next/server';
import { getStore } from '@/lib/db';
import {
  activeAiStatus,
  requireUser,
  serverlessWorkerStatus,
  withApiError,
} from '../_shared';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function GET(req: NextRequest) {
  return withApiError(async () => {
    const store = await getStore();
    const { user, owner } = await requireUser(req, store);
    const [projects, scans, repositories] = await Promise.all([
      store.projects(owner),
      store.scans(owner),
      store.repositories(owner),
    ]);
    const maybeConfigs = await Promise.all(
      projects.map((p) => store.apiConfig(owner, p.id))
    );
    const apiConfigs = maybeConfigs.filter((c): c is NonNullable<typeof c> => c !== null);

    return NextResponse.json({
      user,
      projects,
      scans,
      repositories,
      apiConfigs,
      ...serverlessWorkerStatus(),
      ai: activeAiStatus(),
    });
  });
}
