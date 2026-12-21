import { NextRequest, NextResponse } from 'next/server';
import { getStore } from '@/lib/db';
import { demoReport } from '@/lib/demo';
import { fail, requireUser, validateOrigin, withApiError } from '../_shared';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function POST(req: NextRequest) {
  return withApiError(async () => {
    validateOrigin(req);
    const store = await getStore();
    const { owner } = await requireUser(req, store);
    if (!(await store.allow('demo:' + owner, 10, 86400000))) {
      fail(429, 'وصلت إلى حد التقارير التوضيحية');
    }
    const projects = await store.projects(owner);
    const project =
      projects.find((p) => p.name === 'مشروع توضيحي') ??
      (await store.createProject(owner, 'مشروع توضيحي', 'https://academy.example/'));
    const scan = await store.addDemo(owner, project, demoReport());
    return NextResponse.json({ scan });
  });
}
