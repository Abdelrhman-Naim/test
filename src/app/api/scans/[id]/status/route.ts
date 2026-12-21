import { NextRequest, NextResponse } from 'next/server';
import { getStore } from '@/lib/db';
import { fail, requireUser, withApiError } from '../../../_shared';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function GET(
  req: NextRequest,
  ctx: { params: Promise<{ id: string }> }
) {
  return withApiError(async () => {
    const { id } = await ctx.params;
    const store = await getStore();
    const { owner } = await requireUser(req, store);
    const status = await store.getScanStatus(owner, id);
    if (!status) fail(404, 'التقرير غير موجود');
    return NextResponse.json(status);
  });
}
