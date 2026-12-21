import { NextRequest, NextResponse } from 'next/server';
import { getStore } from '@/lib/db';
import {
  requireOwnedProject,
  requireUser,
  validateOrigin,
  withApiError,
} from '../../_shared';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function DELETE(
  req: NextRequest,
  ctx: { params: Promise<{ id: string }> }
) {
  return withApiError(async () => {
    validateOrigin(req);
    const { id } = await ctx.params;
    const store = await getStore();
    const { owner } = await requireUser(req, store);
    const project = await requireOwnedProject(store, owner, id);
    await store.deleteProject(owner, project.id);
    return NextResponse.json({ ok: true });
  });
}
