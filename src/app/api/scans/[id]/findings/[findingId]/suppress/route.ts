import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { getStore } from '@/lib/db';
import {
  fail,
  readOptionalJsonBody,
  requireOwnedScan,
  requireUser,
  validateOrigin,
  withApiError,
} from '../../../../../_shared';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

const suppressSchema = z.object({
  reason: z.string().max(500).optional(),
});

export async function POST(
  req: NextRequest,
  ctx: { params: Promise<{ id: string; findingId: string }> }
) {
  return withApiError(async () => {
    validateOrigin(req);
    const { id, findingId } = await ctx.params;
    const store = await getStore();
    const { owner } = await requireUser(req, store);
    await requireOwnedScan(store, owner, id);
    const input = suppressSchema.parse(await readOptionalJsonBody(req));
    const ok = await store.suppressFinding(owner, id, findingId, input.reason ?? '');
    if (!ok) fail(404, 'المشكلة غير موجودة');
    return NextResponse.json({ ok: true, status: 'suppressed' });
  });
}

export async function DELETE(
  req: NextRequest,
  ctx: { params: Promise<{ id: string; findingId: string }> }
) {
  return withApiError(async () => {
    validateOrigin(req);
    const { id, findingId } = await ctx.params;
    const store = await getStore();
    const { owner } = await requireUser(req, store);
    const ok = await store.restoreFinding(owner, id, findingId);
    if (!ok) fail(404, 'المشكلة غير موجودة');
    return NextResponse.json({ ok: true, status: 'open' });
  });
}
