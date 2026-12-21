import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { enrichFinding } from '@/lib/ai';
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

const explainSchema = z.object({
  lang: z.enum(['en', 'ar']).optional(),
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
    const scan = await requireOwnedScan(store, owner, id);
    const finding = scan.result?.findings.find((f) => f.id === findingId);
    if (!finding) fail(404, 'المشكلة غير موجودة');

    const input = explainSchema.parse(await readOptionalJsonBody(req));
    if (!(await store.allow('ai:' + owner, 10, 3600000))) {
      fail(429, 'وصلت إلى حد طلبات AI التجريبي');
    }

    const enriched = await enrichFinding(finding, input.lang ?? 'en');
    return NextResponse.json({
      ...enriched,
      source: enriched.provider,
    });
  });
}
