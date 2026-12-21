import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { getStore } from '@/lib/db';
import { scanRemediationPrompt } from '@/lib/prompts';
import {
  fail,
  readOptionalJsonBody,
  requireOwnedScan,
  requireUser,
  validateOrigin,
  withApiError,
} from '../../../_shared';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

const promptSelectionSchema = z.object({
  findingIds: z.array(z.string().max(200)).max(2000).optional(),
  lang: z.enum(['en', 'ar']).optional(),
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
    const scan = await requireOwnedScan(store, owner, id);
    if (!(await store.allow('prompt:' + owner, 60, 3600000))) {
      fail(429, 'محاولات إنشاء البرومبت كثيرة؛ حاول لاحقًا');
    }
    const selection = promptSelectionSchema.parse(await readOptionalJsonBody(req));
    return NextResponse.json({
      prompt: scanRemediationPrompt(scan, selection.findingIds, selection.lang ?? 'en'),
    });
  });
}
