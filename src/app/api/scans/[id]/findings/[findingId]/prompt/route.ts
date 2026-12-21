import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { getStore } from '@/lib/db';
import { remediationPrompt } from '@/lib/prompts';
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

const langSchema = z.object({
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
    if (!(await store.allow('prompt:' + owner, 60, 3600000))) {
      fail(429, 'محاولات إنشاء البرومبت كثيرة؛ حاول لاحقًا');
    }
    const finding = scan.result?.findings.find((f) => f.id === findingId);
    if (!finding) fail(404, 'المشكلة غير موجودة');

    const input = langSchema.parse(await readOptionalJsonBody(req));
    return NextResponse.json({
      prompt: remediationPrompt(finding, input.lang ?? 'en'),
    });
  });
}
