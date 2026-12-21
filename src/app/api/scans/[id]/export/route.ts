import { NextRequest, NextResponse } from 'next/server';
import { getStore } from '@/lib/db';
import { markdownReport, type PromptLang } from '@/lib/prompts';
import { requireOwnedScan, requireUser, withApiError } from '../../../_shared';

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
    const scan = await requireOwnedScan(store, owner, id);
    const langParam = req.nextUrl.searchParams.get('lang');
    const lang: PromptLang = langParam === 'ar' ? 'ar' : 'en';
    return NextResponse.json({ markdown: markdownReport(scan, lang) });
  });
}
