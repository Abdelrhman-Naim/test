import { resolveTxt } from 'node:dns/promises';
import { NextRequest, NextResponse } from 'next/server';
import { getStore } from '@/lib/db';
import { collect } from '@/lib/network';
import {
  fail,
  readJsonBody,
  requireOwnedProject,
  requireUser,
  validateOrigin,
  withApiError,
} from '../../../_shared';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function POST(
  req: NextRequest,
  ctx: { params: Promise<{ id: string }> }
) {
  return withApiError(async () => {
    validateOrigin(req);
    const { id } = await ctx.params;
    const store = await getStore();
    const { owner } = await requireUser(req, store);
    const project = await requireOwnedProject(store, owner, id);
    if (!(await store.allow('verify:' + owner, 10, 3600000))) {
      fail(429, 'محاولات تحقق كثيرة؛ حاول لاحقًا');
    }

    const input = await readJsonBody(req);
    let verified = false;
    if (input.method === 'dns') {
      try {
        const records = await Promise.race([
          resolveTxt('_aegis-audit.' + new URL(project.url).hostname),
          new Promise<never>((_, reject) => {
            const t = setTimeout(() => reject(new Error('DNS timeout')), 5000);
            t.unref();
          }),
        ]);
        verified = records.some((record) => record.join('') === 'aegis-audit=' + project.token);
      } catch {
        verified = false;
      }
    } else if (input.method === 'file') {
      const response = await collect(
        new URL('/.well-known/aegis-audit.txt', project.url).href,
        new URL(project.url).origin
      );
      verified = response.status === 200 && response.body.trim() === project.token;
    } else {
      fail(400, 'اختر تحقق DNS أو ملف');
    }

    if (!verified) {
      fail(400, 'لم يعثر على رمز التحقق المطابق؛ راجع الملف أو سجل DNS وانتظر انتشاره');
    }
    await store.verifyProject(owner, project.id);
    return NextResponse.json({ project: await store.ownedProject(owner, project.id) });
  });
}
