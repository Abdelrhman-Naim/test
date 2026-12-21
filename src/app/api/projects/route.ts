import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { getStore } from '@/lib/db';
import { fail, readJsonBody, requireUser, validateOrigin, withApiError } from '../_shared';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

const createProjectSchema = z.object({
  name: z.string().trim().min(2).max(80),
  url: z.url().max(2048),
});

export async function POST(req: NextRequest) {
  return withApiError(async () => {
    validateOrigin(req);
    const store = await getStore();
    const { owner } = await requireUser(req, store);
    const parsed = createProjectSchema.safeParse(await readJsonBody(req));
    if (!parsed.success) {
      fail(400, 'اسم المشروع أو الرابط غير صالح');
    }
    const project = await store.createProject(owner, parsed.data.name, parsed.data.url);
    return NextResponse.json({ project });
  });
}
