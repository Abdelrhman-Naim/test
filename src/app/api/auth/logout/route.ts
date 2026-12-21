import { NextRequest, NextResponse } from 'next/server';
import { getStore } from '@/lib/db';
import { requireUser, sessionCookie, validateOrigin, withApiError } from '../../_shared';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function POST(req: NextRequest) {
  return withApiError(async () => {
    validateOrigin(req);
    const store = await getStore();
    const { token } = await requireUser(req, store);
    await store.deleteSession(token);
    const response = NextResponse.json({ ok: true });
    response.cookies.set(sessionCookie(req, '', 0));
    return response;
  });
}
