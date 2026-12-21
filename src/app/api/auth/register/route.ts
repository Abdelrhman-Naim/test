import { NextRequest, NextResponse } from 'next/server';
import { hashPassword } from '@/lib/auth';
import { getStore } from '@/lib/db';
import {
  fail,
  parseAndLimitAuthCredentials,
  sessionCookie,
  validateOrigin,
  withApiError,
} from '../../_shared';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function POST(req: NextRequest) {
  return withApiError(async () => {
    validateOrigin(req);
    const store = await getStore();
    const { email, password } = await parseAndLimitAuthCredentials(req, store);
    if (process.env.REGISTRATION_OPEN === 'false') {
      fail(403, 'التسجيل التجريبي مغلق حاليًا');
    }
    if (await store.userByEmail(email)) {
      fail(400, 'تعذر إنشاء الحساب بهذا البريد');
    }
    const user = await store.createUser(email, hashPassword(password));
    const token = await store.createSession(user.id);
    const response = NextResponse.json({ user: { id: user.id, email: user.email } });
    response.cookies.set(sessionCookie(req, token));
    return response;
  });
}
