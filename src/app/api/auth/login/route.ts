import { NextRequest, NextResponse } from 'next/server';
import { verifyPassword } from '@/lib/auth';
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
    const user = await store.userByEmail(email);
    if (!user || !verifyPassword(password, user.password_hash)) {
      fail(401, 'البريد أو كلمة المرور غير صحيحة');
    }
    const token = await store.createSession(user.id);
    const response = NextResponse.json({ user: { id: user.id, email: user.email } });
    response.cookies.set(sessionCookie(req, token));
    return response;
  });
}
