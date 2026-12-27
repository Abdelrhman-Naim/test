import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { getStore } from '@/lib/db';
import { createApiToken, listApiTokens } from '@/lib/db-extensions';
import {
  fail,
  readJsonBody,
  requireUser,
  validateOrigin,
  withApiError,
} from '@/app/api/_shared';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

const createTokenSchema = z.object({
  name: z.string().min(1).max(80),
  scopes: z.array(z.enum(['read', 'scan', 'manage'])).min(1).max(3).default(['read']),
  expiresInDays: z.number().int().min(1).max(365).nullable().optional(),
});

export async function GET(req: NextRequest) {
  return withApiError(async () => {
    const store = await getStore();
    const { owner } = await requireUser(req, store);
    const tokens = await listApiTokens(store, owner);
    return NextResponse.json({ tokens });
  });
}

export async function POST(req: NextRequest) {
  return withApiError(async () => {
    validateOrigin(req);
    const store = await getStore();
    const { owner } = await requireUser(req, store);
    if (!(await store.allow(`token-create:${owner}`, 10, 60 * 60_000))) {
      fail(429, 'Too many API tokens created recently');
    }
    const parsed = createTokenSchema.parse(await readJsonBody(req));
    const { token, info } = await createApiToken(store, owner, parsed);
    return NextResponse.json({ token, info }, { status: 201 });
  });
}
