import { NextRequest, NextResponse } from 'next/server';
import { getStore } from '@/lib/db';
import { revokeApiToken } from '@/lib/db-extensions';
import { requireUser, validateOrigin, withApiError } from '@/app/api/_shared';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function DELETE(
  req: NextRequest,
  { params }: { params: Promise<{ id: string }> },
) {
  return withApiError(async () => {
    validateOrigin(req);
    const { id } = await params;
    const store = await getStore();
    const { owner } = await requireUser(req, store);
    await revokeApiToken(store, owner, id);
    return NextResponse.json({ revoked: true });
  });
}
