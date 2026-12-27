import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { getStore } from '@/lib/db';
import {
  createSharedReport,
  listSharedReports,
  revokeSharedReport,
} from '@/lib/db-extensions';
import {
  readJsonBody,
  requireOwnedScan,
  requireUser,
  resolveAppOrigin,
  validateOrigin,
  withApiError,
} from '@/app/api/_shared';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

const shareSchema = z.object({
  expiresInHours: z.number().int().min(1).max(720).default(168),
  includeEvidence: z.boolean().default(false),
});

export async function GET(
  req: NextRequest,
  { params }: { params: Promise<{ id: string }> },
) {
  return withApiError(async () => {
    const { id } = await params;
    const store = await getStore();
    const { owner } = await requireUser(req, store);
    await requireOwnedScan(store, owner, id);
    const shares = await listSharedReports(store, owner, id);
    return NextResponse.json({ shares });
  });
}

export async function POST(
  req: NextRequest,
  { params }: { params: Promise<{ id: string }> },
) {
  return withApiError(async () => {
    validateOrigin(req);
    const { id } = await params;
    const store = await getStore();
    const { owner } = await requireUser(req, store);
    await requireOwnedScan(store, owner, id);
    const parsed = shareSchema.parse(await readJsonBody(req));
    const { token, share } = await createSharedReport(store, owner, id, parsed);
    const origin = resolveAppOrigin(req);
    return NextResponse.json(
      {
        share,
        token,
        shareUrl: `${origin}/shared/${token}`,
      },
      { status: 201 },
    );
  });
}

export async function DELETE(
  req: NextRequest,
  { params }: { params: Promise<{ id: string }> },
) {
  return withApiError(async () => {
    validateOrigin(req);
    const { id } = await params;
    const store = await getStore();
    const { owner } = await requireUser(req, store);
    await requireOwnedScan(store, owner, id);
    const shareId = req.nextUrl.searchParams.get('shareId') || undefined;
    await revokeSharedReport(store, owner, id, shareId);
    return NextResponse.json({ revoked: true });
  });
}
