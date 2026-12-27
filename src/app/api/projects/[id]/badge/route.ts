import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { getStore } from '@/lib/db';
import { getProjectBadge, upsertProjectBadge } from '@/lib/db-extensions';
import {
  readJsonBody,
  requireOwnedProject,
  requireUser,
  validateOrigin,
  withApiError,
} from '@/app/api/_shared';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

const badgeSchema = z.object({
  enabled: z.boolean(),
  rotate: z.boolean().optional(),
});

export async function GET(
  req: NextRequest,
  { params }: { params: Promise<{ id: string }> },
) {
  return withApiError(async () => {
    const { id } = await params;
    const store = await getStore();
    const { owner } = await requireUser(req, store);
    await requireOwnedProject(store, owner, id);
    const badge = await getProjectBadge(store, owner, id);
    return NextResponse.json({ badge });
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
    await requireOwnedProject(store, owner, id);
    const parsed = badgeSchema.parse(await readJsonBody(req));
    const badge = await upsertProjectBadge(store, owner, id, parsed);
    return NextResponse.json({ badge });
  });
}
