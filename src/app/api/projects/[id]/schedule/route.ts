import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { getStore } from '@/lib/db';
import {
  deleteProjectSchedule,
  getProjectSchedule,
  upsertProjectSchedule,
} from '@/lib/db-extensions';
import {
  readJsonBody,
  requireOwnedProject,
  requireUser,
  validateOrigin,
  withApiError,
} from '@/app/api/_shared';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

const scheduleSchema = z.object({
  kind: z.enum(['url', 'repository', 'combined']).default('url'),
  cadence: z.enum(['daily', 'weekly']).default('weekly'),
  enabled: z.boolean().default(true),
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
    const schedule = await getProjectSchedule(store, owner, id);
    return NextResponse.json({ schedule });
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
    const parsed = scheduleSchema.parse(await readJsonBody(req));
    const schedule = await upsertProjectSchedule(store, owner, id, parsed);
    return NextResponse.json({ schedule });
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
    await requireOwnedProject(store, owner, id);
    await deleteProjectSchedule(store, owner, id);
    return NextResponse.json({ deleted: true });
  });
}
