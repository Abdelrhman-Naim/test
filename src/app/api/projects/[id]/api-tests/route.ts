import { NextRequest, NextResponse } from 'next/server';
import { parseApiConfig, verifyApiConfig } from '@/lib/api-tests';
import { getStore } from '@/lib/db';
import { credentialOriginAllowed } from '@/lib/repository/vault';
import {
  fail,
  readJsonBody,
  requireOwnedProject,
  requireUser,
  resolveAppOrigin,
  validateOrigin,
  withApiError,
} from '../../../_shared';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function GET(
  req: NextRequest,
  ctx: { params: Promise<{ id: string }> }
) {
  return withApiError(async () => {
    const { id } = await ctx.params;
    const store = await getStore();
    const { owner } = await requireUser(req, store);
    const project = await requireOwnedProject(store, owner, id);
    return NextResponse.json({ config: await store.apiConfig(owner, project.id) });
  });
}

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

    if (!credentialOriginAllowed(resolveAppOrigin(req))) {
      fail(400, 'إرسال access tokens يتطلب HTTPS أو localhost للتطوير');
    }
    if (!(await store.allow('api-config:' + owner, 20, 3600000))) {
      fail(429, 'محاولات كثيرة؛ حاول لاحقًا');
    }

    const raw = await readJsonBody(req);
    if (raw.action === 'verify') {
      return NextResponse.json({
        config: await verifyApiConfig(store, owner, project.id, req.signal),
      });
    }
    return NextResponse.json({
      config: await store.saveApiConfig(owner, project.id, parseApiConfig(raw)),
    });
  });
}

export async function DELETE(
  req: NextRequest,
  ctx: { params: Promise<{ id: string }> }
) {
  return withApiError(async () => {
    validateOrigin(req);
    const { id } = await ctx.params;
    const store = await getStore();
    const { owner } = await requireUser(req, store);
    const project = await requireOwnedProject(store, owner, id);
    await store.deleteApiConfig(owner, project.id);
    return NextResponse.json({ ok: true });
  });
}
