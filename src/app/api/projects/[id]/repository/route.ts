import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { getStore } from '@/lib/db';
import { GitHubReader, parseRepository } from '@/lib/repository/github';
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

const linkSchema = z.object({
  url: z.string().max(500),
  branch: z.string().trim().max(200).optional(),
  token: z
    .string()
    .max(255)
    .regex(/^(?:github_pat_[A-Za-z0-9_]{20,240})?$/)
    .optional(),
  authorized: z.literal(true),
});

export async function GET(
  req: NextRequest,
  ctx: { params: Promise<{ id: string }> }
) {
  return withApiError(async () => {
    const { id } = await ctx.params;
    const store = await getStore();
    const { owner } = await requireUser(req, store);
    const project = await requireOwnedProject(store, owner, id);
    return NextResponse.json({ repository: await store.repository(owner, project.id) });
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
    if (!(await store.allow('repository-link:' + owner, 15, 3600000))) {
      fail(429, 'محاولات ربط كثيرة؛ حاول لاحقًا');
    }

    const input = linkSchema.parse(await readJsonBody(req));
    if (input.token && !credentialOriginAllowed(resolveAppOrigin(req))) {
      fail(400, 'إرسال توكن GitHub يتطلب HTTPS أو تشغيل localhost للتطوير');
    }

    const target = parseRepository(input.url);
    const reader = new GitHubReader(target, input.token ?? '');
    const signal = AbortSignal.any([req.signal, AbortSignal.timeout(20000)]);
    const info = await reader.info(signal);
    const branch = input.branch || info.defaultBranch;
    await reader.resolve(branch, signal);

    const repository = await store.linkRepository(
      owner,
      project.id,
      { ...target, branch, private: info.private },
      input.token ?? ''
    );
    return NextResponse.json({ repository });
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
    await store.unlinkRepository(owner, project.id);
    return NextResponse.json({ ok: true });
  });
}
