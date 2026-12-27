import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { getStore } from '@/lib/db';
import { createWebhook, listWebhooks } from '@/lib/db-extensions';
import { validateWebhookUrl } from '@/lib/webhooks';
import {
  fail,
  readJsonBody,
  requireUser,
  validateOrigin,
  withApiError,
} from '@/app/api/_shared';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

const webhookSchema = z.object({
  projectId: z.string().nullable().optional(),
  provider: z.enum(['discord', 'slack', 'telegram', 'generic']),
  url: z.string().url().max(600),
  chatId: z.string().max(100).nullable().optional(),
  minSeverity: z.enum(['critical', 'high', 'medium']).default('high'),
  onRegressionOnly: z.boolean().default(false),
});

export async function GET(req: NextRequest) {
  return withApiError(async () => {
    const store = await getStore();
    const { owner } = await requireUser(req, store);
    const webhooks = await listWebhooks(store, owner);
    return NextResponse.json({ webhooks });
  });
}

export async function POST(req: NextRequest) {
  return withApiError(async () => {
    validateOrigin(req);
    const store = await getStore();
    const { owner } = await requireUser(req, store);
    if (!(await store.allow(`webhook-create:${owner}`, 10, 60 * 60_000))) {
      fail(429, 'Too many webhook changes; try again later');
    }
    const parsed = webhookSchema.parse(await readJsonBody(req));
    if (parsed.provider === 'telegram' && !parsed.chatId?.trim()) {
      fail(400, 'Telegram webhooks require chatId');
    }
    try {
      await validateWebhookUrl(parsed.provider, parsed.url);
    } catch (err) {
      fail(400, err instanceof Error ? err.message : 'Invalid webhook URL');
    }
    const webhook = await createWebhook(store, owner, parsed);
    return NextResponse.json({ webhook }, { status: 201 });
  });
}
