import { NextRequest, NextResponse } from 'next/server';
import { getStore } from '@/lib/db';
import { getWebhookWithUrl, touchWebhookTriggered } from '@/lib/db-extensions';
import { dispatchWebhook } from '@/lib/webhooks';
import { fail, requireUser, validateOrigin, withApiError } from '@/app/api/_shared';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function POST(
  req: NextRequest,
  { params }: { params: Promise<{ id: string }> },
) {
  return withApiError(async () => {
    validateOrigin(req);
    const { id } = await params;
    const store = await getStore();
    const { owner } = await requireUser(req, store);
    if (!(await store.allow(`webhook-test:${owner}`, 6, 60_000))) {
      fail(429, 'Rate limit exceeded for webhook tests');
    }
    const hook = await getWebhookWithUrl(store, owner, id);
    if (!hook) fail(404, 'Webhook not found');
    const result = await dispatchWebhook(
      hook.provider,
      hook.url,
      {
        projectName: 'Kestrel Test Alert',
        scanId: 'test',
        score: 88,
        scoreDelta: -4,
        criticalCount: 0,
        highCount: 1,
        mediumCount: 2,
      },
      hook.chat_id ?? undefined,
    );
    if (result.ok) {
      await touchWebhookTriggered(store, hook.id);
    }
    return NextResponse.json({ ok: result.ok, status: result.status });
  });
}
