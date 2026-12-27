import { redactText } from '../../packages/findings/redact';
import { validateTarget } from './network';
import { redact } from './redaction';

export type WebhookProvider = 'discord' | 'slack' | 'telegram' | 'generic';
export type WebhookMinSeverity = 'critical' | 'high' | 'medium';

export type WebhookAlertPayload = {
  projectName: string;
  scanId: string;
  score: number | null;
  scoreDelta: number | null;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  reportUrl?: string;
};

const PROVIDER_HOST_ALLOWLIST: Record<Exclude<WebhookProvider, 'generic'>, string[]> = {
  discord: ['discord.com', 'discordapp.com'],
  slack: ['hooks.slack.com'],
  telegram: ['api.telegram.org'],
};

const WEBHOOK_TIMEOUT_MS = 8000;

function scrub(text: string): string {
  return redact(redactText(text)).slice(0, 300);
}

/**
 * Validates outbound webhook URLs against strict HTTPS + provider allowlists
 * (or full SSRF validation via validateTarget for generic endpoints).
 */
export async function validateWebhookUrl(
  provider: WebhookProvider,
  rawUrl: string,
): Promise<URL> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error('Invalid webhook URL');
  }
  if (parsed.protocol !== 'https:') {
    throw new Error('Webhook URL must use HTTPS');
  }
  if (parsed.username || parsed.password) {
    throw new Error('Webhook URL must not embed credentials');
  }
  const host = parsed.hostname.toLowerCase();
  if (provider !== 'generic') {
    const allowed = PROVIDER_HOST_ALLOWLIST[provider];
    if (!allowed.includes(host)) {
      throw new Error(`Host ${host} is not allowed for ${provider} webhooks`);
    }
    return parsed;
  }
  await validateTarget(parsed.href);
  return parsed;
}

export function shouldTriggerWebhook(
  minSeverity: WebhookMinSeverity,
  onRegressionOnly: boolean,
  payload: WebhookAlertPayload,
): boolean {
  if (onRegressionOnly && (payload.scoreDelta === null || payload.scoreDelta >= 0)) {
    return false;
  }
  if (minSeverity === 'critical') return payload.criticalCount > 0;
  if (minSeverity === 'high') return payload.criticalCount > 0 || payload.highCount > 0;
  return payload.criticalCount > 0 || payload.highCount > 0 || payload.mediumCount > 0;
}

export function formatWebhookBody(
  provider: WebhookProvider,
  payload: WebhookAlertPayload,
  chatId?: string,
): Record<string, unknown> {
  const safeName = scrub(payload.projectName);
  const scoreText = payload.score === null ? 'N/A' : `${payload.score}%`;
  const deltaText =
    payload.scoreDelta === null
      ? ''
      : ` (${payload.scoreDelta >= 0 ? '+' : ''}${payload.scoreDelta}%)`;
  const summary = [
    `Kestrel Security Alert — ${safeName}`,
    `Score: ${scoreText}${deltaText}`,
    `Findings: Critical ${payload.criticalCount} · High ${payload.highCount} · Medium ${payload.mediumCount}`,
    payload.reportUrl ? `Report: ${scrub(payload.reportUrl)}` : '',
  ]
    .filter(Boolean)
    .join('\n');

  if (provider === 'discord') {
    return { content: summary };
  }
  if (provider === 'slack') {
    return { text: summary };
  }
  if (provider === 'telegram') {
    return {
      chat_id: chatId?.trim() || '',
      text: summary,
      disable_web_page_preview: true,
    };
  }
  return {
    event: 'kestrel.scan.alert',
    projectName: safeName,
    scanId: payload.scanId,
    score: payload.score,
    scoreDelta: payload.scoreDelta,
    counts: {
      critical: payload.criticalCount,
      high: payload.highCount,
      medium: payload.mediumCount,
    },
    ...(payload.reportUrl ? { reportUrl: scrub(payload.reportUrl) } : {}),
  };
}

export async function dispatchWebhook(
  provider: WebhookProvider,
  rawUrl: string,
  payload: WebhookAlertPayload,
  chatId?: string,
): Promise<{ ok: boolean; status: number }> {
  const url = await validateWebhookUrl(provider, rawUrl);
  const body = formatWebhookBody(provider, payload, chatId);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), WEBHOOK_TIMEOUT_MS);
  try {
    const res = await fetch(url.href, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
      signal: controller.signal,
    });
    return { ok: res.ok, status: res.status };
  } finally {
    clearTimeout(timer);
  }
}
