import { createHash } from 'node:crypto';
import { isIP } from 'node:net';
import { redactText } from '../../../packages/findings/redact';
import { assertPublicAddress, redact, safeFetchPage, type ResourceOptions } from '../network';
import { getRuleSecurityMeta } from '../security-metadata';
import type { AuditCheck, Finding, HttpPage, SecurityDetail } from '../types';

const URLHAUS_ENDPOINT = 'https://urlhaus-api.abuse.ch/v1/host/';
const URLHAUS_TIMEOUT_MS = 5000;
const URLHAUS_MAX_RESPONSE_BYTES = 512 * 1024;
const URLHAUS_MAX_HOSTS = 15;
const URLHAUS_RULE = 'intel.urlhaus-host';
const PUBLIC_HOSTNAME_PATTERN = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

export type ThreatMatch = {
  host: string;
  threat?: string;
  urlsCount: number;
  urlhausReference?: string;
  tags?: string[];
};

export type JsonTransport = (
  url: string,
  options: {
    method: 'POST';
    headers: Record<string, string>;
    body: string;
    signal?: AbortSignal;
  }
) => Promise<Record<string, unknown>>;

export type UrlhausPageFetcher = (
  url: string,
  options: ResourceOptions
) => Promise<HttpPage>;

function scrubText(value: string, extraSecrets: readonly string[] = []): string {
  return redact(redactText(value, extraSecrets));
}

async function withTimeoutSignal<T>(
  signal: AbortSignal | undefined,
  timeoutMs: number,
  fn: (combinedSignal: AbortSignal) => Promise<T>
): Promise<T> {
  if (signal?.aborted) {
    throw new Error('URLhaus request aborted');
  }
  const controller = new AbortController();
  const onAbort = () => controller.abort(signal?.reason);
  signal?.addEventListener('abort', onAbort, { once: true });
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  timer.unref?.();
  try {
    return await fn(controller.signal);
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener('abort', onAbort);
  }
}

export function createUrlhausTransport(
  fetchPage: UrlhausPageFetcher = safeFetchPage
): JsonTransport {
  return async (url, options) => {
    const response = await fetchPage(url, {
      method: 'POST',
      redirect: 'error',
      maxResponseBytes: URLHAUS_MAX_RESPONSE_BYTES,
      headers: options.headers,
      body: options.body,
      signal: options.signal,
    });
    if (response.status !== 200) {
      throw new Error(`URLhaus HTTP ${response.status}`);
    }
    const contentType = response.headers['content-type'] ?? '';
    if (
      /text\/html|application\/xhtml\+xml/i.test(contentType) ||
      /^\s*</.test(response.body)
    ) {
      throw new Error('URLhaus returned HTML instead of JSON');
    }
    const parsed: unknown = JSON.parse(response.body);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('URLhaus JSON root is not an object');
    }
    return parsed as Record<string, unknown>;
  };
}

const defaultTransport = createUrlhausTransport(safeFetchPage);

function normalizePublicHost(rawInput: string): string | undefined {
  let candidate = rawInput.trim().toLowerCase().replace(/\.+$/, '');
  if (!candidate) return undefined;
  if (candidate.includes('://')) {
    try {
      const parsed = new URL(candidate);
      if (parsed.username || parsed.password) return undefined;
      candidate = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase().replace(/\.+$/, '');
    } catch {
      return undefined;
    }
  }
  if (!candidate || candidate.length > 253) return undefined;
  if (
    candidate === 'localhost' ||
    /\.(local|localhost|internal|test|invalid)$/.test(candidate)
  ) {
    return undefined;
  }
  if (isIP(candidate) !== 0) {
    try {
      assertPublicAddress(candidate);
      return candidate;
    } catch {
      return undefined;
    }
  }
  if (!PUBLIC_HOSTNAME_PATTERN.test(candidate)) return undefined;
  return candidate;
}

function buildSecurityDetail(basis: SecurityDetail['basis']): SecurityDetail {
  const meta = getRuleSecurityMeta(URLHAUS_RULE);
  return {
    group: 'exposure',
    basis,
    method: 'مطابقة أسماء المضيفين المكتشفين مع قاعدة بيانات التهديدات URLhaus عبر استعلام API موثق بمفتاح Auth-Key.',
    impact: meta.attackVector.ar,
    fixSteps: [
      'أزل أي مراجع أو تبعيات متصلة بالمضيف المصنف خبيثًا فورًا.',
      'تحقق من حزم البناء وتبعيات الطرف الثالث للتأكد من عدم حقن نطاقات ضارة.',
    ],
    verification: [
      'راجع سجلات URLhaus وتأكد من إزالة المضيف المصنف من الكود والواجهات.',
    ],
    references: [{ label: 'abuse.ch URLhaus', url: 'https://urlhaus.abuse.ch/' }],
  };
}

function buildFinding(
  host: string,
  match: ThreatMatch,
  safeEvidence: string
): Finding {
  const meta = getRuleSecurityMeta(URLHAUS_RULE);
  const safeUrl = scrubText(`https://${host}`);
  const fingerprint = createHash('sha256')
    .update(JSON.stringify(['attack_surface', URLHAUS_RULE, safeUrl, safeEvidence]))
    .digest('hex');

  return {
    id: fingerprint.slice(0, 20),
    rule: URLHAUS_RULE,
    category: 'attack_surface',
    severity: 'high',
    confidence: 'high',
    title: `مضيف مرصود في تغذية التهديدات URLhaus (${host})`,
    description: meta.attackVector.ar,
    url: safeUrl,
    evidence: safeEvidence,
    recommendation:
      'أزل الإشارة إلى المضيف المصنف في URLhaus فورًا وافحص سلامة الحزم والتبعيات المرتبطة به.',
    checks: [
      'تحقق من إزالة المضيف المصنف من الكود والموارد الخارجية ثم أعد الفحص.',
    ],
    security: buildSecurityDetail('indicator'),
    cweId: meta.cweId,
    owaspCategory: meta.owaspCategory,
    attackVector: meta.attackVector.en,
    status: 'open',
    fingerprint,
  };
}

function parseUrlsCount(payload: Record<string, unknown>, urlsList: unknown[]): number {
  if (typeof payload.urls_count === 'number' && Number.isFinite(payload.urls_count)) {
    return payload.urls_count;
  }
  if (
    typeof payload.urls_count === 'string' &&
    payload.urls_count.trim() !== '' &&
    Number.isFinite(Number(payload.urls_count))
  ) {
    return Number(payload.urls_count);
  }
  return urlsList.length;
}

function extractThreatInfo(urlsList: unknown[]): { threat?: string; tags: string[] } {
  let threat: string | undefined;
  const tags = new Set<string>();
  for (const item of urlsList) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
    const record = item as Record<string, unknown>;
    if (!threat && typeof record.threat === 'string' && record.threat.trim()) {
      threat = record.threat.trim();
    }
    if (Array.isArray(record.tags)) {
      for (const t of record.tags) {
        if (typeof t === 'string' && t.trim() && tags.size < 8) {
          tags.add(t.trim());
        }
      }
    }
  }
  return { threat, tags: [...tags] };
}

export async function checkHostsUrlhaus(
  hosts: string[],
  options?: { authKey?: string; transport?: JsonTransport; signal?: AbortSignal }
): Promise<{
  status: 'completed' | 'unavailable' | 'not_configured';
  matches: ThreatMatch[];
  checks: AuditCheck[];
  findings: Finding[];
}> {
  const authKey = (
    options?.authKey !== undefined ? options.authKey : process.env.URLHAUS_AUTH_KEY ?? ''
  ).trim();
  const title = 'فحص سمعة المضيفين الخارجيين عبر URLhaus';
  const recommendation =
    'اضبط URLHAUS_AUTH_KEY لتفعيل فحص سمعة المضيفين، وأزل أي مضيف مصنف خبيثًا من مراجع التطبيق.';

  if (!authKey) {
    return {
      status: 'not_configured',
      matches: [],
      checks: [
        {
          id: `${URLHAUS_RULE}|unconfigured`,
          rule: URLHAUS_RULE,
          category: 'attack_surface',
          status: 'unavailable',
          unavailableReason: 'configuration_required',
          weight: 2,
          severity: 'high',
          title,
          url: URLHAUS_ENDPOINT,
          evidence: 'مفتاح URLHAUS_AUTH_KEY غير مضبوط؛ تعذر فحص المضيفين في قاعدة URLhaus.',
          recommendation,
          security: buildSecurityDetail('not_tested'),
        },
      ],
      findings: [],
    };
  }

  const uniqueHosts: string[] = [];
  const seen = new Set<string>();
  for (const rawHost of hosts) {
    const normalized = normalizePublicHost(rawHost);
    if (!normalized || seen.has(normalized)) continue;
    seen.add(normalized);
    uniqueHosts.push(normalized);
    if (uniqueHosts.length >= URLHAUS_MAX_HOSTS) break;
  }

  if (uniqueHosts.length === 0) {
    return {
      status: 'completed',
      matches: [],
      checks: [],
      findings: [],
    };
  }

  const matches: ThreatMatch[] = [];
  const checks: AuditCheck[] = [];
  const findings: Finding[] = [];
  const transport = options?.transport ?? defaultTransport;
  let hasError = false;

  for (let i = 0; i < uniqueHosts.length; i++) {
    const host = uniqueHosts[i];
    const safeHostUrl = scrubText(`https://${host}`, [authKey]);
    const checkId = `${URLHAUS_RULE}|${safeHostUrl}`;

    if (options?.signal?.aborted) {
      hasError = true;
      for (let j = i; j < uniqueHosts.length; j++) {
        const skippedHost = uniqueHosts[j];
        const skippedUrl = scrubText(`https://${skippedHost}`, [authKey]);
        checks.push({
          id: `${URLHAUS_RULE}|${skippedUrl}`,
          rule: URLHAUS_RULE,
          category: 'attack_surface',
          status: 'unavailable',
          unavailableReason: 'collection_error',
          weight: 2,
          severity: 'high',
          title,
          url: skippedUrl,
          evidence: 'أُلغي فحص سمعة المضيف عبر URLhaus قبل التنفيذ.',
          recommendation,
          security: buildSecurityDetail('not_tested'),
        });
      }
      break;
    }

    try {
      const payload = await withTimeoutSignal(
        options?.signal,
        URLHAUS_TIMEOUT_MS,
        (combinedSignal) =>
          transport(URLHAUS_ENDPOINT, {
            method: 'POST',
            headers: {
              'content-type': 'application/x-www-form-urlencoded',
              accept: 'application/json',
              'Auth-Key': authKey,
            },
            body: `host=${encodeURIComponent(host)}`,
            signal: combinedSignal,
          })
      );

      if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
        throw new Error('Invalid URLhaus JSON payload');
      }

      const queryStatus = payload.query_status;
      if (queryStatus === 'no_results') {
        checks.push({
          id: checkId,
          rule: URLHAUS_RULE,
          category: 'attack_surface',
          status: 'pass',
          weight: 2,
          severity: 'high',
          title,
          url: safeHostUrl,
          evidence: scrubText(`لم يرد المضيف ${host} في سجلات URLhaus للتهديدات.`, [authKey]),
          recommendation,
          security: buildSecurityDetail('indicator'),
        });
        continue;
      }

      if (queryStatus === 'ok') {
        const urlsList = Array.isArray(payload.urls) ? payload.urls : [];
        const urlsCount = parseUrlsCount(payload, urlsList);
        if (urlsCount > 0 || urlsList.length > 0) {
          const { threat, tags } = extractThreatInfo(urlsList);
          const urlhausReference =
            typeof payload.urlhaus_reference === 'string' && payload.urlhaus_reference.trim()
              ? scrubText(payload.urlhaus_reference.trim(), [authKey])
              : undefined;
          const match: ThreatMatch = {
            host,
            urlsCount: Math.max(urlsCount, urlsList.length),
            ...(threat ? { threat: scrubText(threat, [authKey]) } : {}),
            ...(urlhausReference ? { urlhausReference } : {}),
            ...(tags.length > 0 ? { tags: tags.map((t) => scrubText(t, [authKey])) } : {}),
          };
          matches.push(match);

          const detailParts = [`${match.urlsCount} رابطًا مرتبطًا بالتهديدات`];
          if (match.threat) detailParts.push(`التصنيف: ${match.threat}`);
          if (match.tags?.length) detailParts.push(`الوسوم: ${match.tags.join('، ')}`);
          const safeEvidence = scrubText(
            `أبلغت قاعدة URLhaus عن المضيف ${host} (${detailParts.join('؛ ')}).`,
            [authKey]
          ).slice(0, 600);

          checks.push({
            id: checkId,
            rule: URLHAUS_RULE,
            category: 'attack_surface',
            status: 'fail',
            weight: 2,
            severity: 'high',
            title,
            url: safeHostUrl,
            evidence: safeEvidence,
            recommendation,
            security: buildSecurityDetail('indicator'),
          });
          findings.push(buildFinding(host, match, safeEvidence));
          continue;
        }

        checks.push({
          id: checkId,
          rule: URLHAUS_RULE,
          category: 'attack_surface',
          status: 'pass',
          weight: 2,
          severity: 'high',
          title,
          url: safeHostUrl,
          evidence: scrubText(`لم تُسجل روابط خبيثة نشطة للمضيف ${host} في URLhaus.`, [authKey]),
          recommendation,
          security: buildSecurityDetail('indicator'),
        });
        continue;
      }

      throw new Error(`Unexpected URLhaus query_status`);
    } catch {
      hasError = true;
      checks.push({
        id: checkId,
        rule: URLHAUS_RULE,
        category: 'attack_surface',
        status: 'unavailable',
        unavailableReason: 'collection_error',
        weight: 2,
        severity: 'high',
        title,
        url: safeHostUrl,
        evidence: scrubText(`تعذر التحقق من سمعة المضيف ${host} عبر URLhaus؛ لم تُحتسب النتيجة نجاحًا.`, [authKey]),
        recommendation,
        security: buildSecurityDetail('not_tested'),
      });
    }
  }

  return {
    status: hasError ? 'unavailable' : 'completed',
    matches,
    checks,
    findings,
  };
}
