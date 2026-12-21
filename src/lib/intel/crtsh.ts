import { isIP } from 'node:net';
import { redactText } from '../../../packages/findings/redact';
import { redact, safeFetchPage, validateTarget, type ResourceOptions } from '../network';
import { getRuleSecurityMeta } from '../security-metadata';
import type { AuditCheck, HttpPage, SecurityDetail, SubdomainEntry } from '../types';

const CRTSH_ENDPOINT = 'https://crt.sh/';
const CRTSH_TIMEOUT_MS = 5000;
const CRTSH_MAX_RESPONSE_BYTES = 1024 * 1024;
const CRTSH_MAX_SUBDOMAINS = 100;
const CRTSH_RULE = 'intel.crtsh-subdomains';
const HOSTNAME_LABEL_PATTERN = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

export type TextTransport = (
  url: string,
  options: { method: 'GET'; signal?: AbortSignal }
) => Promise<string>;

export type CrtShPageFetcher = (
  url: string,
  options: ResourceOptions
) => Promise<HttpPage>;

function scrubText(value: string): string {
  return redact(redactText(value));
}

async function withTimeoutSignal<T>(
  signal: AbortSignal | undefined,
  timeoutMs: number,
  fn: (combinedSignal: AbortSignal) => Promise<T>
): Promise<T> {
  if (signal?.aborted) {
    throw new Error('crt.sh request aborted');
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

export function createCrtShTransport(
  fetchPage: CrtShPageFetcher = safeFetchPage
): TextTransport {
  return async (url, options) => {
    const response = await fetchPage(url, {
      method: 'GET',
      redirect: 'error',
      maxResponseBytes: CRTSH_MAX_RESPONSE_BYTES,
      headers: { accept: 'application/json' },
      signal: options.signal,
    });
    if (response.status !== 200) {
      throw new Error(`crt.sh HTTP ${response.status}`);
    }
    const contentType = response.headers['content-type'] ?? '';
    if (
      /text\/html|application\/xhtml\+xml/i.test(contentType) ||
      /^\s*</.test(response.body)
    ) {
      throw new Error('crt.sh returned HTML instead of JSON');
    }
    return response.body;
  };
}

const defaultTransport = createCrtShTransport(safeFetchPage);

function buildSecurityDetail(basis: SecurityDetail['basis']): SecurityDetail {
  const meta = getRuleSecurityMeta(CRTSH_RULE);
  return {
    group: 'exposure',
    basis,
    method: 'استعلام سلبي في سجلات شفافية الشهادات (crt.sh) دون فحص أو اتصال بالنطاقات الفرعية المكتشفة.',
    impact: meta.attackVector.ar,
    fixSteps: [
      'راجع قائمة النطاقات الفرعية المكتشفة وتأكد من عدم بقاء بيئات تجريبية أو لوحات إدارة مكشوفة.',
      'أزل سجلات DNS غير المستخدمة أو قيد الوصول إلى البيئات الداخلية.',
    ],
    verification: [
      'تحقق من تطابق النطاقات الفرعية النشطة مع جرد الأصول المعتمد.',
    ],
    references: [{ label: 'crt.sh Certificate Transparency', url: 'https://crt.sh/' }],
  };
}

function normalizeCandidateHostname(rawLine: string, rootHostname: string): string | undefined {
  let candidate = rawLine.trim().toLowerCase().replace(/\.+$/, '');
  if (!candidate) return undefined;
  if (candidate.startsWith('*.')) {
    candidate = candidate.slice(2);
  }
  if (!candidate || candidate.length > 253 || !HOSTNAME_LABEL_PATTERN.test(candidate)) {
    return undefined;
  }
  if (candidate === rootHostname || !candidate.endsWith(`.${rootHostname}`)) {
    return undefined;
  }
  return candidate;
}

function parseCrtShEntries(rawText: string, rootHostname: string): SubdomainEntry[] {
  if (/^\s*</.test(rawText)) {
    throw new Error('crt.sh returned markup instead of JSON');
  }
  const parsed: unknown = JSON.parse(rawText);
  if (!Array.isArray(parsed)) {
    throw new Error('crt.sh JSON root is not an array');
  }

  const seen = new Map<string, SubdomainEntry>();
  for (const row of parsed) {
    if (!row || typeof row !== 'object' || Array.isArray(row)) continue;
    const record = row as Record<string, unknown>;
    if (typeof record.name_value !== 'string') continue;

    const timestampRaw =
      typeof record.entry_timestamp === 'string' && record.entry_timestamp.trim()
        ? record.entry_timestamp.trim()
        : typeof record.not_before === 'string' && record.not_before.trim()
          ? record.not_before.trim()
          : undefined;

    for (const line of record.name_value.split(/\r?\n/)) {
      const hostname = normalizeCandidateHostname(line, rootHostname);
      if (!hostname) continue;
      const existing = seen.get(hostname);
      if (!existing) {
        if (seen.size >= CRTSH_MAX_SUBDOMAINS) break;
        seen.set(hostname, {
          hostname,
          source: 'crtsh',
          ...(timestampRaw ? { firstSeen: timestampRaw } : {}),
        });
      } else if (timestampRaw && (!existing.firstSeen || timestampRaw < existing.firstSeen)) {
        existing.firstSeen = timestampRaw;
      }
    }
    if (seen.size >= CRTSH_MAX_SUBDOMAINS) break;
  }

  return [...seen.values()];
}

export async function discoverSubdomainsCrtSh(
  verifiedProjectUrl: string,
  options?: { transport?: TextTransport; signal?: AbortSignal }
): Promise<{ status: 'completed' | 'unavailable'; subdomains: SubdomainEntry[]; check: AuditCheck }> {
  const validated = validateTarget(verifiedProjectUrl);
  const safeOrigin = scrubText(validated.origin);
  const rootHostname = validated.hostname.replace(/^\[|\]$/g, '').toLowerCase().replace(/\.+$/, '');
  const checkId = `${CRTSH_RULE}|${safeOrigin}`;
  const title = 'اكتشاف النطاقات الفرعية عبر سجلات الشهادات (crt.sh)';
  const recommendation = 'راجع النطاقات الفرعية المكشوفة في سجلات الشهادات وأزل النطاقات المهجورة أو غير المحمية.';

  if (isIP(rootHostname) !== 0) {
    return {
      status: 'completed',
      subdomains: [],
      check: {
        id: checkId,
        rule: CRTSH_RULE,
        category: 'attack_surface',
        status: 'not_applicable',
        weight: 1,
        severity: 'info',
        title,
        url: safeOrigin,
        evidence: 'الهدف عنوان IP مباشر؛ لا تنطبق استعلامات النطاقات الفرعية عبر crt.sh.',
        recommendation,
        security: buildSecurityDetail('not_tested'),
      },
    };
  }

  if (options?.signal?.aborted) {
    return {
      status: 'unavailable',
      subdomains: [],
      check: {
        id: checkId,
        rule: CRTSH_RULE,
        category: 'attack_surface',
        status: 'unavailable',
        unavailableReason: 'collection_error',
        weight: 1,
        severity: 'info',
        title,
        url: safeOrigin,
        evidence: 'أُلغي استعلام سجلات الشهادات (crt.sh) قبل التنفيذ.',
        recommendation,
        security: buildSecurityDetail('not_tested'),
      },
    };
  }

  const transport = options?.transport ?? defaultTransport;
  const queryUrl = `${CRTSH_ENDPOINT}?q=${encodeURIComponent(`%.${rootHostname}`)}&output=json`;

  try {
    const rawBody = await withTimeoutSignal(options?.signal, CRTSH_TIMEOUT_MS, (combinedSignal) =>
      transport(queryUrl, { method: 'GET', signal: combinedSignal })
    );
    const subdomains = parseCrtShEntries(rawBody, rootHostname);
    return {
      status: 'completed',
      subdomains,
      check: {
        id: checkId,
        rule: CRTSH_RULE,
        category: 'attack_surface',
        status: 'pass',
        weight: 1,
        severity: 'info',
        title,
        url: safeOrigin,
        evidence: scrubText(
          `رُصد ${subdomains.length} نطاقًا فرعيًا فريدًا عبر سجلات شفافية الشهادات لـ ${rootHostname} دون إرسال أي طلبات إليها.`
        ),
        recommendation,
        security: buildSecurityDetail('indicator'),
      },
    };
  } catch {
    return {
      status: 'unavailable',
      subdomains: [],
      check: {
        id: checkId,
        rule: CRTSH_RULE,
        category: 'attack_surface',
        status: 'unavailable',
        unavailableReason: 'collection_error',
        weight: 1,
        severity: 'info',
        title,
        url: safeOrigin,
        evidence: 'تعذر جلب أو قراءة سجلات شفافية الشهادات (crt.sh)؛ لم تُحسب النتيجة نجاحًا.',
        recommendation,
        security: buildSecurityDetail('not_tested'),
      },
    };
  }
}
