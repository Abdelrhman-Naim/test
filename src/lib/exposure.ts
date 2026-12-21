import { createHash } from 'node:crypto';
import { safeFetchPage, validateTarget, redact, SsrfBlockedError } from './network';
import { getRuleSecurityMeta } from './security-metadata';
import { redactText } from '../../packages/findings/redact';
import type { AuditCheck, Finding, HttpPage, SecurityDetail, Severity } from './types';

const MAX_EXPOSURE_BYTES = 16384;
const PROBE_TIMEOUT_MS = 5000;

interface ProbeDefinition {
  path: '/.env' | '/.git/HEAD';
  rule: 'exposure.env-file' | 'exposure.git-head';
  title: string;
  severity: Severity;
  recommendation: string;
  impact: string;
  fixSteps: string[];
  verification: string[];
}

const SENSITIVE_PROBES: ProbeDefinition[] = [
  {
    path: '/.env',
    rule: 'exposure.env-file',
    title: 'عدم انكشاف ملف البيئة /.env للعامة',
    severity: 'critical',
    recommendation:
      'امنع الوصول العام إلى ملفات .env عبر إعدادات الخادم أو النشر، ودوّر أي أسرار أو مفاتيح مكشوفة فورًا.',
    impact:
      'انكشاف ملف .env عبر الويب يتيح لأي مهاجم استخراج مفاتيح API وبيانات اعتماد قواعد البيانات والرموز السرية.',
    fixSteps: [
      'أزل ملف .env من مجلد النشر العام أو احظر الوصول إلى الملفات المخفية (dotfiles) على مستوى الخادم/CDN.',
      'دوّر جميع المفاتيح وكلمات المرور والرموز التي ظهرت في الملف فورًا.',
    ],
    verification: [
      'تحقق من أن طلب GET /.env يعيد HTTP 403 أو 404 ولا يعيد متغيرات بيئة.',
      'راجع سجلات الوصول للتحقق من عدم تسرب مفاتيح سابقة.',
    ],
  },
  {
    path: '/.git/HEAD',
    rule: 'exposure.git-head',
    title: 'عدم انكشاف بيانات مستودع Git (/.git/HEAD)',
    severity: 'high',
    recommendation:
      'احظر الوصول إلى مجلد .git بالكامل من الخادم العام أو احذف مجلد .git من حزمة النشر.',
    impact:
      'انكشاف مجلد .git يسمح للمهاجمين باستعادة بنية المستودع والشيفرة المصدرية وتاريخ التعديلات والأسرار.',
    fixSteps: [
      'اضبط قواعد الخادم أو الاستضافة لرفض أي طلب يبدأ بـ /.git (HTTP 403/404).',
      'انشر ملفات البناء فقط دون تضمين مجلد .git في جذر الويب.',
    ],
    verification: [
      'تحقق من أن طلب GET /.git/HEAD يعيد HTTP 403 أو 404 ولا يعيد مرجع Git.',
    ],
  },
];

function scrubText(value: string, extraSecrets: readonly string[] = []): string {
  return redact(redactText(value, extraSecrets));
}

function isHtmlResponse(page: HttpPage): boolean {
  const contentType = page.headers['content-type'] ?? '';
  if (/text\/html|application\/xhtml\+xml/i.test(contentType)) return true;
  return /^\s*(?:<!doctype\s+html|<html\b)/i.test(page.body);
}

function detectEnvExposure(page: HttpPage): { exposed: boolean; evidence: string; secrets: string[] } {
  const html = isHtmlResponse(page);
  const sensitiveKeyPattern =
    /(?:PASSWORD|PASS|SECRET|KEY|TOKEN|AUTH|PRIVATE|CREDENTIAL|DATABASE_URL|DB_URL|DB_PASS|API_KEY|ACCESS_KEY|STRIPE|OPENAI|GEMINI|GROQ|SUPABASE|JWT|SESSION|COOKIE|DSN|REDIS_URL|MONGO(?:DB)?_URI)/i;
  const knownSecretValuePattern =
    /(?:sk_live_|sk_test_|sb_secret_|gh[pousr]_|github_pat_|AKIA[A-Z0-9]{16}|xox[baprs]-|sk-proj-|eyJ[\w-]+\.[\w-]+\.|(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)/;

  const matchedKeys: string[] = [];
  const extractedSecrets: string[] = [];
  let sensitiveMatches = 0;

  for (const rawLine of page.body.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const match = line.match(/^(?:export\s+)?([A-Z][A-Z0-9_]{1,63})\s*=\s*(.+)$/);
    if (!match) continue;
    const key = match[1];
    const rawVal = match[2].trim();
    if (!rawVal) continue;
    matchedKeys.push(key);
    extractedSecrets.push(rawVal.replace(/^["']|["']$/g, ''));
    if (sensitiveKeyPattern.test(key) || knownSecretValuePattern.test(rawVal)) {
      sensitiveMatches++;
    }
  }

  if (sensitiveMatches === 0 && (html || matchedKeys.length < 2)) {
    return { exposed: false, evidence: '', secrets: [] };
  }

  const keyList = matchedKeys
    .slice(0, 8)
    .map((k) => `${k}=[REDACTED]`)
    .join('، ');
  return {
    exposed: true,
    secrets: extractedSecrets,
    evidence: `استجاب المسار /.env بمؤشرات ملف بيئة مكشوف (${matchedKeys.length} متغيرًا؛ ${keyList}). القيم الفعلية محجوبة تمامًا.`,
  };
}

function detectGitHeadExposure(page: HttpPage): { exposed: boolean; evidence: string } {
  if (isHtmlResponse(page)) return { exposed: false, evidence: '' };
  const refMatch = page.body.match(/^\s*(ref:\s*refs\/(?:heads|tags|remotes)\/\S+)/m);
  if (refMatch) {
    return {
      exposed: true,
      evidence: `استجاب المسار /.git/HEAD بمؤشر مستودع Git مكشوف (${refMatch[1].slice(0, 80)}).`,
    };
  }
  const shaMatch = page.body.match(/^\s*([0-9a-f]{40})\s*$/i);
  if (shaMatch) {
    return {
      exposed: true,
      evidence: `استجاب المسار /.git/HEAD بمعرف commit خام (${shaMatch[1].slice(0, 12)}...).`,
    };
  }
  return { exposed: false, evidence: '' };
}

function validateOriginInput(origin: string): URL {
  let rawUrl: URL;
  try {
    rawUrl = new URL(origin);
  } catch {
    throw new SsrfBlockedError('رابط أصل غير صالح');
  }
  if (rawUrl.pathname !== '/' || rawUrl.search !== '' || rawUrl.hash !== '') {
    throw new SsrfBlockedError('يجب تمرير أصل الموقع فقط بدون مسار أو معاملات');
  }
  return validateTarget(rawUrl.href);
}

function buildSecurityDetail(probe: ProbeDefinition, basis: SecurityDetail['basis']): SecurityDetail {
  return {
    group: 'exposure',
    basis,
    method: 'طلب GET سلبي محدود الحجم (16 KiB) لنفس الأصل فقط دون اتباع تحويلات.',
    impact: probe.impact,
    fixSteps: probe.fixSteps,
    verification: probe.verification,
    references: [],
  };
}

function buildFinding(probe: ProbeDefinition, safeUrl: string, safeEvidence: string): Finding {
  const meta = getRuleSecurityMeta(probe.rule);
  const fingerprint = createHash('sha256')
    .update(JSON.stringify(['attack_surface', probe.rule, safeUrl, safeEvidence]))
    .digest('hex');
  return {
    id: fingerprint.slice(0, 20),
    rule: probe.rule,
    category: 'attack_surface',
    severity: probe.severity,
    confidence: 'high',
    title: probe.title.replace(/^عدم\s+/, ''),
    description: probe.impact,
    url: safeUrl,
    evidence: safeEvidence,
    recommendation: probe.recommendation,
    checks: probe.verification,
    security: buildSecurityDetail(probe, 'indicator'),
    cweId: meta.cweId,
    owaspCategory: meta.owaspCategory,
    attackVector: meta.attackVector.en,
    status: 'open',
    fingerprint,
  };
}

export async function probeSensitivePaths(
  origin: string,
  options?: { transport?: typeof safeFetchPage; signal?: AbortSignal },
): Promise<{ checks: AuditCheck[]; findings: Finding[] }> {
  const validated = validateOriginInput(origin);
  const transport = options?.transport ?? safeFetchPage;
  const checks: AuditCheck[] = [];
  const findings: Finding[] = [];

  for (const probe of SENSITIVE_PROBES) {
    const probeUrl = `${validated.origin}${probe.path}`;
    const safeUrl = scrubText(probeUrl);
    const timeoutSignal = AbortSignal.timeout(PROBE_TIMEOUT_MS);
    const signal = options?.signal ? AbortSignal.any([options.signal, timeoutSignal]) : timeoutSignal;

    try {
      const response = await transport(probeUrl, {
        origin: validated.origin,
        method: 'GET',
        maxResponseBytes: MAX_EXPOSURE_BYTES,
        redirect: 'manual',
        signal,
      });

      const responseOrigin = new URL(response.url || probeUrl).origin;
      if (responseOrigin !== validated.origin) {
        checks.push({
          id: `${probe.rule}|${safeUrl}`,
          rule: probe.rule,
          category: 'attack_surface',
          status: 'unavailable',
          unavailableReason: 'collection_error',
          weight: 4,
          title: probe.title,
          url: safeUrl,
          evidence: 'تجاوزت الاستجابة نطاق الأصل المعتمد؛ لم تُقبل النتيجة.',
          recommendation: probe.recommendation,
          severity: probe.severity,
          security: buildSecurityDetail(probe, 'not_tested'),
        });
        continue;
      }

      if (
        [401, 403, 404, 405, 410].includes(response.status) ||
        (response.status >= 300 && response.status < 400)
      ) {
        checks.push({
          id: `${probe.rule}|${safeUrl}`,
          rule: probe.rule,
          category: 'attack_surface',
          status: 'pass',
          weight: 4,
          title: probe.title,
          url: safeUrl,
          evidence: `استجاب المسار ${probe.path} بحالة HTTP ${response.status} دون كشف محتوى حساس.`,
          recommendation: probe.recommendation,
          severity: probe.severity,
          security: buildSecurityDetail(probe, 'indicator'),
        });
        continue;
      }

      if (response.status >= 200 && response.status < 300) {
        const detection =
          probe.path === '/.env'
            ? detectEnvExposure(response)
            : { ...detectGitHeadExposure(response), secrets: [] as string[] };

        if (detection.exposed) {
          const safeEvidence = scrubText(detection.evidence, detection.secrets).slice(0, 600);
          checks.push({
            id: `${probe.rule}|${safeUrl}`,
            rule: probe.rule,
            category: 'attack_surface',
            status: 'fail',
            weight: 4,
            title: probe.title,
            url: safeUrl,
            evidence: safeEvidence,
            recommendation: probe.recommendation,
            severity: probe.severity,
            security: buildSecurityDetail(probe, 'indicator'),
          });
          findings.push(buildFinding(probe, safeUrl, safeEvidence));
        } else {
          checks.push({
            id: `${probe.rule}|${safeUrl}`,
            rule: probe.rule,
            category: 'attack_surface',
            status: 'pass',
            weight: 4,
            title: probe.title,
            url: safeUrl,
            evidence: `أعاد المسار ${probe.path} HTTP ${response.status} دون مؤشرات انكشاف فعلية.`,
            recommendation: probe.recommendation,
            severity: probe.severity,
            security: buildSecurityDetail(probe, 'indicator'),
          });
        }
        continue;
      }

      checks.push({
        id: `${probe.rule}|${safeUrl}`,
        rule: probe.rule,
        category: 'attack_surface',
        status: 'unavailable',
        unavailableReason: 'collection_error',
        weight: 4,
        title: probe.title,
        url: safeUrl,
        evidence: `تعذر حسم حالة المسار ${probe.path} (HTTP ${response.status}).`,
        recommendation: probe.recommendation,
        severity: probe.severity,
        security: buildSecurityDetail(probe, 'not_tested'),
      });
    } catch {
      checks.push({
        id: `${probe.rule}|${safeUrl}`,
        rule: probe.rule,
        category: 'attack_surface',
        status: 'unavailable',
        unavailableReason: 'collection_error',
        weight: 4,
        title: probe.title,
        url: safeUrl,
        evidence: `تعذر فحص المسار ${probe.path} بسبب خطأ اتصال أو انتهاء المهلة.`,
        recommendation: probe.recommendation,
        severity: probe.severity,
        security: buildSecurityDetail(probe, 'not_tested'),
      });
    }
  }

  return { checks, findings };
}
