import { analyze, coverage, enrichFinding } from './audit';
import { normalizeLegacyResult } from './findings-adapter';
import { SCORE_VERSION } from './scoring';
import { analyzeSource, repositoryScopeChecks } from './repository/analyzer';
import { dependencyResults } from './repository/engine-results';
import type { DependencyAudit } from './repository/osv';
import type { ScanResult } from './types';

export function demoReport(): ScanResult {
  const html =
    '<html><head><title>أكاديمية المعرفة</title></head><body><h1>تعلم. طوّر. انطلق.</h1><img src="/cover.webp"><input type="email"><script>const url="https://demo-project.supabase.co/rest/v1/courses";const key="sb_publishable_demo_public_key";</script></body></html>';
  const output = analyze({
    url: 'https://academy.example/',
    status: 200,
    headers: {
      'content-type': 'text/html',
      'x-content-type-options': 'nosniff',
      'strict-transport-security': 'max-age=0',
      'set-cookie': 'session=synthetic-demo-value; SameSite=None; Path=/',
    },
    body: html,
    bytes: html.length,
    elapsedMs: 0,
  });
  const demoCoverage = structuredClone(coverage);
  const attackSurface = demoCoverage.find((c) => c.id === 'attack_surface');
  if (attackSurface) {
    attackSurface.detail =
      'عينة اصطناعية لاكتشاف مراجع API ونطاقات crt.sh الفرعية دون طلبات خارجية.';
  }

  return normalizeLegacyResult({
    crawl: {
      mode: 'quick',
      maxPages: 25,
      maxDurationMs: 90000,
      remaining: 0,
      skipped: 0,
      failed: 0,
      sitemaps: 0,
      discoveryLimited: false,
      stopReason: 'exhausted',
      skippedSamples: [],
      discoveryWarnings: ['هذه عينة اصطناعية؛ لم يحدث زحف حي.'],
    },
    events: [
      {
        id: '1',
        at: 1793970000000,
        phase: 'fetch',
        status: 'done',
        message: 'مصدر HTML اصطناعي للتوضيح؛ لم يطلب موقع خارجي.',
      },
      {
        id: '2',
        at: 1793970001000,
        phase: 'analyze',
        status: 'done',
        message: `حللت العينة الاصطناعية: ${output.checks.length} نتيجة قاعدة.`,
      },
      {
        id: '3',
        at: 1793970002000,
        phase: 'complete',
        status: 'done',
        message: 'اكتملت العينة التوضيحية فقط.',
      },
    ],
    findings: output.findings,
    services: output.services,
    coverage: demoCoverage,
    checks: output.checks,
    scoreVersion: output.scoreVersion,
    collection: { attempted: 1, discovered: 1, scriptAttempts: 0, scriptSuccesses: 0 },
    pages: [{ url: 'https://academy.example/', status: 200, elapsedMs: 0, bytes: html.length }],
    subdomains: [
      { hostname: 'api.academy.example', source: 'crtsh', firstSeen: '2026-01-15T00:00:00' },
      { hostname: 'staging.academy.example', source: 'crtsh', firstSeen: '2026-02-01T00:00:00' },
    ],
    threatIntel: {
      crtsh: {
        status: 'completed',
        count: 2,
        checkedAt: 1793970001000,
        detail: 'بيانات توضيحية لسجلات الشهادات؛ لم يتصل بـ crt.sh.',
      },
      urlhaus: {
        status: 'not_configured',
        checkedHosts: 0,
        matches: 0,
        checkedAt: 1793970001000,
        detail: 'معاينة توضيحية؛ فحص URLhaus اختياري ولم يفعّل في المثال.',
      },
    },
    errors: ['هذا تقرير توضيحي من HTML اصطناعي؛ لم يُطلب أي رابط خارجي.'],
    scope: 'https://academy.example/',
    engine: 'aegis-link-audit@0.12.0 • fixture',
  });
}

// Synthetic source fixture, never downloaded from or written to GitHub or external APIs.
export async function demoRepositoryReport(): Promise<ScanResult> {
  const commit = 'a'.repeat(40);
  const base = 'https://github.com/aegis-demo/academy-fixture';
  const url = `${base}/blob/${commit}/src/example.ts`;
  const source = [
    'const publicKey = "sb_publishable_synthetic_demo";',
    'const apiEndpoint = "https://api.academy.example/v1/courses";',
    'eval(untrustedInput);',
    'const html = { dangerouslySetInnerHTML: content };',
  ].join('\n');

  const analyzed = analyzeSource('src/example.ts', source, url, 'https://academy.example/');
  const dependencyAudit: DependencyAudit = {
    status: 'completed',
    total: 1,
    queried: 1,
    checkedAt: 1793970000000,
    epssStatus: 'completed',
    packages: [
      {
        name: 'demo-http-client',
        version: '1.4.2',
        ecosystem: 'npm',
        file: 'package-lock.json',
        line: 12,
        checked: true,
        complete: true,
        vulnerabilityIds: ['GHSA-demo-0001-0001'],
      },
    ],
    advisories: [
      {
        id: 'GHSA-demo-0001-0001',
        aliases: ['CVE-2024-0000'],
        name: 'demo-http-client',
        version: '1.4.2',
        ecosystem: 'npm',
        summary: 'Synthetic prototype pollution advisory in fixture lockfile entry.',
        severity: 'high',
        severityKnown: true,
        fixedVersions: ['1.4.3'],
        url: 'https://osv.dev/vulnerability/GHSA-demo-0001-0001',
        detailAvailable: true,
        epssScore: 0.42,
        epssPercentile: 0.91,
      },
    ],
    errors: [],
  };

  const depResults = dependencyResults(
    dependencyAudit,
    base,
    (file) => `${base}/blob/${commit}/${file.split('/').map(encodeURIComponent).join('/')}`
  );
  const scopeChecks = repositoryScopeChecks(base).filter((c) => c.rule !== 'repo.dependencies-cve');

  return normalizeLegacyResult({
    dependencyAudit,
    runtimeSecurity: {
      status: 'not_enabled',
      detail: 'المعاينة لا تفحص تطبيقًا حيًا؛ وثّق نطاق مشروعك وفعّل الخيار في الفحص الحقيقي.',
    },
    repository: {
      owner: 'aegis-demo',
      name: 'academy-fixture',
      branch: 'demo',
      commit,
      discovered: 2,
      eligible: 2,
      analyzed: 2,
      excluded: 0,
      failed: 0,
      pending: 0,
      bytes: Buffer.byteLength(source),
      truncated: false,
      maxFiles: 400,
      maxBytes: 20 * 1024 * 1024,
      files: [
        {
          file: 'src/example.ts',
          url,
          status: 'analyzed',
          bytes: Buffer.byteLength(source),
        },
        {
          file: 'package-lock.json',
          url: `${base}/blob/${commit}/package-lock.json`,
          status: 'analyzed',
          bytes: 512,
        },
      ],
    },
    findings: [...analyzed.findings.map(enrichFinding), ...depResults.findings],
    checks: [...analyzed.checks, ...depResults.checks, ...scopeChecks],
    scoreVersion: SCORE_VERSION,
    services: analyzed.discovery.services,
    subdomains: [
      { hostname: 'api.academy.example', source: 'crtsh', firstSeen: '2026-01-15T00:00:00' },
    ],
    threatIntel: {
      crtsh: {
        status: 'completed',
        count: 1,
        checkedAt: 1793970000000,
        detail: 'عينة اصطناعية لنطاق فرعي في التقرير التوضيحي.',
      },
      urlhaus: {
        status: 'not_configured',
        checkedHosts: 0,
        matches: 0,
        checkedAt: 1793970000000,
        detail: 'فحص URLhaus اختياري ولم يفعّل في المعاينة.',
      },
    },
    coverage: [
      {
        id: 'web_transport',
        label: 'Web & Transport Hardening',
        status: 'not_run',
        detail: 'فحص التطبيق المنشور غير مفعّل في العينة الاصطناعية.',
      },
      {
        id: 'attack_surface',
        label: 'Attack Surface & Exposure',
        status: 'partial',
        detail: 'اكتشاف مراجع API من الكود الاصطناعي دون إرسال طلبات خارجية.',
      },
      {
        id: 'secrets',
        label: 'Secrets & Credential Leaks',
        status: 'partial',
        detail: 'عينة كود اصطناعية فقط؛ لا تحتوي على أسرار حقيقية.',
      },
      {
        id: 'code_auth_db',
        label: 'Code, Auth & DB Security',
        status: 'partial',
        detail: 'قواعد تحليل ثابت اصطناعية على مثال TypeScript.',
      },
      {
        id: 'dependencies',
        label: 'Dependencies & Exploit Intel',
        status: 'partial',
        detail: 'عينة توضيحية لنتائج OSV وFIRST EPSS دون اتصال خارجي.',
      },
    ],
    pages: [],
    errors: ['عينة كود توضيحية؛ لا مستودع GitHub حي مرتبط بهذا المثال.'],
    scope: base,
    engine: 'aegis-repository-security@0.12.0 • fixture',
    events: [
      {
        id: 'fixture',
        at: 1793970000000,
        phase: 'analyze',
        status: 'done',
        message: 'حلل ملف كود اصطناعي وعينة اعتماديات؛ لم يتصل GitHub أو OSV.',
      },
    ],
  });
}
