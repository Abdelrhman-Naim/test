import type { AuditCheck, Finding, ScanResult, SecurityCategory } from './types';

export const SCORE_VERSION = 'aegis-security-v1';

export const categoryInfo: { id: SecurityCategory; label: string; subtitle: string }[] = [
  { id: 'web_transport', label: 'Web & Transport Hardening', subtitle: 'تحصين الويب والنقل' },
  { id: 'attack_surface', label: 'Attack Surface & Exposure', subtitle: 'سطح الهجوم والانكشاف' },
  { id: 'secrets', label: 'Secrets & Credential Leaks', subtitle: 'تسريب الأسرار والمفاتيح' },
  { id: 'code_auth_db', label: 'Code, Auth & DB Security', subtitle: 'أمان الكود والمصادقة' },
  { id: 'dependencies', label: 'Dependencies & Exploit Intel', subtitle: 'ثغرات المكتبات والاستغلال' },
];

export type ScoreMetric = {
  score: number | null;
  coverage: number | null;
  passed: number;
  failed: number;
  unavailable: number;
  notApplicable: number;
  executed: number;
  planned: number;
  passedWeight: number;
  executedWeight: number;
};

export type ScoreSummary = {
  overall: ScoreMetric;
  categories: (ScoreMetric & { id: SecurityCategory; label: string; subtitle: string })[];
  legacy: boolean;
  version: string;
};

export interface ScoreOptions {
  excludeSuppressed?: boolean;
}

function metric(checks: AuditCheck[]): ScoreMetric {
  const valid = checks.filter((c) => Number.isFinite(c.weight) && c.weight > 0);
  const passed = valid.filter((c) => c.status === 'pass');
  const failed = valid.filter((c) => c.status === 'fail');
  const unavailable = valid.filter((c) => c.status === 'unavailable').length;
  const notApplicable = valid.filter((c) => c.status === 'not_applicable').length;
  const passedWeight = passed.reduce((n, c) => n + c.weight, 0);
  const executedWeight = passedWeight + failed.reduce((n, c) => n + c.weight, 0);
  const executed = passed.length + failed.length;
  const planned = executed + unavailable;
  return {
    score: executedWeight ? Math.round((passedWeight / executedWeight) * 100) : null,
    coverage: planned ? Math.round((executed / planned) * 100) : null,
    passed: passed.length,
    failed: failed.length,
    unavailable,
    notApplicable,
    executed,
    planned,
    passedWeight,
    executedWeight,
  };
}

export function summarizeChecks(checks: AuditCheck[]): ScoreSummary {
  // Same rule on different pages remains a different observation. A repeated task cannot inflate the denominator.
  const unique = [...new Map(checks.map((c) => [`${c.url}|${c.rule}`, c])).values()];
  return {
    overall: metric(unique),
    categories: categoryInfo.map((c) => ({
      ...c,
      ...metric(unique.filter((x) => x.category === c.id)),
    })),
    legacy: false,
    version: SCORE_VERSION,
  };
}

function matchesSuppressedFinding(check: AuditCheck, findings: Finding[]): boolean {
  if (findings.some((f) => f.id === check.id && f.status === 'suppressed')) {
    return true;
  }
  const sameScope = findings.filter(
    (f) => f.rule === check.rule && f.url === check.url,
  );
  return sameScope.length > 0 && sameScope.every((f) => f.status === 'suppressed');
}

export function scoreReport(
  result?: ScanResult | null,
  options: ScoreOptions = {},
): ScoreSummary {
  if (
    !result ||
    result.scoreVersion !== SCORE_VERSION ||
    !Array.isArray(result.checks) ||
    (result.pages.length > 0 && result.checks.length === 0)
  ) {
    return { ...summarizeChecks([]), legacy: Boolean(result) };
  }

  let effectiveChecks = result.checks;
  if (options.excludeSuppressed && Array.isArray(result.findings)) {
    const hasSuppressed = result.findings.some((f) => f.status === 'suppressed');
    if (hasSuppressed) {
      effectiveChecks = result.checks.map((c) =>
        c.status === 'fail' && matchesSuppressedFinding(c, result.findings)
          ? { ...c, status: 'not_applicable' as const }
          : c,
      );
    }
  }

  const summary = summarizeChecks(effectiveChecks);
  summary.version = result.scoreVersion;
  if (result.repository) {
    const setSub = (id: SecurityCategory, subtitle: string) => {
      const cat = summary.categories.find((c) => c.id === id);
      if (cat) cat.subtitle = subtitle;
    };
    setSub('web_transport', 'استجابة التطبيق المنشور ومراجع API');
    setSub('attack_surface', 'مراجع API المكتشفة');
    setSub('secrets', 'فحص الأسرار والمفاتيح في الكود');
    setSub('code_auth_db', 'قواعد أمان الكود وSQL وAPI');
    setSub('dependencies', 'فحص ثغرات الاعتماديات OSV');
  }
  return summary;
}
