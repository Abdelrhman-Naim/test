import { fetchEpssScores, type EpssTransport } from '../intel/epss';
import { safeFetchPage } from '../network';
import type { Severity } from '../types';
import type { Ecosystem, InstalledPackage } from './dependencies';

const OSV_TIMEOUT_MS = 5000;
const OSV_MAX_RESPONSE_BYTES = 2 * 1024 * 1024;
const CVE_PATTERN = /^CVE-\d{4}-\d{4,}$/i;

export type Advisory = {
  id: string;
  aliases: string[];
  name: string;
  version: string;
  ecosystem: Ecosystem;
  summary: string;
  severity: Severity;
  severityKnown: boolean;
  fixedVersions: string[];
  url: string;
  detailAvailable: boolean;
  epssScore?: number;
  epssPercentile?: number;
};

export type DependencyAudit = {
  status: 'completed' | 'partial' | 'unavailable' | 'not_enabled';
  unavailableReason?: 'configuration_required' | 'collection_error';
  total: number;
  queried: number;
  checkedAt: number;
  advisories: Advisory[];
  packages: (InstalledPackage & {
    checked: boolean;
    complete: boolean;
    vulnerabilityIds: string[];
  })[];
  errors: string[];
  epssStatus?: 'completed' | 'partial' | 'unavailable';
};

export type OsvTransport = (
  url: string,
  options: { method: 'GET' | 'POST'; body?: string; signal?: AbortSignal }
) => Promise<Record<string, unknown>>;

export type AuditDependenciesOptions = {
  fetchJson?: OsvTransport;
  signal?: AbortSignal;
  epssTransport?: EpssTransport;
};

export type PackageInput = Omit<InstalledPackage, 'ecosystem'> & {
  ecosystem?: Ecosystem;
};

const transport: OsvTransport = async (url, options) => {
  const controller = new AbortController();
  const onAbort = () => controller.abort(options.signal?.reason);
  options.signal?.addEventListener('abort', onAbort, { once: true });
  if (options.signal?.aborted) {
    controller.abort(options.signal.reason);
  }
  const timer = controller.signal.aborted
    ? undefined
    : setTimeout(() => controller.abort(), OSV_TIMEOUT_MS);
  timer?.unref?.();

  try {
    const r = await safeFetchPage(url, {
      ...options,
      redirect: 'error',
      maxResponseBytes: OSV_MAX_RESPONSE_BYTES,
      signal: controller.signal,
      headers: {
        'content-type': 'application/json',
        accept: 'application/json',
      },
    });
    if (r.status !== 200) throw new Error('OSV لم يعد استجابة ناجحة');
    const data: unknown = JSON.parse(r.body);
    if (!data || typeof data !== 'object' || Array.isArray(data)) {
      throw new Error('استجابة OSV غير صالحة');
    }
    return data as Record<string, unknown>;
  } finally {
    if (timer) clearTimeout(timer);
    options.signal?.removeEventListener('abort', onAbort);
  }
};

export const osvTransport = transport;

function markAborted(report: DependencyAudit) {
  report.status = report.queried ? 'partial' : 'unavailable';
  const message = 'توقف استعلام OSV أو انتهت ميزانيته.';
  if (!report.errors.includes(message)) {
    report.errors.push(message);
  }
}

function collectAdvisoryCves(advisory: Pick<Advisory, 'id' | 'aliases'>): string[] {
  const candidates = [advisory.id, ...advisory.aliases];
  const out: string[] = [];
  for (const candidate of candidates) {
    if (CVE_PATTERN.test(candidate)) {
      const normalized = candidate.toUpperCase();
      if (!out.includes(normalized)) out.push(normalized);
    }
  }
  return out;
}

export async function auditDependencies(
  input: PackageInput[],
  fetchJsonOrOptions: OsvTransport | AuditDependenciesOptions = transport,
  signalArg?: AbortSignal,
  epssTransportArg?: EpssTransport
): Promise<DependencyAudit> {
  const opts =
    typeof fetchJsonOrOptions === 'function'
      ? { fetchJson: fetchJsonOrOptions, signal: signalArg, epssTransport: epssTransportArg }
      : fetchJsonOrOptions;
  const fetchJson = opts.fetchJson ?? transport;
  const signal = opts.signal ?? signalArg;
  const epssTransport = opts.epssTransport ?? epssTransportArg;

  const normalizedInput: InstalledPackage[] = input.map((p) => ({
    ...p,
    ecosystem: p.ecosystem ?? 'npm',
  }));
  const unique = [
    ...new Map(
      normalizedInput.map((p) => [`${p.ecosystem}:${p.name}@${p.version}`, p])
    ).values(),
  ];

  const report: DependencyAudit = {
    status: 'completed',
    total: unique.length,
    queried: 0,
    checkedAt: Date.now(),
    advisories: [],
    packages: unique.slice(0, 2000).map((p) => ({
      ...p,
      checked: false,
      complete: false,
      vulnerabilityIds: [],
    })),
    errors: [],
  };

  if (unique.length > 2000) {
    report.status = 'partial';
    report.errors.push(
      'بلغ حد OSV البالغ 2000 إصدار فريد؛ لم تستعلم بقية الإصدارات.'
    );
  }

  let details = 0;
  let aborted = false;
  for (let offset = 0; offset < report.packages.length; offset += 50) {
    if (signal?.aborted) {
      markAborted(report);
      break;
    }
    const batch = report.packages.slice(offset, offset + 50);
    try {
      const data = await fetchJson('https://api.osv.dev/v1/querybatch', {
        method: 'POST',
        body: JSON.stringify({
          queries: batch.map((p) => ({
            package: { name: p.name, ecosystem: p.ecosystem },
            version: p.version,
          })),
        }),
        signal,
      });
      if (!Array.isArray(data.results) || data.results.length !== batch.length) {
        throw new Error('OSV batch غير مطابق');
      }
      for (let i = 0; i < batch.length; i++) {
        const row = data.results[i];
        if (
          !row ||
          typeof row !== 'object' ||
          Array.isArray(row) ||
          Object.keys(row).some((k) => !['vulns', 'next_page_token'].includes(k))
        ) {
          report.status = 'partial';
          continue;
        }
        const record = row as Record<string, unknown>;
        const p = batch[i];
        if (
          record.next_page_token !== undefined &&
          typeof record.next_page_token !== 'string'
        ) {
          report.status = 'partial';
          continue;
        }
        if (record.vulns !== undefined && !Array.isArray(record.vulns)) {
          report.status = 'partial';
          continue;
        }
        p.checked = true;
        report.queried++;
        p.complete = !record.next_page_token;
        if (!p.complete) {
          report.status = 'partial';
          report.errors.push(
            'استجابة OSV تحتوي صفحات إضافية لم تجمع؛ لا تعتبر نتيجة خالية من الثغرات.'
          );
        }
        for (const entry of (record.vulns as unknown[] | undefined) ?? []) {
          if (signal?.aborted) {
            p.complete = false;
            markAborted(report);
            aborted = true;
            break;
          }
          const id =
            entry && typeof entry === 'object'
              ? (entry as { id?: unknown }).id
              : undefined;
          if (
            typeof id !== 'string' ||
            !/^[A-Za-z0-9][A-Za-z0-9_.-]{0,150}$/.test(id)
          ) {
            p.complete = false;
            report.status = 'partial';
            continue;
          }
          if (p.vulnerabilityIds.includes(id)) continue;
          let detail: Record<string, unknown> | undefined;
          if (details < 50) {
            details++;
            try {
              detail = await fetchJson(
                'https://api.osv.dev/v1/vulns/' + encodeURIComponent(id),
                { method: 'GET', signal }
              );
            } catch {
              if (signal?.aborted) {
                p.complete = false;
                markAborted(report);
                aborted = true;
                break;
              }
              report.status = 'partial';
            }
          } else {
            report.status = 'partial';
          }
          if (detail && detail.id !== id) {
            detail = undefined;
            report.status = 'partial';
          }
          if (
            typeof detail?.withdrawn === 'string' &&
            !Number.isNaN(Date.parse(detail.withdrawn))
          ) {
            continue;
          }
          if (detail?.withdrawn) {
            detail = undefined;
            report.status = 'partial';
          }
          p.vulnerabilityIds.push(id);
          const severityValue = String(
            (detail?.database_specific as { severity?: unknown } | undefined)
              ?.severity ?? ''
          ).toLowerCase();
          const known = ['critical', 'high', 'moderate', 'medium', 'low'].includes(
            severityValue
          );
          const severity: Severity = known
            ? severityValue === 'moderate'
              ? 'medium'
              : (severityValue as Severity)
            : 'info';
          const fixed: string[] = [];
          for (const affected of Array.isArray(detail?.affected)
            ? detail.affected
            : []) {
            if (
              affected?.package?.name !== p.name ||
              affected?.package?.ecosystem !== p.ecosystem
            ) {
              continue;
            }
            for (const range of Array.isArray(affected.ranges)
              ? affected.ranges
              : []) {
              if (range.type !== 'SEMVER' && range.type !== 'ECOSYSTEM') continue;
              for (const event of Array.isArray(range.events)
                ? range.events
                : []) {
                if (
                  typeof event.fixed === 'string' &&
                  /^v?\d+(?:\.\d+){1,3}[\w.+-]*$/.test(event.fixed) &&
                  !fixed.includes(event.fixed)
                ) {
                  fixed.push(event.fixed);
                }
              }
            }
          }
          report.advisories.push({
            id,
            aliases: (Array.isArray(detail?.aliases) ? detail.aliases : [])
              .filter(
                (x: unknown): x is string =>
                  typeof x === 'string' && /^[A-Za-z0-9_.-]{1,150}$/.test(x)
              )
              .slice(0, 20),
            name: p.name,
            version: p.version,
            ecosystem: p.ecosystem,
            summary:
              typeof detail?.summary === 'string'
                ? detail.summary.slice(0, 500)
                : 'نشرة مطابقة في OSV؛ راجع المصدر لتفاصيل الخطورة.',
            severity,
            severityKnown: known,
            fixedVersions: fixed.slice(0, 20),
            url: 'https://osv.dev/vulnerability/' + encodeURIComponent(id),
            detailAvailable: !!detail,
          });
          if (report.advisories.length >= 500) {
            report.status = 'partial';
            p.complete = false;
            break;
          }
        }
        if (aborted || report.advisories.length >= 500) break;
      }
      if (aborted) break;
      if (report.advisories.length >= 500) {
        report.errors.push('بلغ حد عرض 500 نشرة؛ التغطية جزئية.');
        break;
      }
    } catch {
      if (signal?.aborted) {
        markAborted(report);
        break;
      }
      report.status = report.queried ? 'partial' : 'unavailable';
      report.errors.push(
        'تعذر الاتصال بـOSV أو قراءة استجابة صالحة؛ لا تُحسب الطلبات الفاشلة نجاحًا.'
      );
      break;
    }
  }

  if (
    report.packages.some((p) => !p.checked || !p.complete) &&
    report.status === 'completed'
  ) {
    report.status = 'partial';
  }

  if (!signal?.aborted && report.advisories.length > 0) {
    const allCves = [
      ...new Set(report.advisories.flatMap((advisory) => collectAdvisoryCves(advisory))),
    ];
    if (allCves.length > 0) {
      const epss = await fetchEpssScores(allCves, epssTransport, signal);
      report.epssStatus = epss.status;
      if (epss.scores.size > 0) {
        for (const advisory of report.advisories) {
          let best: { epss: number; percentile: number } | undefined;
          for (const cve of collectAdvisoryCves(advisory)) {
            const candidate = epss.scores.get(cve);
            if (!candidate) continue;
            if (
              !best ||
              candidate.epss > best.epss ||
              (candidate.epss === best.epss && candidate.percentile > best.percentile)
            ) {
              best = candidate;
            }
          }
          if (best) {
            advisory.epssScore = best.epss;
            advisory.epssPercentile = best.percentile;
          }
        }
      }
    }
  }

  return report;
}
