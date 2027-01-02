import { mergeApiServices } from './api-discovery';
import type { Store } from './db';
import { normalizeLegacyResult } from './findings-adapter';
import { runJob, type FetchPage, type JobOptions } from './jobs';
import { redact } from './redaction';
import { runRepositoryJob, type RepoJobOptions } from './repository/job';
import { SCORE_VERSION } from './scoring';
import type { Coverage, Finding, Scan, ScanResult, SecurityCategory, Severity } from './types';

const AXIS_ORDER: SecurityCategory[] = [
  'web_transport',
  'attack_surface',
  'secrets',
  'code_auth_db',
  'dependencies',
];

const SEVERITY_RANK: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

type CapturedFinish = {
  status: Scan['status'];
  result: ScanResult;
  error?: string | null;
};

export type CombinedJobOptions = {
  urlFetchPage?: FetchPage;
  urlOptions?: JobOptions;
  repoOptions?: RepoJobOptions;
  urlDelayMs?: number;
};

function mergeCoverage(
  urlCov: Coverage[] = [],
  repoCov: Coverage[] = [],
): Coverage[] {
  const byId = new Map<SecurityCategory, Coverage[]>();
  for (const c of [...urlCov, ...repoCov]) {
    const list = byId.get(c.id);
    if (list) list.push(c);
    else byId.set(c.id, [c]);
  }
  return AXIS_ORDER.map((id) => {
    const entries = byId.get(id) ?? [];
    const partial = entries.find((e) => e.status === 'partial');
    const first = entries[0];
    const details = [...new Set(entries.map((e) => e.detail.trim()).filter(Boolean))];
    return {
      id,
      label: first?.label ?? id,
      status: partial ? 'partial' : 'not_run',
      detail: details.join(' · ') || 'No checks executed for this axis.',
    };
  });
}

function dedupeFindings(findings: Finding[]): Finding[] {
  const map = new Map<string, Finding>();
  for (const f of findings) {
    const key = f.fingerprint?.trim() || `${f.rule}|${f.file ?? f.url}|${f.line ?? ''}|${f.id}`;
    const prev = map.get(key);
    if (!prev || SEVERITY_RANK[f.severity] < SEVERITY_RANK[prev.severity]) {
      map.set(key, f);
    }
  }
  return [...map.values()];
}

function dedupeChecks(checks: NonNullable<ScanResult['checks']>): NonNullable<ScanResult['checks']> {
  const map = new Map<string, NonNullable<ScanResult['checks']>[number]>();
  for (const c of checks) {
    const key =
      c.rule === 'security.api-discovery' ||
      c.rule === 'security.api-reference-https' ||
      c.execution?.engine === 'api-http/0.12' ||
      c.file
        ? c.id
        : `${c.url}|${c.rule}`;
    map.set(key, c);
  }
  return [...map.values()];
}

function mergeSecretTools(
  urlResult: ScanResult | null,
  repoResult: ScanResult | null,
): ScanResult['secretTools'] {
  const entries = [
    ...(urlResult?.secretTools ?? []),
    ...(repoResult?.secretTools ?? []),
  ];
  if (entries.length === 0) return undefined;
  return entries;
}

/**
 * Purely merges a live URL ScanResult and a static Repository ScanResult into one
 * unified 5-axis ScanResult without inventing scores or dropping valid findings.
 */
export function mergeCombinedResults(
  urlResult: ScanResult | null,
  repoResult: ScanResult | null,
): ScanResult {
  const findings = dedupeFindings([
    ...(urlResult?.findings ?? []),
    ...(repoResult?.findings ?? []),
  ]);
  const checks = dedupeChecks([
    ...(urlResult?.checks ?? []),
    ...(repoResult?.checks ?? []),
  ]);
  const services = structuredClone(urlResult?.services ?? []);
  mergeApiServices(services, repoResult?.services ?? []);
  const events = [
    ...(urlResult?.events ?? []),
    ...(repoResult?.events ?? []),
  ]
    .sort((a, b) => a.at - b.at)
    .slice(-300);
  const errors = [
    ...new Set([
      ...(urlResult?.errors ?? []),
      ...(repoResult?.errors ?? []),
    ]),
  ];
  const scopeParts = [urlResult?.scope, repoResult?.scope]
    .filter((v): v is string => Boolean(v && v.trim()))
    .map((v) => redact(v));
  const secretTools = mergeSecretTools(urlResult, repoResult);

  return {
    findings,
    services,
    coverage: mergeCoverage(urlResult?.coverage, repoResult?.coverage),
    pages: urlResult?.pages ?? [],
    errors,
    checks,
    events,
    scope: scopeParts.join(' + '),
    engine: 'kestrel-combined@0.12.0',
    scoreVersion: SCORE_VERSION,
    ...(urlResult?.collection ? { collection: urlResult.collection } : {}),
    ...(urlResult?.subdomains ? { subdomains: urlResult.subdomains } : {}),
    ...(urlResult?.threatIntel ? { threatIntel: urlResult.threatIntel } : {}),
    ...(urlResult?.apiHttp ?? repoResult?.apiHttp
      ? { apiHttp: urlResult?.apiHttp ?? repoResult?.apiHttp }
      : {}),
    ...(urlResult?.capabilities ?? repoResult?.capabilities
      ? {
          capabilities: [
            ...(urlResult?.capabilities ?? []),
            ...(repoResult?.capabilities ?? []),
          ],
        }
      : {}),
    ...(repoResult?.repository ? { repository: repoResult.repository } : {}),
    ...(repoResult?.dependencyAudit ? { dependencyAudit: repoResult.dependencyAudit } : {}),
    ...(secretTools ? { secretTools } : {}),
  };
}

/**
 * Wraps the Store so an inner job (URL or Repository) streams real progress updates
 * while capturing its final finishScan payload in memory instead of closing the scan early.
 */
function createCapturingStore(
  baseStore: Store,
  stagePrefix: string,
  onCapture: (captured: CapturedFinish) => void,
): Store {
  return new Proxy(baseStore, {
    get(target, prop, receiver) {
      if (prop === 'finishScan') {
        return async (
          _id: string,
          status: Scan['status'],
          result: ScanResult,
          error?: string | null,
        ) => {
          onCapture({ status, result, error: error ?? null });
        };
      }
      if (prop === 'progress') {
        return async (id: string, stage: string, result: ScanResult) => {
          return target.progress(id, `${stagePrefix}${stage}`, result);
        };
      }
      const value = Reflect.get(target, prop, receiver);
      return typeof value === 'function' ? value.bind(target) : value;
    },
  });
}

/**
 * Executes BOTH the live URL security scan and the deep GitHub repository analysis
 * sequentially inside a single scan record, merging all 5 security axes together.
 */
export async function runCombinedJob(
  store: Store,
  job: Scan,
  options: CombinedJobOptions = {},
): Promise<void> {
  if (!job.repository) {
    throw new Error('Combined scan requires a linked GitHub repository');
  }

  let urlCapture: CapturedFinish | null = null;
  let repoCapture: CapturedFinish | null = null;

  const urlJob: Scan = { ...job, kind: 'url' };
  const urlStore = createCapturingStore(store, '[URL] ', (c) => {
    urlCapture = c;
  });

  try {
    await runJob(urlStore, urlJob, options.urlFetchPage, options.urlDelayMs ?? 250, options.urlOptions);
  } catch (err) {
    const msg = redact(err instanceof Error ? err.message : 'URL scan leg failed');
    urlCapture = {
      status: 'failed',
      result: {
        findings: [],
        services: [],
        coverage: [],
        pages: [],
        errors: [msg],
        scope: '',
        engine: 'aegis-link-audit@0.12.0',
        scoreVersion: SCORE_VERSION,
      },
      error: msg,
    };
  }

  const midCheck = await store.ownedScan(job.owner_id, job.id);
  if (!midCheck || midCheck.status !== 'running') {
    return;
  }

  const repoJob: Scan = {
    ...job,
    kind: 'repository',
    // Avoid duplicating the live URL response check because runJob already crawled the live origin.
    runtimeSecurity: false,
  };
  const repoStore = createCapturingStore(store, '[Repo] ', (c) => {
    repoCapture = c;
  });

  try {
    await runRepositoryJob(repoStore, repoJob, options.repoOptions);
  } catch (err) {
    const msg = redact(err instanceof Error ? err.message : 'Repository scan leg failed');
    repoCapture = {
      status: 'failed',
      result: {
        findings: [],
        services: [],
        coverage: [],
        pages: [],
        errors: [msg],
        scope: `https://github.com/${job.repository.owner}/${job.repository.name}`,
        engine: 'aegis-repository-security@0.12.0',
        scoreVersion: SCORE_VERSION,
      },
      error: msg,
    };
  }

  const finalCheck = await store.ownedScan(job.owner_id, job.id);
  if (!finalCheck || finalCheck.status !== 'running') {
    return;
  }

  const urlDone = urlCapture as CapturedFinish | null;
  const repoDone = repoCapture as CapturedFinish | null;
  const merged = mergeCombinedResults(urlDone?.result ?? null, repoDone?.result ?? null);

  const urlOk = urlDone?.status === 'completed';
  const repoOk = repoDone?.status === 'completed';
  const urlFailed = !urlDone || urlDone.status === 'failed';
  const repoFailed = !repoDone || repoDone.status === 'failed';

  let finalStatus: Scan['status'];
  let finalError: string | null = null;
  if (urlOk && repoOk) {
    finalStatus = 'completed';
  } else if (urlFailed && repoFailed) {
    finalStatus = 'failed';
    finalError =
      [urlDone?.error, repoDone?.error].filter(Boolean).join(' | ') ||
      'Both URL and repository scans failed';
  } else {
    finalStatus = 'partial';
    finalError = [urlDone?.error, repoDone?.error].filter(Boolean).join(' | ') || null;
  }

  await store.finishScan(
    job.id,
    finalStatus,
    normalizeLegacyResult(merged),
    finalError,
  );
}
