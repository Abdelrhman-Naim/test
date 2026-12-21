import { safeFetchPage, type ResourceOptions } from '../network';
import type { HttpPage } from '../types';

const EPSS_ENDPOINT = 'https://api.first.org/data/v1/epss';
const EPSS_BATCH_SIZE = 50;
const EPSS_TIMEOUT_MS = 5000;
const EPSS_MAX_RESPONSE_BYTES = 512 * 1024;
const CVE_PATTERN = /^CVE-\d{4}-\d{4,}$/i;

export type EpssScore = {
  epss: number;
  percentile: number;
};

export type EpssResult = {
  status: 'completed' | 'partial' | 'unavailable';
  scores: Map<string, EpssScore>;
};

export type EpssTransport = (
  url: string,
  options: { method: 'GET'; signal?: AbortSignal }
) => Promise<Record<string, unknown>>;

export type EpssPageFetcher = (
  url: string,
  options: ResourceOptions
) => Promise<HttpPage>;

async function withTimeoutSignal<T>(
  signal: AbortSignal | undefined,
  timeoutMs: number,
  fn: (combinedSignal: AbortSignal) => Promise<T>
): Promise<T> {
  if (signal?.aborted) {
    throw new Error('EPSS request aborted');
  }
  const controller = new AbortController();
  const onAbort = () => controller.abort();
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

export function createEpssTransport(
  fetchPage: EpssPageFetcher = safeFetchPage
): EpssTransport {
  return async (url, options) => {
    const response = await fetchPage(url, {
      method: 'GET',
      redirect: 'error',
      maxResponseBytes: EPSS_MAX_RESPONSE_BYTES,
      headers: { accept: 'application/json' },
      signal: options.signal,
    });
    if (response.status !== 200) {
      throw new Error(`EPSS HTTP ${response.status}`);
    }
    const contentType = response.headers['content-type'] ?? '';
    if (
      /text\/html|application\/xhtml\+xml/i.test(contentType) ||
      /^\s*</.test(response.body)
    ) {
      throw new Error('EPSS returned HTML instead of JSON');
    }
    const parsed: unknown = JSON.parse(response.body);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('EPSS JSON root is not an object');
    }
    return parsed as Record<string, unknown>;
  };
}

const defaultTransport = createEpssTransport(safeFetchPage);

function parseEpssScoreValue(raw: unknown): number | undefined {
  if (typeof raw !== 'number' && typeof raw !== 'string') return undefined;
  if (typeof raw === 'string' && raw.trim() === '') return undefined;
  const value = Number(raw);
  if (!Number.isFinite(value) || value < 0 || value > 1) return undefined;
  return value;
}

export async function fetchEpssScores(
  cves: string[],
  transport: EpssTransport = defaultTransport,
  signal?: AbortSignal
): Promise<EpssResult> {
  const uniqueCves = [
    ...new Set(
      cves
        .map((cve) => cve.trim())
        .filter((cve) => CVE_PATTERN.test(cve))
        .map((cve) => cve.toUpperCase())
    ),
  ];

  if (uniqueCves.length === 0) {
    return { status: 'completed', scores: new Map() };
  }

  const scores = new Map<string, EpssScore>();
  let succeededBatches = 0;
  let failed = false;

  for (let offset = 0; offset < uniqueCves.length; offset += EPSS_BATCH_SIZE) {
    if (signal?.aborted) {
      failed = true;
      break;
    }

    const batch = uniqueCves.slice(offset, offset + EPSS_BATCH_SIZE);
    const url = `${EPSS_ENDPOINT}?cve=${batch.join(',')}`;

    try {
      const payload = await withTimeoutSignal(signal, EPSS_TIMEOUT_MS, (batchSignal) =>
        transport(url, { method: 'GET', signal: batchSignal })
      );

      if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
        failed = true;
        break;
      }

      const statusCode = payload['status-code'];
      if (typeof statusCode === 'number' && statusCode !== 200) {
        failed = true;
        break;
      }

      if (!Array.isArray(payload.data)) {
        failed = true;
        break;
      }

      for (const row of payload.data) {
        if (!row || typeof row !== 'object' || Array.isArray(row)) continue;
        const entry = row as Record<string, unknown>;
        if (typeof entry.cve !== 'string' || !CVE_PATTERN.test(entry.cve.trim())) {
          continue;
        }
        const epss = parseEpssScoreValue(entry.epss);
        const percentile = parseEpssScoreValue(entry.percentile);
        if (epss === undefined || percentile === undefined) continue;
        scores.set(entry.cve.trim().toUpperCase(), { epss, percentile });
      }

      succeededBatches++;
    } catch {
      failed = true;
      break;
    }
  }

  if (!failed) {
    return { status: 'completed', scores };
  }
  if (succeededBatches > 0) {
    return { status: 'partial', scores };
  }
  return { status: 'unavailable', scores: new Map() };
}
