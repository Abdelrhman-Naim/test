import type { Scan, ScanEvent } from './types';

export type ApiLang = 'en' | 'ar';

export type ScanStatusSummary = {
  id: string;
  status: Scan['status'];
  stage: string;
  updated_at: number;
  error: string | null;
  events: ScanEvent[];
};

export type ExplainFindingResponse = {
  analysis: string;
  customPrompt: string;
  provider: 'gemini' | 'groq' | 'ollama' | 'template-fallback';
  verified: false;
  source?: string;
};

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export async function api<T = any>(
  path: string,
  method = 'GET',
  body?: unknown,
): Promise<T> {
  const endpoint = '/api/' + path;
  let r: Response;
  try {
    r = await fetch(endpoint, {
      method,
      headers: body !== undefined ? { 'Content-Type': 'application/json' } : undefined,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      cache: 'no-store',
      signal: AbortSignal.timeout(path.endsWith('/explain') ? 95000 : 15000),
    });
  } catch {
    throw new ApiError(
      0,
      `Connection failed or timed out for ${endpoint}; verify the server is reachable.`,
    );
  }

  const raw = await r.text();
  let data: unknown;
  try {
    data = JSON.parse(raw);
  } catch {
    throw new ApiError(
      r.status,
      `Invalid response from ${endpoint} (HTTP ${r.status}); verify route and server health.`,
    );
  }

  if (!r.ok) {
    const errMsg =
      data && typeof data === 'object' && 'error' in data && typeof (data as { error?: unknown }).error === 'string'
        ? (data as { error: string }).error
        : 'Request failed';
    throw new ApiError(r.status, `${errMsg} (${endpoint} · HTTP ${r.status})`);
  }

  return data as T;
}

export async function getScanStatus(scanId: string): Promise<ScanStatusSummary> {
  return api<ScanStatusSummary>(`scans/${encodeURIComponent(scanId)}/status`);
}

export async function getScan(scanId: string): Promise<{ scan: Scan }> {
  return api<{ scan: Scan }>(`scans/${encodeURIComponent(scanId)}`);
}

export async function suppressFinding(
  scanId: string,
  findingId: string,
  reason = '',
): Promise<{ ok: boolean; status: 'suppressed' }> {
  return api<{ ok: boolean; status: 'suppressed' }>(
    `scans/${encodeURIComponent(scanId)}/findings/${encodeURIComponent(findingId)}/suppress`,
    'POST',
    { reason },
  );
}

export async function restoreFinding(
  scanId: string,
  findingId: string,
): Promise<{ ok: boolean; status: 'open' }> {
  return api<{ ok: boolean; status: 'open' }>(
    `scans/${encodeURIComponent(scanId)}/findings/${encodeURIComponent(findingId)}/suppress`,
    'DELETE',
  );
}

export async function explainFinding(
  scanId: string,
  findingId: string,
  lang: ApiLang = 'en',
): Promise<ExplainFindingResponse> {
  return api<ExplainFindingResponse>(
    `scans/${encodeURIComponent(scanId)}/findings/${encodeURIComponent(findingId)}/explain`,
    'POST',
    { lang },
  );
}

export async function generatePrompt(
  scanId: string,
  findingId: string,
  lang: ApiLang = 'en',
): Promise<{ prompt: string }> {
  return api<{ prompt: string }>(
    `scans/${encodeURIComponent(scanId)}/findings/${encodeURIComponent(findingId)}/prompt`,
    'POST',
    { lang },
  );
}

export async function generateScanPrompt(
  scanId: string,
  findingIds?: string[],
  lang: ApiLang = 'en',
): Promise<{ prompt: string }> {
  return api<{ prompt: string }>(`scans/${encodeURIComponent(scanId)}/prompt`, 'POST', {
    ...(findingIds !== undefined ? { findingIds } : {}),
    lang,
  });
}

export async function exportScanMarkdown(
  scanId: string,
  lang: ApiLang = 'en',
): Promise<{ markdown: string }> {
  return api<{ markdown: string }>(
    `scans/${encodeURIComponent(scanId)}/export?lang=${encodeURIComponent(lang)}`,
  );
}
