import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createEpssTransport, fetchEpssScores, type EpssTransport } from '../src/lib/intel/epss';
import type { HttpPage } from '../src/lib/types';

test('fetchEpssScores parses FIRST.org EPSS scores and percentiles', async () => {
  let requestedUrl = '';
  const transport: EpssTransport = async (url) => {
    requestedUrl = url;
    return {
      status: 'OK',
      'status-code': 200,
      data: [{ cve: 'CVE-2023-1234', epss: '0.8421', percentile: '0.9912' }],
    };
  };

  const result = await fetchEpssScores(['CVE-2023-1234'], transport);
  assert.equal(requestedUrl, 'https://api.first.org/data/v1/epss?cve=CVE-2023-1234');
  assert.equal(result.status, 'completed');
  assert.deepEqual(result.scores.get('CVE-2023-1234'), {
    epss: 0.8421,
    percentile: 0.9912,
  });
});

test('fetchEpssScores validates, normalizes, and deduplicates CVE IDs and skips request when empty', async () => {
  let calls = 0;
  const emptyResult = await fetchEpssScores(
    ['GHSA-1234-5678-9012', 'not-a-cve', 'CVE-2023-12'],
    async () => {
      calls++;
      return { data: [] };
    }
  );
  assert.equal(calls, 0);
  assert.equal(emptyResult.status, 'completed');
  assert.equal(emptyResult.scores.size, 0);

  let requestedUrl = '';
  const validResult = await fetchEpssScores(
    ['cve-2023-1234', 'CVE-2023-1234', 'GHSA-aaaa-bbbb-cccc'],
    async (url) => {
      requestedUrl = url;
      return {
        data: [{ cve: 'CVE-2023-1234', epss: 0.5, percentile: 0.75 }],
      };
    }
  );
  assert.equal(requestedUrl, 'https://api.first.org/data/v1/epss?cve=CVE-2023-1234');
  assert.equal(validResult.status, 'completed');
  assert.deepEqual(validResult.scores.get('CVE-2023-1234'), { epss: 0.5, percentile: 0.75 });
});

test('fetchEpssScores batches CVEs up to 50 per request and reports partial if a later batch fails', async () => {
  const cves = Array.from({ length: 55 }, (_, i) => `CVE-2024-${String(1000 + i)}`);
  const urls: string[] = [];
  const transport: EpssTransport = async (url) => {
    urls.push(url);
    if (urls.length === 1) {
      return {
        data: [{ cve: 'CVE-2024-1000', epss: '0.1234', percentile: '0.5678' }],
      };
    }
    throw new Error('rate limited');
  };

  const result = await fetchEpssScores(cves, transport);
  assert.equal(urls.length, 2);
  assert.equal(result.status, 'partial');
  assert.deepEqual(result.scores.get('CVE-2024-1000'), { epss: 0.1234, percentile: 0.5678 });
});

test('fetchEpssScores fails closed on HTTP 429, HTML body, malformed JSON, and timeout', async () => {
  const makePage = (overrides: Partial<HttpPage>): HttpPage => ({
    url: 'https://api.first.org/data/v1/epss?cve=CVE-2023-1234',
    status: 200,
    headers: { 'content-type': 'application/json' },
    body: '{"data":[]}',
    elapsedMs: 1,
    bytes: 11,
    ...overrides,
  });

  const rateLimitedTransport = createEpssTransport(async () =>
    makePage({ status: 429, body: '{"message":"Too Many Requests"}' })
  );
  const res429 = await fetchEpssScores(['CVE-2023-1234'], rateLimitedTransport);
  assert.equal(res429.status, 'unavailable');
  assert.equal(res429.scores.size, 0);

  const htmlTransport = createEpssTransport(async () =>
    makePage({ status: 200, headers: { 'content-type': 'text/html' }, body: '<html><body>Error</body></html>' })
  );
  const resHtml = await fetchEpssScores(['CVE-2023-1234'], htmlTransport);
  assert.equal(resHtml.status, 'unavailable');
  assert.equal(resHtml.scores.size, 0);

  const malformedTransport = createEpssTransport(async () =>
    makePage({ status: 200, body: '{not-json' })
  );
  const resMalformed = await fetchEpssScores(['CVE-2023-1234'], malformedTransport);
  assert.equal(resMalformed.status, 'unavailable');
  assert.equal(resMalformed.scores.size, 0);

  const badShape = await fetchEpssScores(['CVE-2023-1234'], async () => ({ unexpected: true }));
  assert.equal(badShape.status, 'unavailable');
  assert.equal(badShape.scores.size, 0);

  const timeoutTransport: EpssTransport = async (_url, options) =>
    new Promise((_resolve, reject) => {
      options.signal?.addEventListener('abort', () => reject(new Error('aborted')), { once: true });
    });
  const resTimeout = await fetchEpssScores(['CVE-2023-1234'], timeoutTransport, AbortSignal.timeout(30));
  assert.equal(resTimeout.status, 'unavailable');
  assert.equal(resTimeout.scores.size, 0);
});
