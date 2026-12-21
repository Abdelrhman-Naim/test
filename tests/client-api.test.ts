import test from 'node:test';
import assert from 'node:assert/strict';
import {
  api,
  ApiError,
  getScanStatus,
  suppressFinding,
  restoreFinding,
  explainFinding,
  generatePrompt,
  generateScanPrompt,
  exportScanMarkdown,
} from '../src/lib/client-api.ts';

test('HTML 404 responses identify endpoint and status instead of failing JSON parsing', async () => {
  const original = globalThis.fetch;
  globalThis.fetch = async () =>
    new Response('<html>not found</html>', {
      status: 404,
      headers: { 'content-type': 'text/html' },
    });
  try {
    await assert.rejects(
      api('state'),
      (e: unknown) =>
        e instanceof ApiError &&
        e.status === 404 &&
        e.message.includes('/api/state') &&
        e.message.includes('404'),
    );
  } finally {
    globalThis.fetch = original;
  }
});

test('client-api exposes lightweight scan status, finding suppression, explain, and bilingual prompt helpers', async () => {
  const original = globalThis.fetch;
  const calls: { url: string; method: string; body: string | undefined }[] = [];

  globalThis.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
    calls.push({
      url: String(input),
      method: init?.method ?? 'GET',
      body: typeof init?.body === 'string' ? init.body : undefined,
    });
    return new Response(
      JSON.stringify({
        id: 'scan-1',
        status: 'running',
        stage: 'Analyzing',
        updated_at: 1000,
        error: null,
        events: [],
        ok: true,
        analysis: 'Risk summary',
        customPrompt: 'Fix prompt',
        provider: 'gemini',
        verified: false,
        prompt: 'Prompt text',
        markdown: '# Report',
      }),
      { status: 200, headers: { 'content-type': 'application/json' } },
    );
  };

  try {
    await getScanStatus('scan-1');
    await suppressFinding('scan-1', 'find-1', 'accepted risk');
    await restoreFinding('scan-1', 'find-1');
    await explainFinding('scan-1', 'find-1', 'ar');
    await generatePrompt('scan-1', 'find-1', 'en');
    await generateScanPrompt('scan-1', ['find-1'], 'ar');
    await exportScanMarkdown('scan-1', 'en');

    assert.deepEqual(
      calls.map((c) => [c.method, c.url]),
      [
        ['GET', '/api/scans/scan-1/status'],
        ['POST', '/api/scans/scan-1/findings/find-1/suppress'],
        ['DELETE', '/api/scans/scan-1/findings/find-1/suppress'],
        ['POST', '/api/scans/scan-1/findings/find-1/explain'],
        ['POST', '/api/scans/scan-1/findings/find-1/prompt'],
        ['POST', '/api/scans/scan-1/prompt'],
        ['GET', '/api/scans/scan-1/export?lang=en'],
      ],
    );

    assert.deepEqual(JSON.parse(calls[1].body!), { reason: 'accepted risk' });
    assert.deepEqual(JSON.parse(calls[3].body!), { lang: 'ar' });
    assert.deepEqual(JSON.parse(calls[4].body!), { lang: 'en' });
    assert.deepEqual(JSON.parse(calls[5].body!), { findingIds: ['find-1'], lang: 'ar' });
  } finally {
    globalThis.fetch = original;
  }
});
