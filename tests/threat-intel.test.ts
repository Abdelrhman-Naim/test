import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createCrtShTransport,
  discoverSubdomainsCrtSh,
  type TextTransport,
} from '../src/lib/intel/crtsh';
import {
  checkHostsUrlhaus,
  createUrlhausTransport,
  type JsonTransport,
} from '../src/lib/intel/urlhaus';
import { safeFetchPage } from '../src/lib/network';
import type { HttpPage } from '../src/lib/types';

test('discoverSubdomainsCrtSh passively parses, normalizes, filters, deduplicates, and caps at 100 entries without probing subdomains', async () => {
  const requestedUrls: string[] = [];
  const entries = [
    {
      name_value: '*.Staging.App.Example.COM\nAPI.app.example.com\napp.example.com\nevilapp.example.com\nunrelated.org\ninvalid host name',
      entry_timestamp: '2026-01-10T00:00:00',
    },
    {
      name_value: 'staging.app.example.com\nadmin.app.example.com',
      not_before: '2026-02-01T00:00:00',
    },
    ...Array.from({ length: 110 }, (_, idx) => ({
      name_value: `sub-${idx}.app.example.com`,
      entry_timestamp: '2026-03-01T00:00:00',
    })),
  ];

  const transport: TextTransport = async (url, opts) => {
    requestedUrls.push(url);
    assert.equal(opts.method, 'GET');
    return JSON.stringify(entries);
  };

  const result = await discoverSubdomainsCrtSh('https://app.example.com/dashboard', { transport });

  assert.deepEqual(requestedUrls, ['https://crt.sh/?q=%25.app.example.com&output=json']);
  assert.equal(result.status, 'completed');
  assert.equal(result.check.rule, 'intel.crtsh-subdomains');
  assert.equal(result.check.category, 'attack_surface');
  assert.equal(result.check.status, 'pass');
  assert.equal(result.subdomains.length, 100);

  const hostnames = result.subdomains.map((s) => s.hostname);
  assert.equal(new Set(hostnames).size, 100);
  assert.ok(hostnames.includes('staging.app.example.com'));
  assert.ok(hostnames.includes('api.app.example.com'));
  assert.ok(hostnames.includes('admin.app.example.com'));
  assert.equal(hostnames.includes('app.example.com'), false);
  assert.equal(hostnames.includes('evilapp.example.com'), false);
  assert.equal(hostnames.includes('unrelated.org'), false);
  assert.ok(result.subdomains.every((s) => s.source === 'crtsh'));
  assert.equal(
    result.subdomains.find((s) => s.hostname === 'staging.app.example.com')?.firstSeen,
    '2026-01-10T00:00:00'
  );
});

test('discoverSubdomainsCrtSh fails closed on 429, HTML, invalid JSON, timeout, and pre-aborted signal', async () => {
  const makePage = (overrides: Partial<HttpPage>): HttpPage => ({
    url: 'https://crt.sh/?q=%25.app.example.com&output=json',
    status: 200,
    headers: { 'content-type': 'application/json' },
    body: '[]',
    elapsedMs: 5,
    bytes: 2,
    ...overrides,
  });

  const res429 = await discoverSubdomainsCrtSh('https://app.example.com', {
    transport: createCrtShTransport(async () => makePage({ status: 429, body: 'Too Many Requests' })),
  });
  assert.equal(res429.status, 'unavailable');
  assert.deepEqual(res429.subdomains, []);
  assert.equal(res429.check.status, 'unavailable');
  assert.equal(res429.check.unavailableReason, 'collection_error');

  const resHtml = await discoverSubdomainsCrtSh('https://app.example.com', {
    transport: createCrtShTransport(async () =>
      makePage({ headers: { 'content-type': 'text/html' }, body: '<html><body>502</body></html>' })
    ),
  });
  assert.equal(resHtml.status, 'unavailable');
  assert.equal(resHtml.check.unavailableReason, 'collection_error');

  const resMalformed = await discoverSubdomainsCrtSh('https://app.example.com', {
    transport: async () => '{not-json',
  });
  assert.equal(resMalformed.status, 'unavailable');
  assert.equal(resMalformed.check.unavailableReason, 'collection_error');

  const resNonArray = await discoverSubdomainsCrtSh('https://app.example.com', {
    transport: async () => JSON.stringify({ error: 'unexpected object' }),
  });
  assert.equal(resNonArray.status, 'unavailable');
  assert.equal(resNonArray.check.unavailableReason, 'collection_error');

  const resTimeout = await discoverSubdomainsCrtSh('https://app.example.com', {
    signal: AbortSignal.timeout(25),
    transport: async (_url, opts) =>
      new Promise((_resolve, reject) => {
        opts.signal?.addEventListener('abort', () => reject(new Error('aborted')), { once: true });
      }),
  });
  assert.equal(resTimeout.status, 'unavailable');
  assert.equal(resTimeout.check.unavailableReason, 'collection_error');

  const preAborted = new AbortController();
  preAborted.abort();
  let calls = 0;
  const resPreAborted = await discoverSubdomainsCrtSh('https://app.example.com', {
    signal: preAborted.signal,
    transport: async () => {
      calls++;
      return '[]';
    },
  });
  assert.equal(calls, 0);
  assert.equal(resPreAborted.status, 'unavailable');
  assert.equal(resPreAborted.check.unavailableReason, 'collection_error');
});

test('discoverSubdomainsCrtSh rejects private or invalid target URLs before calling transport', async () => {
  let calls = 0;
  const transport: TextTransport = async () => {
    calls++;
    return '[]';
  };
  for (const bad of ['http://127.0.0.1', 'http://localhost', 'not-a-url']) {
    await assert.rejects(() => discoverSubdomainsCrtSh(bad, { transport }));
  }
  assert.equal(calls, 0);
});

test('checkHostsUrlhaus returns not_configured when authKey is empty', async () => {
  const prev = process.env.URLHAUS_AUTH_KEY;
  delete process.env.URLHAUS_AUTH_KEY;
  try {
    let calls = 0;
    const result = await checkHostsUrlhaus(['evil.example.net'], {
      authKey: '',
      transport: async () => {
        calls++;
        return { query_status: 'no_results' };
      },
    });
    assert.equal(calls, 0);
    assert.equal(result.status, 'not_configured');
    assert.deepEqual(result.matches, []);
    assert.deepEqual(result.findings, []);
    assert.ok(result.checks.length >= 1);
    assert.equal(result.checks[0].status, 'unavailable');
    assert.equal(result.checks[0].unavailableReason, 'configuration_required');
  } finally {
    if (prev !== undefined) process.env.URLHAUS_AUTH_KEY = prev;
  }
});

test('checkHostsUrlhaus sends Auth-Key POST request, emits high attack_surface finding on match, and never leaks authKey', async () => {
  const secretAuthKey = 'urlhaus_secret_auth_key_12345';
  const requests: Array<{
    url: string;
    method: string;
    headers: Record<string, string>;
    body: string;
  }> = [];

  const transport: JsonTransport = async (url, opts) => {
    requests.push({ url, method: opts.method, headers: opts.headers, body: opts.body });
    if (opts.body === 'host=evil.example.net') {
      return {
        query_status: 'ok',
        urls_count: 3,
        urlhaus_reference: 'https://urlhaus.abuse.ch/host/evil.example.net/',
        urls: [{ id: '1', threat: 'malware_download', tags: ['emotet'] }],
      };
    }
    return { query_status: 'no_results' };
  };

  const result = await checkHostsUrlhaus(
    ['EVIL.example.net', 'evil.example.net', 'clean.example.com'],
    { authKey: secretAuthKey, transport }
  );

  assert.equal(requests.length, 2);
  assert.equal(requests[0].url, 'https://urlhaus-api.abuse.ch/v1/host/');
  assert.equal(requests[0].method, 'POST');
  assert.equal(requests[0].headers['Auth-Key'], secretAuthKey);
  assert.equal(requests[0].headers['content-type'], 'application/x-www-form-urlencoded');
  assert.equal(requests[0].body, 'host=evil.example.net');
  assert.equal(requests[1].body, 'host=clean.example.com');

  assert.equal(result.status, 'completed');
  assert.equal(result.matches.length, 1);
  assert.equal(result.matches[0].host, 'evil.example.net');
  assert.equal(result.matches[0].urlsCount, 3);

  assert.equal(result.findings.length, 1);
  const finding = result.findings[0];
  assert.equal(finding.rule, 'intel.urlhaus-host');
  assert.equal(finding.category, 'attack_surface');
  assert.equal(finding.severity, 'high');
  assert.equal(finding.cweId, 'CWE-829');
  assert.equal(finding.owaspCategory, 'A08:2021');
  assert.ok(finding.attackVector && finding.attackVector.length > 0);
  assert.equal(finding.status, 'open');
  assert.match(finding.fingerprint ?? '', /^[a-f0-9]{64}$/);

  const evilCheck = result.checks.find((c) => c.url.includes('evil.example.net'));
  const cleanCheck = result.checks.find((c) => c.url.includes('clean.example.com'));
  assert.equal(evilCheck?.status, 'fail');
  assert.equal(cleanCheck?.status, 'pass');

  assert.equal(JSON.stringify(result).includes(secretAuthKey), false);
});

test('checkHostsUrlhaus caps hosts at 15 and fails closed on 429, HTML, timeout, and pre-aborted signal', async () => {
  const manyHosts = Array.from({ length: 20 }, (_, i) => `host-${i}.example.com`);
  let count = 0;
  const capped = await checkHostsUrlhaus(manyHosts, {
    authKey: 'test-key',
    transport: async () => {
      count++;
      return { query_status: 'no_results' };
    },
  });
  assert.equal(count, 15);
  assert.equal(capped.status, 'completed');

  const makePage = (overrides: Partial<HttpPage>): HttpPage => ({
    url: 'https://urlhaus-api.abuse.ch/v1/host/',
    status: 200,
    headers: { 'content-type': 'application/json' },
    body: '{"query_status":"no_results"}',
    elapsedMs: 5,
    bytes: 30,
    ...overrides,
  });

  const res429 = await checkHostsUrlhaus(['evil.example.net'], {
    authKey: 'test-key',
    transport: createUrlhausTransport(async () => makePage({ status: 429, body: 'rate limit' })),
  });
  assert.equal(res429.status, 'unavailable');
  assert.equal(res429.findings.length, 0);
  assert.equal(res429.checks[0].status, 'unavailable');
  assert.equal(res429.checks[0].unavailableReason, 'collection_error');

  const resHtml = await checkHostsUrlhaus(['evil.example.net'], {
    authKey: 'test-key',
    transport: createUrlhausTransport(async () =>
      makePage({ headers: { 'content-type': 'text/html' }, body: '<html>error</html>' })
    ),
  });
  assert.equal(resHtml.status, 'unavailable');

  const resTimeout = await checkHostsUrlhaus(['evil.example.net'], {
    authKey: 'test-key',
    signal: AbortSignal.timeout(25),
    transport: async (_url, opts) =>
      new Promise((_resolve, reject) => {
        opts.signal?.addEventListener('abort', () => reject(new Error('aborted')), { once: true });
      }),
  });
  assert.equal(resTimeout.status, 'unavailable');

  const preAborted = new AbortController();
  preAborted.abort();
  let abortedCalls = 0;
  const resPreAborted = await checkHostsUrlhaus(['evil.example.net'], {
    authKey: 'test-key',
    signal: preAborted.signal,
    transport: async () => {
      abortedCalls++;
      return { query_status: 'no_results' };
    },
  });
  assert.equal(abortedCalls, 0);
  assert.equal(resPreAborted.status, 'unavailable');
});

test('safeFetchPage permits POST only to approved OSV and URLhaus endpoints', async () => {
  const res = await safeFetchPage('https://urlhaus-api.abuse.ch/v1/host/', {
    method: 'POST',
    body: 'host=evil.example.net',
    redirect: 'error',
    resolver: async () => [{ address: '151.101.1.69', family: 4 }],
    send: async (target) => ({
      url: target.url.href,
      status: 200,
      headers: { 'content-type': 'application/json' },
      body: '{"query_status":"no_results"}',
      elapsedMs: 1,
      bytes: 30,
    }),
  });
  assert.equal(res.status, 200);
  await assert.rejects(() =>
    safeFetchPage('https://arbitrary.example.com/api', { method: 'POST', body: '{}' })
  );
});
