import { test } from 'node:test';
import assert from 'node:assert/strict';
import { runAutomaticApiHttp } from '../src/lib/auto-api-http';
import type { HttpPage, Service } from '../src/lib/types';

const service: Service = {
  origin: 'https://sample.supabase.co',
  type: 'Supabase',
  source: 'https://site.example.com/app.js',
  status: 'observed_reference',
  paths: ['/rest/v1/customers?api_key=never-use'],
};

const allowedSample = new Set(['https://sample.supabase.co']);

const page = (
  url: string,
  status = 200,
  headers: Record<string, string> = {}
): HttpPage => ({
  url,
  status,
  headers,
  body: 'must not retain body',
  bytes: 20,
  elapsedMs: 3,
});

test('automatic API HTTP checks use only credential-free HEAD and OPTIONS metadata and detect reflected credentialed CORS', async () => {
  const calls: Array<{ url: string; opts: Parameters<NonNullable<Parameters<typeof runAutomaticApiHttp>[1]['transport']>>[1] }> = [];
  const out = await runAutomaticApiHttp([service], {
    running: () => true,
    allowedOrigins: allowedSample,
    transport: async (url, opts) => {
      calls.push({ url, opts });
      assert.equal(url, 'https://sample.supabase.co/rest/v1/');
      assert.ok(!opts?.body);
      assert.ok(!opts?.headers?.authorization && !opts?.headers?.apikey);
      return page(
        url,
        opts?.method === 'HEAD' ? 401 : 204,
        opts?.method === 'OPTIONS'
          ? {
              'access-control-allow-origin': opts?.headers?.origin ?? '',
              'access-control-allow-credentials': 'true',
            }
          : { 'x-content-type-options': 'nosniff' }
      );
    },
  });
  assert.deepEqual(
    calls.map((c) => c.opts?.method),
    ['HEAD', 'OPTIONS']
  );
  assert.equal(out.summary.attempted, 2);
  assert.ok(out.findings.some((c) => c.rule === 'security.api-http-cors'));
  assert.ok(!JSON.stringify(out).includes('must not retain body'));
  assert.ok(!JSON.stringify(out).includes('customers'));
});

test('redirects are recorded, not followed or graded as secure', async () => {
  let calls = 0;
  const out = await runAutomaticApiHttp([service], {
    running: () => true,
    allowedOrigins: allowedSample,
    transport: async (url) => {
      calls++;
      return page(url, 302, { location: 'https://elsewhere.example.com' });
    },
  });
  assert.equal(calls, 2);
  assert.ok(out.checks.filter((c) => c.execution).every((c) => c.status === 'unavailable'));
});

test('private and credentialed origins never receive automatic requests', async () => {
  let calls = 0;
  const out = await runAutomaticApiHttp(
    [
      { ...service, origin: 'http://127.0.0.1' },
      { ...service, origin: 'https://user:secret@api.example.com' },
    ],
    {
      running: () => true,
      allowedOrigins: new Set(['http://127.0.0.1', 'https://api.example.com']),
      transport: async (url) => {
        calls++;
        return page(url);
      },
    }
  );
  assert.equal(calls, 0);
  assert.equal(out.summary.excluded, 2);
});

test('runAutomaticApiHttp refuses HEAD/OPTIONS to unverified third-party origins and defaults fail-closed', async () => {
  const thirdParty: Service = {
    origin: 'https://api.thirdparty.example.com',
    type: 'API',
    source: 'https://app.example.com/bundle.js',
    status: 'observed_reference',
    paths: ['/v1/users'],
  };
  const sameOriginApi: Service = {
    origin: 'https://app.example.com',
    type: 'API',
    source: 'https://app.example.com/bundle.js',
    status: 'observed_reference',
    paths: ['/api/health'],
  };
  const verifiedConfigApi: Service = {
    origin: 'https://verified-api.example.com',
    type: 'API',
    source: 'https://app.example.com/bundle.js',
    status: 'observed_reference',
    paths: ['/v1/items'],
  };

  // Default omitted allowedOrigins is fail-closed: 0 transport calls
  let defaultCalls = 0;
  const defaultOut = await runAutomaticApiHttp([sameOriginApi, thirdParty], {
    running: () => true,
    transport: async (url) => {
      defaultCalls++;
      return page(url, 200);
    },
  });
  assert.equal(defaultCalls, 0);
  assert.equal(defaultOut.summary.targets, 0);
  assert.equal(defaultOut.summary.excluded, 2);
  assert.equal(defaultOut.summary.status, 'no_targets');
  assert.equal(thirdParty.status, 'observed_reference');

  // Explicit allowedOrigins probes verified origins only and skips third-party
  const probedUrls: string[] = [];
  const out = await runAutomaticApiHttp([thirdParty, sameOriginApi, verifiedConfigApi], {
    running: () => true,
    allowedOrigins: new Set(['https://app.example.com', 'https://verified-api.example.com']),
    transport: async (url, opts) => {
      probedUrls.push(url);
      return page(url, opts?.method === 'HEAD' ? 200 : 204);
    },
  });
  assert.equal(
    probedUrls.some((u) => u.includes('thirdparty.example.com')),
    false
  );
  assert.equal(out.summary.targets, 2);
  assert.equal(out.summary.excluded, 1);
  assert.equal(out.summary.attempted, 4);
  assert.equal(thirdParty.status, 'observed_reference');
  assert.ok(probedUrls.includes('https://app.example.com/'));
  assert.ok(probedUrls.includes('https://verified-api.example.com/'));
});

test('unsupported preflight cannot earn a CORS pass and HTTP 401 does not mean API isolation passed', async () => {
  const out = await runAutomaticApiHttp([service], {
    running: () => true,
    allowedOrigins: allowedSample,
    transport: async (url) => page(url, 401),
  });
  assert.equal(out.checks.find((c) => c.rule === 'security.api-http-cors')?.status, 'unavailable');
  assert.ok(!out.checks.some((c) => c.rule === 'security.api-auth' || c.rule === 'security.supabase-rls'));
});

test('no running job means all scheduled metadata cases remain unattempted', async () => {
  let calls = 0;
  const out = await runAutomaticApiHttp([service], {
    running: () => false,
    allowedOrigins: allowedSample,
    transport: async (url) => {
      calls++;
      return page(url);
    },
  });
  assert.equal(calls, 0);
  assert.equal(out.summary.attempted, 0);
  assert.ok(out.checks.every((c) => c.status === 'unavailable'));
});

test(
  'a normal deep scan executes automatic HTTP for verified origins only and schedules no A/B account tests',
  async () => {
    const { Store } = await import('../src/lib/db');
    const { runRepositoryJob } = await import('../src/lib/repository/job');
    const s = await Store.create(':memory:');
    try {
      const u = await s.createUser('auto@example.com', 'hash');
      const p = await s.createProject(u.id, 'Site', 'https://site.example.com/');
      await s.verifyProject(u.id, p.id);
      await s.linkRepository(
        u.id,
        p.id,
        { owner: 'acme', name: 'site', branch: 'main', private: false },
        ''
      );
      const queued = await s.queueScan(u.id, p.id, { kind: 'repository' });
      const job = (await s.startScan(queued.id))!;
      const body = "fetch('/api/health'); const API_URL='https://sample.supabase.co';";
      const probed: string[] = [];
      await runRepositoryJob(s, job, {
        reader: {
          snapshot: async () => ({
            commit: 'a'.repeat(40),
            tree: 'b'.repeat(40),
            truncated: false,
            excluded: 0,
            files: [{ path: 'api.ts', size: body.length, mode: '100644', sha: 'c'.repeat(40) }],
          }),
          blob: async () => body,
        },
        apiHttpTransport: async (url, opts) => {
          probed.push(url);
          assert.ok(['HEAD', 'OPTIONS'].includes(opts?.method ?? ''));
          return page(url, opts?.method === 'HEAD' ? 401 : 204);
        },
      });
      const r = (await s.ownedScan(u.id, job.id))!.result!;
      assert.equal(probed.length, 2);
      assert.ok(probed.every((url) => url.startsWith('https://site.example.com/')));
      assert.equal(r.apiHttp?.attempted, 2);
      assert.equal(r.apiHttp?.excluded, 1);
      assert.equal(
        r.services.find((svc) => svc.origin === 'https://sample.supabase.co')?.status,
        'observed_reference'
      );
      assert.ok(!r.checks?.some((c) => c.execution?.engine.startsWith('api-read-matrix')));
      assert.ok(
        !r.checks?.some((c) => ['security.api-auth', 'security.supabase-rls'].includes(c.rule))
      );
      assert.equal(r.capabilities?.[0].state, 'not_requested');
    } finally {
      await s.close();
    }
  }
);

test('HTTP metadata cancellation aborts active requests and retains all planned outcomes', async () => {
  let active = true;
  let aborted = false;
  const out = await runAutomaticApiHttp([service], {
    running: () => active,
    allowedOrigins: allowedSample,
    transport: async (_url, opts) =>
      new Promise((_resolve, reject) => {
        setTimeout(() => {
          active = false;
        }, 5);
        opts?.signal?.addEventListener(
          'abort',
          () => {
            aborted = true;
            reject(new Error('aborted'));
          },
          { once: true }
        );
      }),
  });
  assert.equal(aborted, true);
  assert.equal(out.summary.attempted, 1);
  assert.equal(out.checks.filter((c) => c.execution).length, 2);
  assert.ok(out.checks.filter((c) => c.execution).every((c) => c.status === 'unavailable'));
});

test('HTTP origin cap is explicit and every scheduled request has one record', async () => {
  const list = Array.from({ length: 12 }, (_, i) => ({
    ...service,
    origin: `https://api${i}.example.com`,
    type: 'API',
  }));
  const out = await runAutomaticApiHttp(list, {
    running: () => true,
    allowedOrigins: new Set(list.map((s) => s.origin)),
    transport: async (url) => page(url, 204),
  });
  assert.equal(out.summary.targets, 8);
  assert.equal(out.summary.attempted, 16);
  assert.equal(out.summary.limited, true);
  assert.equal(out.checks.filter((c) => c.execution).length, 16);
});

test('HEAD/bodyless responses preserve metadata without decompressing nonexistent bodies', async () => {
  const { decodeHttpResponseBody } = await import('../src/lib/network');
  for (const encoding of ['gzip', 'br', 'deflate']) {
    assert.equal(decodeHttpResponseBody(Buffer.alloc(0), encoding, 4096, 'HEAD', 200).length, 0);
    assert.equal(decodeHttpResponseBody(Buffer.alloc(0), encoding, 4096, 'OPTIONS', 204).length, 0);
  }
  assert.throws(() => decodeHttpResponseBody(Buffer.alloc(0), 'gzip', 4096, 'GET', 200));
});

test('DNS lookup wait aborts immediately instead of exceeding the metadata request deadline', async () => {
  const { resolvePublicHostname } = await import('../src/lib/network');
  const controller = new AbortController();
  const pending = resolvePublicHostname('api.example.com', controller.signal, async () => new Promise(() => {}));
  controller.abort();
  await assert.rejects(pending);
});

test(
  'URL scans probe verified same-origin APIs only and leave unverified third-party origins as observed_reference',
  async () => {
    const { Store } = await import('../src/lib/db');
    const { runJob } = await import('../src/lib/jobs');
    const s = await Store.create(':memory:');
    try {
      const u = await s.createUser('urlmeta@example.com', 'hash');
      const p = await s.createProject(u.id, 'Site', 'https://site.example.com/');
      await s.verifyProject(u.id, p.id);
      const queued = await s.queueScan(u.id, p.id, { mode: 'quick', maxPages: 1 });
      const job = (await s.startScan(queued.id))!;
      const body =
        '<html><script>fetch("/api/resource"); fetch("https://api.example.com/resource");</script></html>';
      const probed: string[] = [];
      await runJob(
        s,
        job,
        async (url) => ({
          url,
          body,
          status: 200,
          headers: { 'content-type': 'text/html' },
          bytes: body.length,
          elapsedMs: 1,
        }),
        0,
        {
          crtshTransport: async () => '[]',
          apiHttpTransport: async (url, opts) => {
            probed.push(url);
            return page(url, opts?.method === 'HEAD' ? 200 : 204);
          },
        }
      );
      const r = (await s.ownedScan(u.id, job.id))!.result!;
      assert.equal(r.apiHttp?.attempted, 2);
      assert.equal(r.apiHttp?.excluded, 1);
      assert.ok(probed.every((url) => url.startsWith('https://site.example.com/')));
      assert.equal(
        r.services.find((svc) => svc.origin === 'https://api.example.com')?.status,
        'observed_reference'
      );
      assert.ok(
        !r.checks?.some((c) =>
          ['security.api-auth', 'security.supabase-rls', 'security.api-baseline'].includes(c.rule)
        )
      );
    } finally {
      await s.close();
    }
  }
);
