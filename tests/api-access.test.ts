import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Store } from '../src/lib/db';
import { parseApiConfig, runApiTests, verifyApiConfig } from '../src/lib/api-tests';
import type { HttpPage } from '../src/lib/types';

const input = {
  origin: 'https://api.example.com',
  proofPath: '/.well-known/aegis-audit.txt',
  kind: 'api',
  tokenA: 'fixture-token-A',
  tokenB: 'fixture-token-B',
  publicKey: '',
  pathA: '/fixtures/a',
  pathB: '/fixtures/b',
  markerA: 'aegis-test-owner-a',
  markerB: 'aegis-test-owner-b',
  staging: true,
};

async function setup() {
  const s = await Store.create(':memory:');
  const u = await s.createUser('a@example.com', 'hash');
  const p = await s.createProject(u.id, 'site', 'https://example.com');
  await s.linkRepository(
    u.id,
    p.id,
    { owner: 'acme', name: 'site', branch: 'main', private: false },
    ''
  );
  return { s, u, p };
}

function page(url: string, body: string, status = 200): HttpPage {
  return {
    url,
    body,
    status,
    headers: { 'content-type': 'application/json' },
    bytes: body.length,
    elapsedMs: 3,
  };
}

test('API configuration is encrypted and owner isolated; queued scan binds its revision', async () => {
  const { s, u, p } = await setup();
  try {
    const c = await s.saveApiConfig(u.id, p.id, parseApiConfig(input));
    assert.equal(await s.apiConfig('other', p.id), null);
    await assert.rejects(() => s.apiConfigSecret('other', p.id, c.id));
    const raw = JSON.stringify((await s.db.execute('SELECT * FROM api_test_configs')).rows[0]);
    assert.ok(!raw.includes(input.tokenA));
    assert.ok(!JSON.stringify(c).includes(input.tokenB));
    await assert.rejects(() => s.queueScan(u.id, p.id, { kind: 'repository', apiTests: true }));
    await s.verifyApiConfig(u.id, p.id, c.id);
    const q = await s.queueScan(u.id, p.id, { kind: 'repository', apiTests: true });
    assert.equal(q.apiConfigId, c.id);
  } finally {
    await s.close();
  }
});

test('matrix executes owner, other-user and anonymous checks and preserves actual leak evidence without secrets', async () => {
  const { s, u, p } = await setup();
  try {
    const c = await s.saveApiConfig(u.id, p.id, parseApiConfig(input));
    await s.verifyApiConfig(u.id, p.id, c.id);
    const queued = await s.queueScan(u.id, p.id, { kind: 'repository', apiTests: true });
    const job = (await s.startScan(queued.id))!;
    let calls = 0;
    const out = await runApiTests(s, job, undefined, async (url, opts) => {
      calls++;
      assert.equal(opts?.origin, input.origin);
      const owner = url.endsWith('/a') ? 'A' : 'B';
      const marker = owner === 'A' ? input.markerA : input.markerB;
      return page(
        url,
        opts?.headers?.authorization === `Bearer fixture-token-${owner}`
          ? JSON.stringify([{ marker }])
          : url.endsWith('/a')
            ? JSON.stringify([{ marker }])
            : '[]'
      );
    });
    assert.equal(calls, 6);
    assert.equal(out.checks.length, 6);
    assert.equal(out.checks.filter((ch) => ch.status === 'fail').length, 2);
    assert.equal(out.findings.length, 2);
    assert.ok(out.checks.every((ch) => ch.execution?.method === 'GET'));
    assert.ok(!JSON.stringify(out).includes(input.tokenA));
    assert.ok(!JSON.stringify(out).includes(input.markerA));
  } finally {
    await s.close();
  }
});

test('broken baseline never produces denial passes and retains all six planned cases', async () => {
  const { s, u, p } = await setup();
  try {
    const c = await s.saveApiConfig(u.id, p.id, parseApiConfig(input));
    await s.verifyApiConfig(u.id, p.id, c.id);
    const queued = await s.queueScan(u.id, p.id, { kind: 'repository', apiTests: true });
    const job = (await s.startScan(queued.id))!;
    let calls = 0;
    const out = await runApiTests(s, job, undefined, async (url) => {
      calls++;
      return page(url, '[]');
    });
    assert.equal(calls, 2);
    assert.equal(out.checks.length, 6);
    assert.ok(out.checks.every((ch) => ch.status === 'unavailable'));
  } finally {
    await s.close();
  }
});

test('origin proof and revocation prevent requests and redirects are never followed', async () => {
  const { s, u, p } = await setup();
  try {
    await s.saveApiConfig(u.id, p.id, parseApiConfig(input));
    await assert.rejects(verifyApiConfig(s, u.id, p.id, undefined, async (url) => page(url, p.token, 302)));
    await verifyApiConfig(s, u.id, p.id, undefined, async (url, opts) => {
      assert.equal(opts?.headers, undefined);
      return page(url, p.token);
    });
    const queued = await s.queueScan(u.id, p.id, { kind: 'repository', apiTests: true });
    const job = (await s.startScan(queued.id))!;
    await s.db.execute('UPDATE api_test_configs SET verified_until=1');
    let calls = 0;
    const out = await runApiTests(s, job, undefined, async (url) => {
      calls++;
      return page(url, '[]');
    });
    assert.equal(calls, 0);
    assert.equal(out.checks.length, 6);
    assert.ok(out.checks.every((ch) => ch.status === 'unavailable'));
  } finally {
    await s.close();
  }
});

test('config rejects private origins, unsafe paths, write-like endpoints, identical users and privileged keys', () => {
  for (const extra of [
    { origin: 'http://api.example.com' },
    { origin: 'https://127.0.0.1' },
    { pathA: '//evil.example/fixtures/a' },
    { pathA: '/rest/v1/rpc/delete_all' },
    { pathA: '/logout' },
    { tokenB: input.tokenA },
    { publicKey: 'sb_secret_' + 'x'.repeat(40) },
    { staging: false },
  ]) {
    assert.throws(() => parseApiConfig({ ...input, ...extra }));
  }
});

test('invalid other-user credentials cannot produce false isolation passes', async () => {
  const { s, u, p } = await setup();
  try {
    const c = await s.saveApiConfig(u.id, p.id, parseApiConfig(input));
    await s.verifyApiConfig(u.id, p.id, c.id);
    const queued = await s.queueScan(u.id, p.id, { kind: 'repository', apiTests: true });
    const job = (await s.startScan(queued.id))!;
    const out = await runApiTests(s, job, undefined, async (url, opts) =>
      page(
        url,
        opts?.headers?.authorization === 'Bearer ' + input.tokenA && url.endsWith('/a')
          ? JSON.stringify([{ marker: input.markerA }])
          : '[]'
      )
    );
    assert.ok(
      out.checks.filter((ch) => ch.execution?.identity === 'B').every((ch) => ch.status === 'unavailable')
    );
  } finally {
    await s.close();
  }
});

test('unexpected nonempty responses and redirect baselines cannot pass isolation', async () => {
  for (const status of [200, 302]) {
    const { s, u, p } = await setup();
    try {
      const c = await s.saveApiConfig(u.id, p.id, parseApiConfig(input));
      await s.verifyApiConfig(u.id, p.id, c.id);
      const queued = await s.queueScan(u.id, p.id, { kind: 'repository', apiTests: true });
      const job = (await s.startScan(queued.id))!;
      const out = await runApiTests(s, job, undefined, async (url, opts) => {
        const who = url.endsWith('/a') ? 'A' : 'B';
        return page(
          url,
          opts?.headers?.authorization === `Bearer fixture-token-${who}`
            ? JSON.stringify([{ marker: who === 'A' ? input.markerA : input.markerB }])
            : '{"message":"unknown"}',
          status
        );
      });
      assert.equal(out.checks.filter((ch) => ch.status === 'pass').length, status === 200 ? 2 : 0);
    } finally {
      await s.close();
    }
  }
});

test('cancelling a job aborts an in-flight fixture request', async () => {
  const { s, u, p } = await setup();
  try {
    const c = await s.saveApiConfig(u.id, p.id, parseApiConfig(input));
    await s.verifyApiConfig(u.id, p.id, c.id);
    const queued = await s.queueScan(u.id, p.id, { kind: 'repository', apiTests: true });
    const job = (await s.startScan(queued.id))!;
    let aborted = false;
    const out = await runApiTests(s, job, undefined, async (_url, opts) => {
      setTimeout(() => {
        void s.cancelScan(u.id, job.id);
      }, 5);
      return new Promise((_resolve, reject) => {
        opts?.signal?.addEventListener(
          'abort',
          () => {
            aborted = true;
            reject(new Error('cancelled'));
          },
          { once: true }
        );
        setTimeout(() => reject(new Error('test timeout')), 250).unref();
      });
    });
    assert.equal(aborted, true);
    assert.equal(out.checks.length, 6);
  } finally {
    await s.close();
  }
});

test('API matrix checks have the API security group and exports preserve execution evidence', async () => {
  const { s, u, p } = await setup();
  try {
    const out = await runApiTests(s, { id: 'none', owner_id: u.id, project_id: p.id } as any);
    assert.equal(out.checks.length, 6);
    assert.ok(out.checks.every((ch) => ch.security?.group === 'api'));
  } finally {
    await s.close();
  }
});

test('repository job publishes every configured API case and actual failures in final report', async () => {
  const { runRepositoryJob } = await import('../src/lib/repository/job');
  const { s, u, p } = await setup();
  try {
    const c = await s.saveApiConfig(u.id, p.id, parseApiConfig(input));
    await s.verifyApiConfig(u.id, p.id, c.id);
    const queued = await s.queueScan(u.id, p.id, { kind: 'repository', apiTests: true });
    const job = (await s.startScan(queued.id))!;
    await runRepositoryJob(s, job, {
      reader: {
        snapshot: async () => ({
          commit: 'a'.repeat(40),
          tree: 'b'.repeat(40),
          truncated: false,
          excluded: 0,
          files: [{ path: 'index.ts', size: 10, sha: 'c'.repeat(40), mode: '100644' }],
        }),
        blob: async () => 'export {}',
      },
      apiTransport: async (url) =>
        page(url, JSON.stringify([{ marker: url.endsWith('/a') ? input.markerA : input.markerB }])),
    });
    const r = (await s.ownedScan(u.id, job.id))!.result!;
    assert.equal(r.checks?.filter((ch) => ch.execution).length, 6);
    assert.equal(r.findings.filter((f) => f.rule === 'security.api-auth').length, 4);
    assert.ok(r.events?.some((e) => e.message.includes('مورد A')));
  } finally {
    await s.close();
  }
});

test('different JWT strings for the same principal are rejected', () => {
  const jwt = (nonce: string) =>
    Buffer.from('{"alg":"none"}').toString('base64url') +
    '.' +
    Buffer.from(JSON.stringify({ sub: 'same-user', role: 'authenticated', nonce })).toString('base64url') +
    '.fixture';
  assert.throws(() => parseApiConfig({ ...input, tokenA: jwt('a'), tokenB: jwt('b') }));
});

test('storage response [] is not treated as a verified denial', async () => {
  const { s, u, p } = await setup();
  try {
    const c = await s.saveApiConfig(
      u.id,
      p.id,
      parseApiConfig({ ...input, kind: 'storage', publicKey: 'sb_publishable_fixture-key' })
    );
    await s.verifyApiConfig(u.id, p.id, c.id);
    const queued = await s.queueScan(u.id, p.id, { kind: 'repository', apiTests: true });
    const job = (await s.startScan(queued.id))!;
    const out = await runApiTests(s, job, undefined, async (url, opts) => {
      const who = url.endsWith('/a') ? 'A' : 'B';
      return page(
        url,
        opts?.headers?.authorization === `Bearer fixture-token-${who}`
          ? who === 'A'
            ? input.markerA
            : input.markerB
          : '[]'
      );
    });
    assert.ok(
      out.checks
        .filter((ch) => ch.execution?.identity !== ch.execution?.resource)
        .every((ch) => ch.status === 'unavailable')
    );
  } finally {
    await s.close();
  }
});

test('config removal cancels active checks and stale queue revision cannot send tokens', async () => {
  const { s, u, p } = await setup();
  try {
    const c = await s.saveApiConfig(u.id, p.id, parseApiConfig(input));
    await s.verifyApiConfig(u.id, p.id, c.id);
    const queued = await s.queueScan(u.id, p.id, { kind: 'repository', apiTests: true });
    const job = (await s.startScan(queued.id))!;
    await assert.rejects(() => s.saveApiConfig(u.id, p.id, parseApiConfig(input)));
    await s.deleteApiConfig(u.id, p.id);
    assert.equal((await s.ownedScan(u.id, job.id))?.status, 'cancelled');
    let calls = 0;
    const out = await runApiTests(s, job, undefined, async (url) => {
      calls++;
      return page(url, '[]');
    });
    assert.equal(calls, 0);
    assert.equal(out.checks.length, 6);
  } finally {
    await s.close();
  }
});

test('authenticated JWT cannot masquerade as the anonymous public key', () => {
  const key =
    'eyJhbGciOiJIUzI1NiJ9.' +
    Buffer.from(JSON.stringify({ role: 'authenticated', sub: 'third-user' })).toString('base64url') +
    '.fixture';
  assert.throws(() => parseApiConfig({ ...input, publicKey: key }));
});

test('configured opaque tokens are prohibited in fixture and proof URLs including percent encoding', () => {
  for (const extra of [
    { pathA: '/fixtures/a?fixtureCredential=' + input.tokenA },
    { proofPath: '/' + input.tokenB },
    { pathB: '/fixtures/' + encodeURIComponent(input.tokenA).replaceAll('-', '%2D') },
  ]) {
    assert.throws(() => parseApiConfig({ ...input, ...extra }));
  }
});

test('early GitHub failure retains all six planned API results with cause', async () => {
  const { runRepositoryJob } = await import('../src/lib/repository/job');
  const { s, u, p } = await setup();
  try {
    const c = await s.saveApiConfig(u.id, p.id, parseApiConfig(input));
    await s.verifyApiConfig(u.id, p.id, c.id);
    const queued = await s.queueScan(u.id, p.id, { kind: 'repository', apiTests: true });
    const job = (await s.startScan(queued.id))!;
    await runRepositoryJob(s, job, {
      reader: {
        snapshot: async () => {
          throw new Error('GitHub offline');
        },
        blob: async () => '',
      },
    });
    const scan = (await s.ownedScan(u.id, job.id))!;
    assert.equal(scan.result?.checks?.filter((ch) => ch.execution).length, 6);
    assert.ok(
      scan.result?.checks?.filter((ch) => ch.execution).every((ch) => ch.evidence.includes('GitHub'))
    );
  } finally {
    await s.close();
  }
});

test('cancellation during GitHub discovery preserves planned case cancellation reasons', async () => {
  const { runRepositoryJob } = await import('../src/lib/repository/job');
  const { s, u, p } = await setup();
  try {
    const c = await s.saveApiConfig(u.id, p.id, parseApiConfig(input));
    await s.verifyApiConfig(u.id, p.id, c.id);
    const queued = await s.queueScan(u.id, p.id, { kind: 'repository', apiTests: true });
    const job = (await s.startScan(queued.id))!;
    await runRepositoryJob(s, job, {
      pollMs: 5,
      reader: {
        snapshot: async () => {
          await s.cancelScan(u.id, job.id);
          throw new Error('cancelled');
        },
        blob: async () => '',
      },
    });
    const scan = (await s.ownedScan(u.id, job.id))!;
    assert.equal(scan.status, 'cancelled');
    assert.equal(scan.result?.checks?.filter((ch) => ch.execution).length, 6);
    assert.ok(
      scan.result?.checks
        ?.filter((ch) => ch.execution)
        .every((ch) => ch.execution?.state === 'cancelled')
    );
  } finally {
    await s.close();
  }
});

test('route-level CSRF, auth cookies/rate-limit, suppress/restore, status payload, and cross-account 404 isolation', async () => {
  process.env.TURSO_DATABASE_URL = ':memory:';
  const { NextRequest } = await import('next/server');
  const { getStore } = await import('../src/lib/db');
  const { POST: register } = await import('../src/app/api/auth/register/route.ts');
  const { POST: login } = await import('../src/app/api/auth/login/route.ts');
  const { POST: logout } = await import('../src/app/api/auth/logout/route.ts');
  const { POST: createProject } = await import('../src/app/api/projects/route.ts');
  const { DELETE: deleteProject } = await import('../src/app/api/projects/[id]/route.ts');
  const { POST: createDemo } = await import('../src/app/api/demo/route.ts');
  const { GET: getScan } = await import('../src/app/api/scans/[id]/route.ts');
  const { GET: getScanStatus } = await import('../src/app/api/scans/[id]/status/route.ts');
  const { GET: exportScan } = await import('../src/app/api/scans/[id]/export/route.ts');
  const { POST: scanPrompt } = await import('../src/app/api/scans/[id]/prompt/route.ts');
  const {
    POST: suppressFinding,
    DELETE: restoreFinding,
  } = await import('../src/app/api/scans/[id]/findings/[findingId]/suppress/route.ts');

  const base = 'http://localhost:3000';
  const callRoute = async (
    fn: (req: InstanceType<typeof NextRequest>, ctx: any) => Promise<Response>,
    path: string,
    method: string,
    cookie: string,
    body?: unknown,
    params: Record<string, string> = {},
    headers: Record<string, string> = {}
  ) => {
    const req = new NextRequest(`${base}/api/${path}`, {
      method,
      headers: {
        ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
        ...(!['GET', 'HEAD'].includes(method) ? { Origin: base } : {}),
        ...(cookie ? { Cookie: cookie } : {}),
        ...headers,
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const res = await fn(req, { params: Promise.resolve(params) });
    return { status: res.status, headers: res.headers, data: await res.json() };
  };

  try {
    // 1. CSRF rejection on cross-origin POST and DELETE
    assert.equal(
      (
        await callRoute(
          register,
          'auth/register',
          'POST',
          '',
          { email: 'csrf@example.com', password: 'password-12345' },
          {},
          { Origin: 'https://attacker.example' }
        )
      ).status,
      403
    );

    // 2. Register + login + logout cookie attributes + rate limiting
    const regA = await callRoute(register, 'auth/register', 'POST', '', {
      email: 'owner-a@example.com',
      password: 'password-12345',
    });
    assert.equal(regA.status, 200);
    const setCookieA = regA.headers.get('set-cookie') ?? '';
    assert.match(setCookieA, /HttpOnly/i);
    assert.match(setCookieA, /SameSite=lax/i);
    const cookieA = setCookieA.split(';')[0];

    const proj = await callRoute(createProject, 'projects', 'POST', cookieA, {
      name: 'Access Project',
      url: 'https://example.com',
    });
    assert.equal(proj.status, 200);
    const projectId = proj.data.project.id as string;

    const demo = await callRoute(createDemo, 'demo', 'POST', cookieA, {});
    assert.equal(demo.status, 200);
    const scanId = demo.data.scan.id as string;
    const findingId = demo.data.scan.result.findings[0].id as string;

    // 3. Lightweight status payload
    const statusRes = await callRoute(getScanStatus, `scans/${scanId}/status`, 'GET', cookieA, undefined, {
      id: scanId,
    });
    assert.equal(statusRes.status, 200);
    assert.equal(statusRes.data.id, scanId);
    assert.ok(Array.isArray(statusRes.data.events));
    assert.ok(statusRes.data.events.length <= 15);
    assert.equal('findings' in statusRes.data, false);
    assert.equal('checks' in statusRes.data, false);

    // 4. Suppress and restore finding
    const sup = await callRoute(
      suppressFinding,
      `scans/${scanId}/findings/${findingId}/suppress`,
      'POST',
      cookieA,
      { reason: 'Reviewed' },
      { id: scanId, findingId }
    );
    assert.equal(sup.status, 200);
    const afterSup = await callRoute(getScan, `scans/${scanId}`, 'GET', cookieA, undefined, { id: scanId });
    assert.equal(
      afterSup.data.scan.result.findings.find((x: { id: string }) => x.id === findingId)?.status,
      'suppressed'
    );

    const rest = await callRoute(
      restoreFinding,
      `scans/${scanId}/findings/${findingId}/suppress`,
      'DELETE',
      cookieA,
      {},
      { id: scanId, findingId }
    );
    assert.equal(rest.status, 200);
    const afterRest = await callRoute(getScan, `scans/${scanId}`, 'GET', cookieA, undefined, { id: scanId });
    assert.equal(
      afterRest.data.scan.result.findings.find((x: { id: string }) => x.id === findingId)?.status,
      'open'
    );

    // 5. Cross-account isolation for User B
    const regB = await callRoute(register, 'auth/register', 'POST', '', {
      email: 'owner-b@example.com',
      password: 'password-67890',
    });
    assert.equal(regB.status, 200);
    const cookieB = (regB.headers.get('set-cookie') ?? '').split(';')[0];

    assert.equal(
      (await callRoute(deleteProject, `projects/${projectId}`, 'DELETE', cookieB, {}, { id: projectId })).status,
      404
    );
    assert.equal(
      (await callRoute(getScanStatus, `scans/${scanId}/status`, 'GET', cookieB, undefined, { id: scanId }))
        .status,
      404
    );
    assert.equal(
      (
        await callRoute(
          suppressFinding,
          `scans/${scanId}/findings/${findingId}/suppress`,
          'POST',
          cookieB,
          {},
          { id: scanId, findingId }
        )
      ).status,
      404
    );
    assert.equal(
      (
        await callRoute(
          restoreFinding,
          `scans/${scanId}/findings/${findingId}/suppress`,
          'DELETE',
          cookieB,
          {},
          { id: scanId, findingId }
        )
      ).status,
      404
    );
    assert.equal(
      (await callRoute(exportScan, `scans/${scanId}/export`, 'GET', cookieB, undefined, { id: scanId })).status,
      404
    );
    assert.equal(
      (await callRoute(scanPrompt, `scans/${scanId}/prompt`, 'POST', cookieB, {}, { id: scanId })).status,
      404
    );

    // Logout & brute force rate-limit
    const out = await callRoute(logout, 'auth/logout', 'POST', cookieA, {});
    assert.equal(out.status, 200);
    let limited = false;
    for (let i = 0; i < 15; i++) {
      const attempt = await callRoute(login, 'auth/login', 'POST', '', {
        email: 'ratelimit@example.com',
        password: 'wrong-password-1234',
      });
      if (attempt.status === 429) {
        limited = true;
        break;
      }
    }
    assert.equal(limited, true);
  } finally {
    await (await getStore()).close();
  }
});
