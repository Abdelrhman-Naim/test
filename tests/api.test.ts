import test from 'node:test';
import assert from 'node:assert/strict';
import { NextRequest } from 'next/server';

process.env.TURSO_DATABASE_URL = ':memory:';

import { activeAiStatus, errorResponse, HttpError, setAfterSchedulerForTest } from '../src/app/api/_shared.ts';
import { z } from 'zod';
import { GET as getHealth } from '../src/app/api/health/route.ts';
import { POST as register } from '../src/app/api/auth/register/route.ts';
import { POST as login } from '../src/app/api/auth/login/route.ts';
import { POST as logout } from '../src/app/api/auth/logout/route.ts';
import { GET as getState } from '../src/app/api/state/route.ts';
import { POST as createDemo } from '../src/app/api/demo/route.ts';
import { POST as createProject } from '../src/app/api/projects/route.ts';
import { DELETE as deleteProject } from '../src/app/api/projects/[id]/route.ts';
import {
  GET as getRepo,
  POST as postRepo,
  DELETE as deleteRepo,
} from '../src/app/api/projects/[id]/repository/route.ts';
import {
  GET as getApiTests,
  POST as postApiTests,
} from '../src/app/api/projects/[id]/api-tests/route.ts';
import { POST as startScan } from '../src/app/api/projects/[id]/scan/route.ts';
import { GET as getScan } from '../src/app/api/scans/[id]/route.ts';
import { GET as getScanStatus } from '../src/app/api/scans/[id]/status/route.ts';
import { POST as cancelScan } from '../src/app/api/scans/[id]/cancel/route.ts';
import { GET as getChecks } from '../src/app/api/scans/[id]/checks/route.ts';
import { GET as exportScan } from '../src/app/api/scans/[id]/export/route.ts';
import { POST as scanPrompt } from '../src/app/api/scans/[id]/prompt/route.ts';
import { POST as findingPrompt } from '../src/app/api/scans/[id]/findings/[findingId]/prompt/route.ts';
import { POST as explainFinding } from '../src/app/api/scans/[id]/findings/[findingId]/explain/route.ts';
import {
  POST as suppressFinding,
  DELETE as restoreFinding,
} from '../src/app/api/scans/[id]/findings/[findingId]/suppress/route.ts';
import { getStore } from '../src/lib/db.ts';

test('modular route integration: auth, CSRF, rate-limit, after(), status, suppress, isolation, and logout', async () => {
  const base = 'http://localhost:3000';
  let cookie = '';
  let lastSetCookie = '';
  const scheduledAfter: Array<() => void | Promise<unknown>> = [];
  setAfterSchedulerForTest((fn) => {
    scheduledAfter.push(fn);
  });

  function makeReq(
    path: string,
    method: string,
    data?: unknown,
    headers: Record<string, string> = {}
  ): NextRequest {
    const isMutating = !['GET', 'HEAD', 'OPTIONS'].includes(method);
    return new NextRequest(`${base}/api/${path}`, {
      method,
      headers: {
        ...(data !== undefined ? { 'Content-Type': 'application/json' } : {}),
        ...(isMutating ? { Origin: base } : {}),
        ...(cookie ? { Cookie: cookie } : {}),
        ...headers,
      },
      body: data !== undefined ? JSON.stringify(data) : undefined,
    });
  }

  async function invoke(
    fn: (req: NextRequest, ctx: any) => Promise<Response>,
    path: string,
    method = 'GET',
    data?: unknown,
    params: Record<string, string> = {},
    headers: Record<string, string> = {}
  ) {
    const req = makeReq(path, method, data, headers);
    const res = await fn(req, { params: Promise.resolve(params) });
    const sc = res.headers.get('set-cookie');
    if (sc) {
      lastSetCookie = sc;
      cookie = sc.split(';')[0];
    }
    return { status: res.status, headers: res.headers, data: await res.json() };
  }

  try {
    // Health endpoint
    const health = await invoke(getHealth, 'health');
    assert.equal(health.status, 200);
    assert.equal(health.data.ok, true);
    assert.equal(health.data.workerOnline, true);

    // Unauthenticated state rejected
    assert.equal((await invoke(getState, 'state')).status, 401);

    // CSRF Origin guard rejects cross-origin POST/DELETE
    assert.equal(
      (
        await invoke(
          register,
          'auth/register',
          'POST',
          { email: 'a@example.com', password: 'test-password-123' },
          {},
          { Origin: 'https://evil.example' }
        )
      ).status,
      403
    );

    // Register issues HttpOnly, SameSite=Lax cookie
    const regA = await invoke(register, 'auth/register', 'POST', {
      email: 'a@example.com',
      password: 'test-password-123',
    });
    assert.equal(regA.status, 200);
    assert.match(lastSetCookie, /aegis_session=/);
    assert.match(lastSetCookie, /HttpOnly/i);
    assert.match(lastSetCookie, /SameSite=lax/i);
    const firstCookie = cookie;

    // Create project & verify secret-in-URL rejection
    const p = await invoke(createProject, 'projects', 'POST', {
      name: 'Test',
      url: 'https://example.com/',
    });
    assert.equal(p.status, 200);
    const projectId = p.data.project.id as string;

    assert.equal(
      (
        await invoke(
          startScan,
          `projects/${projectId}/scan`,
          'POST',
          { authorized: true },
          { id: projectId }
        )
      ).status,
      400
    );
    assert.equal(
      (
        await invoke(createProject, 'projects', 'POST', {
          name: 'Secret URL',
          url: 'https://example.com/\u0073k_live_abcdefghijklmnop',
        })
      ).status,
      400
    );

    const store = await getStore();
    await store.verifyProject(p.data.project.owner_id, projectId);

    // POST /api/projects/[id]/scan schedules after() and returns 202
    const scheduledBefore = scheduledAfter.length;
    const full = await invoke(
      startScan,
      `projects/${projectId}/scan`,
      'POST',
      { authorized: true, maxPages: 40 },
      { id: projectId }
    );
    assert.equal(full.status, 202);
    assert.equal(full.data.scan.status, 'queued');
    assert.equal(full.data.scan.crawlOptions.mode, 'full');
    assert.equal(full.data.scan.crawlOptions.maxPages, 40);
    assert.equal(scheduledAfter.length, scheduledBefore + 1);

    // Cancel queued scan
    assert.equal(
      (
        await invoke(
          cancelScan,
          `scans/${full.data.scan.id}/cancel`,
          'POST',
          {},
          { id: full.data.scan.id }
        )
      ).status,
      200
    );

    // Invalid mode rejected
    assert.equal(
      (
        await invoke(
          startScan,
          `projects/${projectId}/scan`,
          'POST',
          { authorized: true, mode: 'invalid' },
          { id: projectId }
        )
      ).status,
      400
    );

    // Invalid maxPages above serverless cap (50) is rejected with 400
    assert.equal(
      (
        await invoke(
          startScan,
          `projects/${projectId}/scan`,
          'POST',
          { authorized: true, maxPages: 51 },
          { id: projectId }
        )
      ).status,
      400
    );

    // Repository validation & linking
    assert.equal(
      (
        await invoke(
          postRepo,
          `projects/${projectId}/repository`,
          'POST',
          { url: 'https://evil.example/a/b', authorized: true },
          { id: projectId }
        )
      ).status,
      400
    );
    assert.equal(
      (
        await invoke(
          postRepo,
          `projects/${projectId}/repository`,
          'POST',
          { url: 'https://github.com/a/b', token: 'bad-token', authorized: true },
          { id: projectId }
        )
      ).status,
      400
    );

    const signalReq = makeReq(`projects/${projectId}/repository`, 'POST', {
      url: 'https://github.com/acme/course',
      authorized: true,
    });
    Object.defineProperty(signalReq, 'signal', {
      value: { aborted: true, addEventListener() {}, removeEventListener() {} },
    });
    const signalRes = await postRepo(signalReq, { params: Promise.resolve({ id: projectId }) });
    assert.equal(signalRes.status, 504);

    const link = await store.linkRepository(
      p.data.project.owner_id,
      projectId,
      { owner: 'acme', name: 'course', branch: 'main', private: true },
      'github_pat_example_private_value123456789'
    );
    const repoResponse = await invoke(
      getRepo,
      `projects/${projectId}/repository`,
      'GET',
      undefined,
      { id: projectId }
    );
    assert.equal(repoResponse.status, 200);
    assert.equal(repoResponse.data.repository.hasToken, true);
    assert.ok(!JSON.stringify(repoResponse).includes('github_pat_'));

    // Repository deep scan queues with 202 and schedules after()
    const deep = await invoke(
      startScan,
      `projects/${projectId}/scan`,
      'POST',
      { authorized: true, kind: 'repository', dependencyAudit: true, runtimeSecurity: true },
      { id: projectId }
    );
    assert.equal(deep.status, 202);
    assert.equal(deep.data.scan.repository.id, link.id);
    assert.equal(deep.data.scan.dependencyAudit, true);
    assert.equal(deep.data.scan.runtimeSecurity, true);
    assert.equal(scheduledAfter.length, scheduledBefore + 2);

    assert.equal(
      (
        await invoke(
          deleteRepo,
          `projects/${projectId}/repository`,
          'DELETE',
          {},
          { id: projectId }
        )
      ).status,
      200
    );
    assert.equal(
      (
        await invoke(
          getScan,
          `scans/${deep.data.scan.id}`,
          'GET',
          undefined,
          { id: deep.data.scan.id }
        )
      ).data.scan.status,
      'cancelled'
    );

    // API test settings & redaction
    const apiSettings = {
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
    const cfg = await invoke(
      postApiTests,
      `projects/${projectId}/api-tests`,
      'POST',
      apiSettings,
      { id: projectId }
    );
    assert.equal(cfg.status, 200);
    assert.ok(!JSON.stringify(cfg).includes(apiSettings.tokenA));
    const meta = await invoke(getState, 'state');
    assert.equal(meta.data.apiConfigs.length, 1);
    assert.ok(!JSON.stringify(meta).includes(apiSettings.tokenB));
    assert.equal(
      (
        await invoke(
          postApiTests,
          `projects/${projectId}/api-tests`,
          'POST',
          apiSettings,
          { id: projectId },
          { Origin: 'https://evil.example' }
        )
      ).status,
      403
    );

    // Demo scan, status, checks, export, prompt, explain, suppress/restore
    const demo = await invoke(createDemo, 'demo', 'POST', {});
    assert.equal(demo.status, 200);
    const id = demo.data.scan.id as string;

    const statusRes = await invoke(getScanStatus, `scans/${id}/status`, 'GET', undefined, { id });
    assert.equal(statusRes.status, 200);
    assert.equal(statusRes.data.id, id);
    assert.equal(statusRes.data.status, 'completed');
    assert.equal(typeof statusRes.data.stage, 'string');
    assert.equal(typeof statusRes.data.updated_at, 'number');
    assert.ok(Array.isArray(statusRes.data.events));
    assert.ok(statusRes.data.events.length <= 15);
    assert.equal('findings' in statusRes.data, false);
    assert.equal('checks' in statusRes.data, false);
    assert.equal('result' in statusRes.data, false);

    assert.equal((await invoke(exportScan, `scans/${id}/export`, 'GET', undefined, { id })).status, 200);
    assert.equal(
      (await invoke(getChecks, `scans/${id}/checks`, 'GET', undefined, { id })).data.checks.length,
      demo.data.scan.result.checks.length
    );

    const f = demo.data.scan.result.findings[0];
    const whole = await invoke(scanPrompt, `scans/${id}/prompt`, 'POST', { findingIds: [f.id] }, { id });
    assert.equal(whole.status, 200);
    assert.ok(whole.data.prompt.includes(f.title));
    assert.equal(
      (await invoke(scanPrompt, `scans/${id}/prompt`, 'POST', { findingIds: ['unknown'] }, { id })).status,
      400
    );

    const prompt = await invoke(
      findingPrompt,
      `scans/${id}/findings/${f.id}/prompt`,
      'POST',
      {},
      { id, findingId: f.id }
    );
    assert.equal(prompt.status, 200);
    assert.ok(prompt.data.prompt.includes(f.title));

    const explained = await invoke(
      explainFinding,
      `scans/${id}/findings/${f.id}/explain`,
      'POST',
      { lang: 'ar' },
      { id, findingId: f.id }
    );
    assert.equal(explained.status, 200);
    assert.equal(typeof explained.data.analysis, 'string');
    assert.equal(typeof explained.data.customPrompt, 'string');
    assert.equal(explained.data.verified, false);

    // Suppress and restore finding
    const sup = await invoke(
      suppressFinding,
      `scans/${id}/findings/${f.id}/suppress`,
      'POST',
      { reason: 'Accepted risk' },
      { id, findingId: f.id }
    );
    assert.equal(sup.status, 200);
    assert.equal(sup.data.status, 'suppressed');
    const afterSuppress = await invoke(getScan, `scans/${id}`, 'GET', undefined, { id });
    assert.equal(
      afterSuppress.data.scan.result.findings.find((item: { id: string }) => item.id === f.id)?.status,
      'suppressed'
    );

    // Cross-origin DELETE suppress rejected with 403
    assert.equal(
      (
        await invoke(
          restoreFinding,
          `scans/${id}/findings/${f.id}/suppress`,
          'DELETE',
          {},
          { id, findingId: f.id },
          { Origin: 'https://evil.example' }
        )
      ).status,
      403
    );

    const restored = await invoke(
      restoreFinding,
      `scans/${id}/findings/${f.id}/suppress`,
      'DELETE',
      {},
      { id, findingId: f.id }
    );
    assert.equal(restored.status, 200);
    assert.equal(restored.data.status, 'open');
    const afterRestore = await invoke(getScan, `scans/${id}`, 'GET', undefined, { id });
    assert.equal(
      afterRestore.data.scan.result.findings.find((item: { id: string }) => item.id === f.id)?.status,
      'open'
    );

    // Cross-account isolation: User B gets 404 on all User A resources
    cookie = '';
    const regB = await invoke(register, 'auth/register', 'POST', {
      email: 'b@example.com',
      password: 'test-password-456',
    });
    assert.equal(regB.status, 200);
    assert.equal((await invoke(getScan, `scans/${id}`, 'GET', undefined, { id })).status, 404);
    assert.equal((await invoke(getScanStatus, `scans/${id}/status`, 'GET', undefined, { id })).status, 404);
    assert.equal((await invoke(scanPrompt, `scans/${id}/prompt`, 'POST', {}, { id })).status, 404);
    assert.equal((await invoke(exportScan, `scans/${id}/export`, 'GET', undefined, { id })).status, 404);
    assert.equal((await invoke(getChecks, `scans/${id}/checks`, 'GET', undefined, { id })).status, 404);
    assert.equal(
      (
        await invoke(
          suppressFinding,
          `scans/${id}/findings/${f.id}/suppress`,
          'POST',
          { reason: 123 },
          { id, findingId: f.id }
        )
      ).status,
      404
    );
    assert.equal(
      (
        await invoke(
          startScan,
          `projects/${projectId}/scan`,
          'POST',
          { authorized: true },
          { id: projectId }
        )
      ).status,
      404
    );
    assert.equal(
      (
        await invoke(
          findingPrompt,
          `scans/${id}/findings/${f.id}/prompt`,
          'POST',
          {},
          { id, findingId: f.id }
        )
      ).status,
      404
    );
    assert.equal(
      (
        await invoke(
          restoreFinding,
          `scans/${id}/findings/${f.id}/suppress`,
          'DELETE',
          {},
          { id, findingId: f.id }
        )
      ).status,
      404
    );
    assert.equal(
      (
        await invoke(
          deleteProject,
          `projects/${projectId}`,
          'DELETE',
          {},
          { id: projectId }
        )
      ).status,
      404
    );
    assert.equal(
      (await invoke(getRepo, `projects/${projectId}/repository`, 'GET', undefined, { id: projectId }))
        .status,
      404
    );
    assert.equal(
      (await invoke(getApiTests, `projects/${projectId}/api-tests`, 'GET', undefined, { id: projectId }))
        .status,
      404
    );
    assert.equal(
      (
        await invoke(
          postApiTests,
          `projects/${projectId}/api-tests`,
          'POST',
          {},
          { id: projectId }
        )
      ).status,
      404
    );

    // Logout clears session cookie
    cookie = firstCookie;
    const out = await invoke(logout, 'auth/logout', 'POST', {});
    assert.equal(out.status, 200);
    assert.match(lastSetCookie, /Max-Age=0/i);
    assert.equal((await invoke(getState, 'state')).status, 401);

    // Login & brute-force rate limit (429 after 12 attempts for same account)
    const loggedIn = await invoke(login, 'auth/login', 'POST', {
      email: 'a@example.com',
      password: 'test-password-123',
    });
    assert.equal(loggedIn.status, 200);
    assert.match(lastSetCookie, /HttpOnly/i);
    assert.match(lastSetCookie, /SameSite=lax/i);

    // APP_ORIGIN, Vercel multi-domain env vars, and x-forwarded-* proxy CSRF/cookie resolution
    const prevAppOrigin = process.env.APP_ORIGIN;
    const prevVercelUrl = process.env.VERCEL_URL;
    const prevVercelProdUrl = process.env.VERCEL_PROJECT_PRODUCTION_URL;
    const prevVercelBranchUrl = process.env.VERCEL_BRANCH_URL;
    try {
      delete process.env.APP_ORIGIN;
      process.env.VERCEL_URL = 'aegis-preview.vercel.app';
      process.env.VERCEL_PROJECT_PRODUCTION_URL = 'aegis.example.com';
      process.env.VERCEL_BRANCH_URL = 'aegis-git-feat.vercel.app';
      assert.equal(
        (
          await invoke(
            login,
            'auth/login',
            'POST',
            { email: 'a@example.com', password: 'test-password-123' },
            {},
            { Origin: base }
          )
        ).status,
        403
      );
      assert.equal(
        (
          await invoke(
            login,
            'auth/login',
            'POST',
            { email: 'a@example.com', password: 'test-password-123' },
            {},
            { Origin: 'https://aegis-preview.vercel.app' }
          )
        ).status,
        200
      );
      assert.match(lastSetCookie, /Secure/i);
      assert.equal(
        (
          await invoke(
            login,
            'auth/login',
            'POST',
            { email: 'a@example.com', password: 'test-password-123' },
            {},
            { Origin: 'https://aegis.example.com' }
          )
        ).status,
        200
      );
      assert.equal(
        (
          await invoke(
            login,
            'auth/login',
            'POST',
            { email: 'a@example.com', password: 'test-password-123' },
            {},
            { Origin: 'https://aegis-git-feat.vercel.app' }
          )
        ).status,
        200
      );

      delete process.env.VERCEL_URL;
      delete process.env.VERCEL_PROJECT_PRODUCTION_URL;
      delete process.env.VERCEL_BRANCH_URL;
      assert.equal(
        (
          await invoke(
            login,
            'auth/login',
            'POST',
            { email: 'a@example.com', password: 'test-password-123' },
            {},
            {
              Origin: 'https://proxy.example.com',
              'x-forwarded-proto': 'https, http',
              'x-forwarded-host': 'proxy.example.com, internal.local',
            }
          )
        ).status,
        200
      );
      assert.match(lastSetCookie, /Secure/i);
      assert.equal(
        (
          await invoke(
            login,
            'auth/login',
            'POST',
            { email: 'a@example.com', password: 'test-password-123' },
            {},
            {
              Origin: base,
              'x-forwarded-proto': 'https',
              'x-forwarded-host': 'proxy.example.com',
            }
          )
        ).status,
        403
      );

      process.env.VERCEL_URL = 'aegis-preview.vercel.app';
      process.env.APP_ORIGIN = 'https://app.aegis.example';
      assert.equal(
        (
          await invoke(
            login,
            'auth/login',
            'POST',
            { email: 'a@example.com', password: 'test-password-123' },
            {},
            { Origin: 'https://aegis-preview.vercel.app' }
          )
        ).status,
        403
      );
      assert.equal(
        (
          await invoke(
            login,
            'auth/login',
            'POST',
            { email: 'a@example.com', password: 'test-password-123' },
            {},
            { Origin: 'https://app.aegis.example' }
          )
        ).status,
        200
      );
    } finally {
      if (prevAppOrigin === undefined) delete process.env.APP_ORIGIN;
      else process.env.APP_ORIGIN = prevAppOrigin;
      if (prevVercelUrl === undefined) delete process.env.VERCEL_URL;
      else process.env.VERCEL_URL = prevVercelUrl;
      if (prevVercelProdUrl === undefined) delete process.env.VERCEL_PROJECT_PRODUCTION_URL;
      else process.env.VERCEL_PROJECT_PRODUCTION_URL = prevVercelProdUrl;
      if (prevVercelBranchUrl === undefined) delete process.env.VERCEL_BRANCH_URL;
      else process.env.VERCEL_BRANCH_URL = prevVercelBranchUrl;
    }

    // Scan and prompt per-owner rate limits (429)
    cookie = firstCookie;
    const reLoginA = await invoke(login, 'auth/login', 'POST', {
      email: 'a@example.com',
      password: 'test-password-123',
    });
    assert.equal(reLoginA.status, 200);

    let scan429 = false;
    for (let i = 0; i < 35; i++) {
      const attempt = await invoke(
        startScan,
        `projects/${projectId}/scan`,
        'POST',
        { authorized: false },
        { id: projectId }
      );
      if (attempt.status === 429) {
        scan429 = true;
        break;
      }
      assert.equal(attempt.status, 400);
    }
    assert.equal(scan429, true);

    let prompt429 = false;
    for (let i = 0; i < 65; i++) {
      const attempt = await invoke(
        findingPrompt,
        `scans/${id}/findings/${f.id}/prompt`,
        'POST',
        {},
        { id, findingId: f.id }
      );
      if (attempt.status === 429) {
        prompt429 = true;
        break;
      }
      assert.equal(attempt.status, 200);
    }
    assert.equal(prompt429, true);
    assert.equal((await invoke(scanPrompt, `scans/${id}/prompt`, 'POST', {}, { id })).status, 429);

    let saw429 = false;
    for (let i = 0; i < 15; i++) {
      const attempt = await invoke(login, 'auth/login', 'POST', {
        email: 'brute@example.com',
        password: 'wrong-password-1234',
      });
      if (attempt.status === 429) {
        saw429 = true;
        break;
      }
      assert.equal(attempt.status, 401);
    }
    assert.equal(saw429, true);
  } finally {
    setAfterSchedulerForTest(null);
    await (await getStore()).close();
  }
});

test('activeAiStatus returns Ollama only when OLLAMA_BASE_URL is set, otherwise template-fallback', () => {
  const keys = ['GEMINI_API_KEY', 'GROQ_API_KEY', 'OLLAMA_BASE_URL', 'OLLAMA_MODEL', 'URLHAUS_AUTH_KEY'] as const;
  const saved = Object.fromEntries(keys.map((k) => [k, process.env[k]]));
  try {
    for (const k of keys) delete process.env[k];
    assert.deepEqual(activeAiStatus(), {
      provider: 'template-fallback',
      model: 'deterministic',
      vision: false,
      patch: false,
      configured: { gemini: false, groq: false, ollama: false, urlhaus: false },
    });

    process.env.OLLAMA_BASE_URL = 'https://ollama.example.test';
    assert.deepEqual(activeAiStatus(), {
      provider: 'Ollama',
      model: 'qwen2.5:1.5b',
      vision: false,
      patch: false,
      configured: { gemini: false, groq: false, ollama: true, urlhaus: false },
    });

    process.env.OLLAMA_MODEL = 'llama3.2';
    assert.deepEqual(activeAiStatus(), {
      provider: 'Ollama',
      model: 'llama3.2',
      vision: false,
      patch: false,
      configured: { gemini: false, groq: false, ollama: true, urlhaus: false },
    });
  } finally {
    for (const k of keys) {
      if (saved[k] === undefined) delete process.env[k];
      else process.env[k] = saved[k];
    }
  }
});

test('errorResponse keeps HttpError/ZodError statuses and returns 500 with generic message for unexpected errors', async () => {
  const httpRes = errorResponse(new HttpError(403, 'forbidden'));
  assert.equal(httpRes.status, 403);
  assert.deepEqual(await httpRes.json(), { error: 'forbidden' });

  const zodErr = z.object({ n: z.number() }).safeParse({ n: 'bad' });
  assert.equal(zodErr.success, false);
  const zodRes = errorResponse(zodErr.error);
  assert.equal(zodRes.status, 400);

  const driverRes = errorResponse(
    new Error('SQLITE_ERROR: no such table: scans postgresql://user:secretpass@db.internal/app')
  );
  assert.equal(driverRes.status, 500);
  const body = (await driverRes.json()) as { error: string };
  assert.ok(!body.error.includes('SQLITE_ERROR'));
  assert.ok(!body.error.includes('secretpass'));
});

test('mapGitHubRequestError classifies timeouts and upstream network failures without HTTP 500', async () => {
  const { mapGitHubRequestError } = await import('../src/lib/repository/github.ts');
  const timeoutMapped = mapGitHubRequestError(new DOMException('timed out', 'TimeoutError'));
  assert.equal(timeoutMapped.status, 504);
  const abortMapped = mapGitHubRequestError(new DOMException('aborted', 'AbortError'));
  assert.equal(abortMapped.status, 504);
  const networkMapped = mapGitHubRequestError(new Error('socket hang up'));
  assert.equal(networkMapped.status, 502);
});
