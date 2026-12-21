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
