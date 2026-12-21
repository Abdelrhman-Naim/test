import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Store } from '../src/lib/db';
import { runJob } from '../src/lib/jobs';
import { runRepositoryJob } from '../src/lib/repository/job';

async function setup(flags: { dependencyAudit?: boolean; runtimeSecurity?: boolean } = {}) {
  const s = await Store.create(':memory:');
  const u = await s.createUser('a@example.com', 'hash');
  const p = await s.createProject(u.id, 'Site', 'https://example.com/');
  await s.linkRepository(
    u.id,
    p.id,
    { owner: 'acme', name: 'site', branch: 'main', private: false },
    ''
  );
  if (flags.runtimeSecurity) await s.verifyProject(u.id, p.id);
  const queued = await s.queueScan(u.id, p.id, { kind: 'repository', ...flags });
  const job = (await s.startScan(queued.id))!;
  return { s, u, p, job };
}

const lock = JSON.stringify({
  lockfileVersion: 3,
  packages: { 'node_modules/example': { version: '1.0.0' } },
});
const snapshot = {
  commit: 'a'.repeat(40),
  tree: 'b'.repeat(40),
  truncated: false,
  excluded: 0,
  files: [{ path: 'package-lock.json', sha: 'c'.repeat(40), mode: '100644', size: lock.length }],
};

test('repository job runs opted-in OSV and records advisory evidence and query time', async () => {
  const { s, u, job } = await setup({ dependencyAudit: true });
  try {
    let calls = 0;
    await runRepositoryJob(s, job, {
      reader: { snapshot: async () => snapshot, blob: async () => lock },
      osvTransport: async (url) => {
        calls++;
        return url.endsWith('querybatch')
          ? { results: [{ vulns: [{ id: 'GHSA-aaaa-bbbb-cccc' }] }] }
          : {
              id: 'GHSA-aaaa-bbbb-cccc',
              database_specific: { severity: 'HIGH' },
              summary: 'Fixture advisory',
            };
      },
      epssTransport: async () => ({ data: [] }),
    });
    const r = (await s.ownedScan(u.id, job.id))!.result!;
    assert.ok(calls > 0);
    assert.equal(r.dependencyAudit?.queried, 1);
    assert.ok(r.findings.some((f) => f.rule.startsWith('repo.osv.') && f.severity === 'high'));
    assert.ok(
      !r.checks?.some((c) => c.rule === 'repo.dependencies-cve' && c.status === 'unavailable')
    );
  } finally {
    await s.close();
  }
});

test('OSV opt-out sends no dependency data and states the configuration reason', async () => {
  const { s, u, job } = await setup();
  try {
    let calls = 0;
    await runRepositoryJob(s, job, {
      reader: { snapshot: async () => snapshot, blob: async () => lock },
      osvTransport: async () => {
        calls++;
        return {};
      },
    });
    assert.equal(calls, 0);
    const c = (await s.ownedScan(u.id, job.id))!.result?.checks?.find(
      (c) => c.rule === 'repo.dependencies-cve'
    );
    assert.equal(c?.unavailableReason, 'configuration_required');
  } finally {
    await s.close();
  }
});

test('runtime opt-in requires domain verification and collects only the owned project origin', async () => {
  const { s, u, p, job } = await setup({ runtimeSecurity: true });
  try {
    let collected = '';
    await runRepositoryJob(s, job, {
      reader: { snapshot: async () => snapshot, blob: async () => lock },
      runtimeCollect: async (url, origin) => {
        collected = url;
        assert.equal(origin, 'https://example.com');
        return {
          url,
          status: 200,
          headers: { 'content-type': 'text/html' },
          body: '<html></html>',
          bytes: 13,
          elapsedMs: 1,
        };
      },
    });
    assert.equal(collected, p.url);
    assert.ok((await s.ownedScan(u.id, job.id))!.result?.checks?.some((c) => c.rule === 'security.https'));
  } finally {
    await s.close();
  }

  const t = await setup();
  try {
    await t.s.cancelScan(t.u.id, t.job.id);
    await assert.rejects(() =>
      t.s.queueScan(t.u.id, t.p.id, { kind: 'repository', runtimeSecurity: true })
    );
  } finally {
    await t.s.close();
  }
});

test('a skipped lockfile makes dependency inventory partial even when collected versions have no advisories', async () => {
  const { s, u, job } = await setup({ dependencyAudit: true });
  try {
    await runRepositoryJob(s, job, {
      maxFiles: 1,
      reader: {
        snapshot: async () => ({
          ...snapshot,
          files: [snapshot.files[0], { ...snapshot.files[0], path: 'other/package-lock.json' }],
        }),
        blob: async () => lock,
      },
      osvTransport: async () => ({ results: [{}] }),
    });
    const r = (await s.ownedScan(u.id, job.id))!.result!;
    assert.equal(r.dependencyAudit?.status, 'partial');
    assert.ok(
      r.checks?.some((c) => c.rule === 'repo.dependencies-cve' && c.status === 'unavailable')
    );
  } finally {
    await s.close();
  }
});

test('expired job lease blocks runtime requests and cancelled scan cannot be revived by progress', async () => {
  const { runRuntimeSecurity } = await import('../src/lib/repository/runtime-security');
  const { s, u, job } = await setup({ runtimeSecurity: true });
  try {
    await s.db.execute({ sql: 'UPDATE scans SET lease_until = 1 WHERE id = ?', args: [job.id] });
    let calls = 0;
    await assert.rejects(
      runRuntimeSecurity(s, job, undefined, async (url) => {
        calls++;
        return { url, status: 200, headers: {}, body: '', bytes: 0, elapsedMs: 1 };
      })
    );
    assert.equal(calls, 0);
    assert.equal(await s.isRunning(job.id), false);

    await s.cancelScan(u.id, job.id);
    const previous = (await s.ownedScan(u.id, job.id))!.stage;
    await s.progress(job.id, 'must not revive', {
      findings: [],
      checks: [],
      coverage: [],
      services: [],
      pages: [],
      scope: '',
      engine: '',
      errors: [],
    });
    assert.equal((await s.ownedScan(u.id, job.id))!.stage, previous);
  } finally {
    await s.close();
  }
});

test('expired website verification blocks runtime collection after repository analysis', async () => {
  const { s, u, p, job } = await setup({ runtimeSecurity: true });
  try {
    await s.db.execute({ sql: 'UPDATE projects SET verified_until = 1 WHERE id = ?', args: [p.id] });
    let calls = 0;
    await runRepositoryJob(s, job, {
      reader: { snapshot: async () => snapshot, blob: async () => lock },
      runtimeCollect: async (url) => {
        calls++;
        return { url, status: 200, headers: {}, body: '', bytes: 0, elapsedMs: 1 };
      },
    });
    assert.equal(calls, 0);
    assert.equal((await s.ownedScan(u.id, job.id))?.result?.runtimeSecurity?.status, 'unavailable');
  } finally {
    await s.close();
  }
});

test('cancellation aborts an active OSV request and never publishes final success', async () => {
  const { s, u, job } = await setup({ dependencyAudit: true });
  try {
    let aborted = false;
    await runRepositoryJob(s, job, {
      pollMs: 5,
      reader: { snapshot: async () => snapshot, blob: async () => lock },
      osvTransport: async (_url, options) => {
        setTimeout(() => {
          void s.cancelScan(u.id, job.id);
        }, 10);
        return new Promise((_resolve, reject) =>
          options.signal!.addEventListener(
            'abort',
            () => {
              aborted = true;
              reject(new Error('aborted'));
            },
            { once: true }
          )
        );
      },
    });
    assert.equal(aborted, true);
    assert.equal((await s.ownedScan(u.id, job.id))?.status, 'cancelled');
  } finally {
    await s.close();
  }
});

test('runJob executes exposure probes, crt.sh, and URLhaus checks and populates subdomains, threatIntel, and 5 security axes', async () => {
  const s = await Store.create(':memory:');
  try {
    const u = await s.createUser('urljob@example.com', 'hash');
    const p = await s.createProject(u.id, 'Site', 'https://site.example.com/');
    await s.verifyProject(u.id, p.id);
    const queued = await s.queueScan(u.id, p.id, { mode: 'quick' });
    const job = (await s.startScan(queued.id))!;
    // Simulate a scan record without crawlOptions to verify serverless bounded defaults (25 pages, 90000ms)
    const bareJob = { ...job, crawlOptions: undefined };

    const html =
      '<html><script>fetch("/api/session"); fetch("https://cdn-mal.example.net/payload.js");</script></html>';
    const fakeSecret = '\u0073k_live_FAKEONLYNOTREALCREDENTIAL1234';
    const probedPaths: string[] = [];
    const checkedHosts: string[] = [];

    await runJob(
      s,
      bareJob,
      async (url) => ({
        url,
        status: 200,
        headers: { 'content-type': 'text/html' },
        body: html,
        bytes: html.length,
        elapsedMs: 2,
      }),
      0,
      {
        exposureTransport: async (url) => {
          probedPaths.push(new URL(url).pathname);
          if (url.endsWith('/.env')) {
            return {
              url,
              status: 200,
              headers: { 'content-type': 'text/plain' },
              body: `STRIPE_KEY=${fakeSecret}\n`,
              bytes: 60,
              elapsedMs: 1,
            };
          }
          return {
            url,
            status: 404,
            headers: { 'content-type': 'text/plain' },
            body: 'Not found',
            bytes: 9,
            elapsedMs: 1,
          };
        },
        crtshTransport: async () =>
          JSON.stringify([
            { name_value: 'api.site.example.com\n*.admin.site.example.com', entry_timestamp: '2026-01-10T00:00:00' },
          ]),
        urlhausAuthKey: 'test-urlhaus-key',
        urlhausTransport: async (_url, opts) => {
          checkedHosts.push(opts.body);
          return {
            query_status: 'ok',
            urls_count: 2,
            urlhaus_reference: 'https://urlhaus.abuse.ch/host/cdn-mal.example.net/',
            urls: [{ threat: 'malware_download', tags: ['elf'] }],
          };
        },
        apiHttpTransport: async (url, opts) => ({
          url,
          status: opts?.method === 'HEAD' ? 200 : 204,
          headers: {},
          body: '',
          bytes: 0,
          elapsedMs: 1,
        }),
      }
    );

    const saved = (await s.ownedScan(u.id, bareJob.id))!;
    const r = saved.result!;
    assert.equal(r.crawl?.maxPages, 25);
    assert.equal(r.crawl?.maxDurationMs, 90000);
    assert.deepEqual(probedPaths.sort(), ['/.env', '/.git/HEAD']);
    assert.deepEqual(
      r.subdomains?.map((sub) => sub.hostname),
      ['api.site.example.com', 'admin.site.example.com']
    );
    assert.equal(r.threatIntel?.crtsh?.status, 'completed');
    assert.equal(r.threatIntel?.crtsh?.count, 2);
    assert.equal(r.threatIntel?.urlhaus?.status, 'completed');
    assert.equal(r.threatIntel?.urlhaus?.matches, 1);
    assert.ok(checkedHosts.some((b) => b.includes('cdn-mal.example.net')));
    assert.ok(r.findings.some((f) => f.rule === 'exposure.env-file'));
    assert.ok(r.findings.some((f) => f.rule === 'intel.urlhaus-host'));
    assert.ok(!JSON.stringify(r).includes(fakeSecret));
    assert.deepEqual(
      r.coverage.map((c) => c.id),
      ['web_transport', 'attack_surface', 'secrets', 'code_auth_db', 'dependencies']
    );
  } finally {
    await s.close();
  }
});

test('runJob respects mid-flight cancellation during exposure/intel checks without calling finishScan', async () => {
  const s = await Store.create(':memory:');
  try {
    const u = await s.createUser('cancelurl@example.com', 'hash');
    const p = await s.createProject(u.id, 'Site', 'https://site.example.com/');
    await s.verifyProject(u.id, p.id);
    const queued = await s.queueScan(u.id, p.id, { mode: 'quick', maxPages: 1 });
    const job = (await s.startScan(queued.id))!;

    let crtshCalls = 0;
    let urlhausCalls = 0;

    await runJob(
      s,
      job,
      async (url) => ({
        url,
        status: 200,
        headers: { 'content-type': 'text/html' },
        body: '<html><h1>Hi</h1></html>',
        bytes: 22,
        elapsedMs: 1,
      }),
      0,
      {
        exposureTransport: async (url) => {
          await s.cancelScan(u.id, job.id);
          return { url, status: 404, headers: {}, body: '', bytes: 0, elapsedMs: 1 };
        },
        crtshTransport: async () => {
          crtshCalls++;
          return '[]';
        },
        urlhausAuthKey: 'test-urlhaus-key',
        urlhausTransport: async () => {
          urlhausCalls++;
          return { query_status: 'no_results' };
        },
      }
    );

    const saved = (await s.ownedScan(u.id, job.id))!;
    assert.equal(saved.status, 'cancelled');
    assert.equal(crtshCalls, 0);
    assert.equal(urlhausCalls, 0);
  } finally {
    await s.close();
  }
});

test('demoReport and demoRepositoryReport emit 5 security axes, CWE/OWASP metadata, subdomains, threatIntel, and EPSS without real secrets', async () => {
  const { demoReport, demoRepositoryReport } = await import('../src/lib/demo');
  const urlDemo = demoReport();
  assert.deepEqual(
    urlDemo.coverage.map((c) => c.id),
    ['web_transport', 'attack_surface', 'secrets', 'code_auth_db', 'dependencies']
  );
  assert.equal(urlDemo.crawl?.maxPages, 25);
  assert.equal(urlDemo.crawl?.maxDurationMs, 90000);
  assert.ok((urlDemo.subdomains?.length ?? 0) > 0);
  assert.equal(urlDemo.threatIntel?.crtsh?.status, 'completed');
  assert.ok(urlDemo.findings.every((f) => Boolean(f.cweId && f.owaspCategory)));

  const repoDemo = await demoRepositoryReport();
  assert.deepEqual(
    repoDemo.coverage.map((c) => c.id),
    ['web_transport', 'attack_surface', 'secrets', 'code_auth_db', 'dependencies']
  );
  assert.equal(repoDemo.repository?.maxFiles, 400);
  assert.ok((repoDemo.subdomains?.length ?? 0) > 0);
  assert.equal(repoDemo.threatIntel?.crtsh?.status, 'completed');
  const depFinding = repoDemo.findings.find((f) => f.rule.startsWith('repo.osv.'));
  assert.ok(depFinding);
  assert.equal(typeof depFinding.epssScore, 'number');
  assert.equal(typeof depFinding.epssPercentile, 'number');
  assert.ok(repoDemo.findings.every((f) => Boolean(f.cweId && f.owaspCategory)));
  assert.ok(!JSON.stringify(repoDemo).includes('sk_live_'));
});

test('pollers catch store.isRunning errors cleanly and abort without unhandled rejections', async () => {
  const unhandled: unknown[] = [];
  const onUnhandled = (reason: unknown) => unhandled.push(reason);
  process.on('unhandledRejection', onUnhandled);

  const s1 = await Store.create(':memory:');
  const { s: s2, job: repoJob } = await setup();
  try {
    // 1. runJob fetchBounded poller .catch
    const u1 = await s1.createUser('poll1@example.com', 'hash');
    const p1 = await s1.createProject(u1.id, 'Poll1', 'https://poll1.example.com/');
    await s1.verifyProject(u1.id, p1.id);
    const q1 = await s1.queueScan(u1.id, p1.id, { mode: 'quick' });
    const job1 = (await s1.startScan(q1.id))!;

    let urlFetchStarted = false;
    let urlThrew = false;
    let urlAborted = false;
    const origIsRunning1 = s1.isRunning.bind(s1);
    s1.isRunning = async (id: string) => {
      if (urlFetchStarted && !urlThrew) {
        urlThrew = true;
        throw new Error('simulated transient store failure');
      }
      if (urlThrew) return false;
      return origIsRunning1(id);
    };

    await runJob(
      s1,
      job1,
      async (_url, _origin, signal) => {
        urlFetchStarted = true;
        return new Promise((_resolve, reject) => {
          signal?.addEventListener('abort', () => {
            urlAborted = true;
            reject(signal.reason ?? new Error('aborted'));
          });
        });
      },
      0,
      {
        budgetMs: 4000,
        fetchDiscovery: async (url) => ({
          url,
          status: 404,
          headers: { 'content-type': 'text/plain' },
          body: 'missing',
          bytes: 7,
          elapsedMs: 1,
        }),
        crtshTransport: async () => '[]',
      }
    );
    assert.equal(urlThrew, true);
    assert.equal(urlAborted, true);

    // 2. runRepositoryJob read() poller .catch
    let repoSnapshotStarted = false;
    let repoThrew = false;
    let repoAborted = false;
    const origIsRunning2 = s2.isRunning.bind(s2);
    s2.isRunning = async (id: string) => {
      if (repoSnapshotStarted && !repoThrew) {
        repoThrew = true;
        throw new Error('simulated transient repo store failure');
      }
      if (repoThrew) return false;
      return origIsRunning2(id);
    };

    await runRepositoryJob(s2, repoJob, {
      budgetMs: 4000,
      pollMs: 25,
      reader: {
        snapshot: async (_branch, signal) => {
          repoSnapshotStarted = true;
          return new Promise((_resolve, reject) => {
            signal?.addEventListener('abort', () => {
              repoAborted = true;
              reject(new Error('aborted'));
            });
          });
        },
        blob: async () => '',
      },
    });
    assert.equal(repoThrew, true);
    assert.equal(repoAborted, true);

    // 3. runRuntimeSecurity poller .catch
    const { runRuntimeSecurity } = await import('../src/lib/repository/runtime-security');
    const s3 = await Store.create(':memory:');
    try {
      const u3 = await s3.createUser('rt@example.com', 'hash');
      const p3 = await s3.createProject(u3.id, 'RT', 'https://rt.example.com/');
      await s3.verifyProject(u3.id, p3.id);
      await s3.linkRepository(
        u3.id,
        p3.id,
        { owner: 'acme', name: 'rt', branch: 'main', private: false },
        ''
      );
      const q3 = await s3.queueScan(u3.id, p3.id, { kind: 'repository', runtimeSecurity: true });
      const job3 = (await s3.startScan(q3.id))!;
      let rtLoadStarted = false;
      let rtThrew = false;
      let rtAborted = false;
      const origRt = s3.isRunning.bind(s3);
      s3.isRunning = async (id: string) => {
        if (rtLoadStarted && !rtThrew) {
          rtThrew = true;
          throw new Error('runtime store error');
        }
        if (rtThrew) return false;
        return origRt(id);
      };
      await assert.rejects(
        () =>
          runRuntimeSecurity(s3, job3, undefined, async (_url, _origin, signal) => {
            rtLoadStarted = true;
            return new Promise((_resolve, reject) => {
              signal?.addEventListener('abort', () => {
                rtAborted = true;
                reject(signal.reason ?? new Error('aborted'));
              });
            });
          }),
        /check failed|aborted/
      );
      assert.equal(rtThrew, true);
      assert.equal(rtAborted, true);
    } finally {
      await s3.close();
    }

    // Allow microtasks to settle so any unhandledRejection would surface
    await new Promise((r) => setTimeout(r, 30));
    assert.deepEqual(unhandled, []);
  } finally {
    process.off('unhandledRejection', onUnhandled);
    await s1.close();
    await s2.close();
  }
});
