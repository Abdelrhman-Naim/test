import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { Store } from '../src/lib/db';
import { runRepositoryJob } from '../src/lib/repository/job';

async function setup(options: { verifyProject?: boolean; dependencyAudit?: boolean } = {}) {
  const s = await Store.create(':memory:');
  const u = await s.createUser('a@example.com', 'hash');
  const p = await s.createProject(u.id, 'Repo', 'https://example.com/');
  if (options.verifyProject) {
    await s.verifyProject(u.id, p.id);
  }
  await s.linkRepository(
    u.id,
    p.id,
    { owner: 'acme', name: 'course', branch: 'main', private: false },
    ''
  );
  const queued = await s.queueScan(u.id, p.id, {
    kind: 'repository',
    dependencyAudit: options.dependencyAudit,
  });
  const job = (await s.startScan(queued.id))!;
  return { s, u, p, job };
}

const code = 'const a=1;\neval(input);';
const sha = createHash('sha1')
  .update('blob ' + Buffer.byteLength(code) + '\0' + code)
  .digest('hex');
const snapshot = {
  commit: 'a'.repeat(40),
  tree: 'b'.repeat(40),
  truncated: false,
  excluded: 1,
  files: [
    { path: 'src/a.ts', sha, size: code.length, mode: '100644' },
    { path: 'node_modules/a.js', sha, size: 1, mode: '100644' },
  ],
};

test('deep worker persists real file findings, immutable source links, coverage and unavailable runtime checks', async () => {
  const { s, u, job } = await setup();
  try {
    await runRepositoryJob(s, job, {
      reader: { snapshot: async () => snapshot, blob: async () => code },
    });
    const scan = (await s.ownedScan(u.id, job.id))!;
    assert.equal(scan.status, 'completed');
    assert.equal(scan.result?.repository?.analyzed, 1);
    assert.equal(scan.result?.repository?.excluded, 2);
    assert.equal(scan.result?.repository?.commit, snapshot.commit);
    assert.equal(scan.result?.repository?.maxFiles, 400);
    assert.deepEqual(
      scan.result?.coverage.map((c) => c.id),
      ['web_transport', 'attack_surface', 'secrets', 'code_auth_db', 'dependencies']
    );
    assert.ok(scan.result?.findings.some((f) => f.file === 'src/a.ts' && f.line === 2));
    assert.ok(!JSON.stringify(scan.result).includes(code));
    assert.ok(
      scan.result?.checks?.some((c) => c.rule === 'repo.runtime' && c.status === 'unavailable')
    );
  } finally {
    await s.close();
  }
});

test('truncated discovery and file limits remain partial with pending count', async () => {
  const { s, u, job } = await setup();
  try {
    await runRepositoryJob(s, job, {
      maxFiles: 1,
      reader: {
        snapshot: async () => ({
          ...snapshot,
          truncated: true,
          files: [snapshot.files[0], { ...snapshot.files[0], path: 'src/b.ts' }],
        }),
        blob: async () => code,
      },
    });
    const scan = (await s.ownedScan(u.id, job.id))!;
    assert.equal(scan.status, 'partial');
    assert.equal(scan.result?.repository?.pending, 1);
    assert.equal(scan.result?.repository?.truncated, true);
  } finally {
    await s.close();
  }
});

test('cancellation aborts in-flight repository reads without publishing completion', async () => {
  const { s, u, job } = await setup();
  try {
    let signal: AbortSignal | undefined;
    await runRepositoryJob(s, job, {
      pollMs: 5,
      reader: {
        snapshot: async (_branch, sig) => {
          signal = sig;
          setTimeout(() => {
            void s.cancelScan(u.id, job.id);
          }, 10);
          return new Promise((_resolve, reject) =>
            sig!.addEventListener('abort', () => reject(new Error('aborted')), { once: true })
          );
        },
        blob: async () => code,
      },
    });
    assert.equal(signal?.aborted, true);
    assert.equal((await s.ownedScan(u.id, job.id))?.status, 'cancelled');
  } finally {
    await s.close();
  }
});

test('repository request timeout ends failed rather than leaving a running scan', async () => {
  const { s, u, job } = await setup();
  try {
    await runRepositoryJob(s, job, {
      requestMs: 10,
      reader: {
        snapshot: async () => new Promise(() => {}),
        blob: async () => code,
      },
    });
    assert.equal((await s.ownedScan(u.id, job.id))?.status, 'failed');
  } finally {
    await s.close();
  }
});

test('oversized eligible files are excluded without blocking later valid sources', async () => {
  const { s, u, job } = await setup();
  try {
    let readCount = 0;
    await runRepositoryJob(s, job, {
      reader: {
        snapshot: async () => ({
          ...snapshot,
          files: [
            { ...snapshot.files[0], path: 'package-lock.json', size: 25 * 1024 * 1024 },
            snapshot.files[0],
          ],
        }),
        blob: async () => {
          readCount++;
          return code;
        },
      },
    });
    const r = (await s.ownedScan(u.id, job.id))!.result!;
    assert.equal(readCount, 1);
    assert.equal(r.repository?.analyzed, 1);
    assert.equal(r.repository?.pending, 0);
    assert.ok(
      r.repository?.files.some((f) => f.file === 'package-lock.json' && f.status === 'excluded')
    );
  } finally {
    await s.close();
  }
});

test('unsupported text is excluded and collection continues to valid source', async () => {
  const { UnsupportedRepositoryFile } = await import('../src/lib/repository/github');
  const { s, u, job } = await setup();
  try {
    await runRepositoryJob(s, job, {
      reader: {
        snapshot: async () => ({
          ...snapshot,
          files: [{ ...snapshot.files[0], path: 'binary.key' }, snapshot.files[0]],
        }),
        blob: async (f) => {
          if (f.path === 'binary.key') throw new UnsupportedRepositoryFile();
          return code;
        },
      },
    });
    const r = (await s.ownedScan(u.id, job.id))!.result!;
    assert.equal(r.repository?.analyzed, 1);
    assert.equal(r.repository?.pending, 0);
    assert.ok(r.repository?.files.some((f) => f.file === 'binary.key' && f.status === 'excluded'));
    assert.ok(!r.errors.some((e) => e.includes('التوكن')));
  } finally {
    await s.close();
  }
});

test('repository job caps maxFiles at 600, parses PyPI/Go manifests, and enriches CVEs with EPSS', async () => {
  const { s, u, job } = await setup({ dependencyAudit: true });
  try {
    const reqTxt = 'requests==2.31.0\n';
    const goMod = 'module example.com/app\n\ngo 1.22\n\nrequire github.com/gin-gonic/gin v1.9.0\n';
    let epssCalls = 0;
    await runRepositoryJob(s, job, {
      maxFiles: 5000,
      reader: {
        snapshot: async () => ({
          commit: 'a'.repeat(40),
          tree: 'b'.repeat(40),
          truncated: false,
          excluded: 0,
          files: [
            { path: 'requirements.txt', sha, size: reqTxt.length, mode: '100644' },
            { path: 'go.mod', sha, size: goMod.length, mode: '100644' },
            { path: 'src/a.ts', sha, size: code.length, mode: '100644' },
          ],
        }),
        blob: async (f) =>
          f.path === 'requirements.txt' ? reqTxt : f.path === 'go.mod' ? goMod : code,
      },
      osvTransport: async (url) =>
        url.endsWith('querybatch')
          ? { results: [{ vulns: [{ id: 'GHSA-pypi-0001-0001' }] }, { vulns: [] }] }
          : {
              id: 'GHSA-pypi-0001-0001',
              aliases: ['CVE-2024-9999'],
              database_specific: { severity: 'HIGH' },
              summary: 'PyPI advisory',
              affected: [{ package: { name: 'requests', ecosystem: 'PyPI' }, ranges: [] }],
            },
      epssTransport: async (url) => {
        epssCalls++;
        assert.ok(url.includes('CVE-2024-9999'));
        return {
          data: [{ cve: 'CVE-2024-9999', epss: '0.65432', percentile: '0.94123' }],
        };
      },
    });
    const scan = (await s.ownedScan(u.id, job.id))!;
    const r = scan.result!;
    assert.equal(r.repository?.maxFiles, 600);
    assert.equal(r.dependencyAudit?.queried, 2);
    assert.equal(epssCalls, 1);
    const adv = r.dependencyAudit?.advisories[0];
    assert.equal(adv?.epssScore, 0.65432);
    assert.equal(adv?.epssPercentile, 0.94123);
    const depFinding = r.findings.find((f) => f.rule.startsWith('repo.osv.'));
    assert.ok(depFinding);
    assert.equal(depFinding.epssScore, 0.65432);
    assert.equal(depFinding.epssPercentile, 0.94123);
    assert.ok(depFinding.cweId);
    assert.ok(depFinding.owaspCategory);
  } finally {
    await s.close();
  }
});

test('repository job passes allowedOrigins strictly for verified project/apiConfig origins', async () => {
  const { s, u, job } = await setup({ verifyProject: true });
  try {
    const apiCode = "fetch('/api/me'); fetch('https://thirdparty.example.com/v1');";
    const probed: string[] = [];
    await runRepositoryJob(s, job, {
      reader: {
        snapshot: async () => ({
          commit: 'a'.repeat(40),
          tree: 'b'.repeat(40),
          truncated: false,
          excluded: 0,
          files: [{ path: 'src/api.ts', sha, size: apiCode.length, mode: '100644' }],
        }),
        blob: async () => apiCode,
      },
      apiHttpTransport: async (url, opts) => {
        probed.push(`${opts?.method}:${url}`);
        return { url, status: opts?.method === 'HEAD' ? 200 : 204, headers: {}, body: '', bytes: 0, elapsedMs: 1 };
      },
    });
    const r = (await s.ownedScan(u.id, job.id))!.result!;
    assert.equal(probed.length, 2);
    assert.ok(probed.every((entry) => entry.includes('https://example.com/')));
    assert.ok(!probed.some((entry) => entry.includes('thirdparty.example.com')));
    assert.equal(
      r.services.find((svc) => svc.origin === 'https://thirdparty.example.com')?.status,
      'observed_reference'
    );
    assert.equal(r.apiHttp?.excluded, 1);
  } finally {
    await s.close();
  }
});
