import test from 'node:test';
import assert from 'node:assert/strict';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { mergeCombinedResults, runCombinedJob } from '../src/lib/combined-job.ts';
import { previousComparable } from '../src/lib/comparison.ts';
import { Store } from '../src/lib/db.ts';
import { I18nProvider } from '../src/lib/i18n/index.ts';
import { SCORE_VERSION, scoreReport } from '../src/lib/scoring.ts';
import NewScanModal from '../src/components/scans/NewScanModal.tsx';
import type { AuditCheck, HttpPage, Scan, ScanResult } from '../src/lib/types.ts';

function check(id: string, category: AuditCheck['category'], rule: string, status: AuditCheck['status'] = 'pass'): AuditCheck {
  return {
    id,
    rule,
    category,
    status,
    weight: 1,
    title: `${category} check`,
    evidence: 'ok',
    url: 'https://example.test/',
    recommendation: 'keep',
  };
}

test('mergeCombinedResults covers all 5 security axes with non-null scores and deduplicates findings', () => {
  const urlResult: ScanResult = {
    findings: [
      {
        id: 'u1',
        rule: 'security.csp',
        category: 'web_transport',
        severity: 'medium',
        confidence: 'high',
        title: 'Missing CSP',
        description: 'No CSP',
        url: 'https://example.test/',
        evidence: 'absent',
        recommendation: 'add csp',
        checks: ['add'],
        fingerprint: 'fp-shared',
      },
    ],
    services: [],
    coverage: [
      { id: 'web_transport', label: 'Web', status: 'partial', detail: 'headers' },
      { id: 'attack_surface', label: 'Surface', status: 'partial', detail: 'paths' },
      { id: 'secrets', label: 'Secrets', status: 'partial', detail: 'bundle' },
      { id: 'code_auth_db', label: 'Code', status: 'not_run', detail: 'repo not run' },
      { id: 'dependencies', label: 'Deps', status: 'not_run', detail: 'repo not run' },
    ],
    pages: [{ url: 'https://example.test/', status: 200, bytes: 100, elapsedMs: 50 } as HttpPage],
    errors: [],
    checks: [
      check('c-web', 'web_transport', 'security.hsts', 'pass'),
      check('c-surf', 'attack_surface', 'security.env', 'pass'),
      check('c-sec', 'secrets', 'secret.bundle', 'pass'),
    ],
    scope: 'https://example.test/',
    engine: 'aegis-link-audit@0.12.0',
    scoreVersion: SCORE_VERSION,
  };

  const repoResult: ScanResult = {
    findings: [
      {
        id: 'r1',
        rule: 'security.csp',
        category: 'web_transport',
        severity: 'high',
        confidence: 'high',
        title: 'Missing CSP (high)',
        description: 'No CSP',
        url: 'https://github.com/o/r',
        evidence: 'absent',
        recommendation: 'add csp',
        checks: ['add'],
        fingerprint: 'fp-shared',
      },
      {
        id: 'r2',
        rule: 'repo.osv.CVE-1',
        category: 'dependencies',
        severity: 'high',
        confidence: 'high',
        title: 'Vuln pkg',
        description: 'desc',
        url: 'https://github.com/o/r',
        evidence: 'pkg@1.0.0',
        recommendation: 'upgrade',
        checks: ['upgrade'],
        fingerprint: 'fp-dep',
      },
    ],
    services: [],
    coverage: [
      { id: 'web_transport', label: 'Web', status: 'not_run', detail: 'url not run' },
      { id: 'attack_surface', label: 'Surface', status: 'partial', detail: 'api refs' },
      { id: 'secrets', label: 'Secrets', status: 'partial', detail: 'source' },
      { id: 'code_auth_db', label: 'Code', status: 'partial', detail: 'ast/sql' },
      { id: 'dependencies', label: 'Deps', status: 'partial', detail: 'osv/epss' },
    ],
    pages: [],
    errors: [],
    checks: [
      check('c-code', 'code_auth_db', 'repo.sql.rls', 'pass'),
      check('c-dep', 'dependencies', 'repo.osv', 'fail'),
    ],
    repository: {
      owner: 'o',
      name: 'r',
      branch: 'main',
      commit: 'abc123',
      discovered: 1,
      eligible: 1,
      analyzed: 1,
      excluded: 0,
      failed: 0,
      pending: 0,
      bytes: 100,
      truncated: false,
      maxFiles: 100,
      maxBytes: 100000,
      files: [],
    },
    scope: 'https://github.com/o/r/tree/abc123',
    engine: 'aegis-repository-security@0.12.0',
    scoreVersion: SCORE_VERSION,
  };

  const merged = mergeCombinedResults(urlResult, repoResult);
  assert.equal(merged.engine, 'kestrel-combined@0.12.0');
  assert.equal(merged.findings.length, 2);
  // Higher severity duplicate wins
  assert.equal(merged.findings.find((f) => f.fingerprint === 'fp-shared')?.severity, 'high');
  assert.equal(merged.coverage.length, 5);
  assert.ok(merged.coverage.every((c) => c.status === 'partial'));
  assert.equal(merged.pages.length, 1);
  assert.equal(merged.repository?.commit, 'abc123');

  const scores = scoreReport(merged);
  assert.ok(scores.categories.every((c) => c.score !== null));
  assert.equal(scores.overall.score, 80); // 4 pass, 1 fail
});

test('Store.queueScan enforces both verified domain and linked repo for combined scans', async () => {
  const store = await Store.create(':memory:');
  try {
    const user = await store.createUser('combo@example.com', 'hash');
    const project = await store.createProject(user.id, 'Combo', 'https://combo.example/');

    // Missing both
    await assert.rejects(
      () => store.queueScan(user.id, project.id, { kind: 'combined' }),
      /GitHub/,
    );

    // Repo linked, domain not verified
    await store.linkRepository(
      user.id,
      project.id,
      { owner: 'o', name: 'r', branch: 'main', private: false },
      '',
    );
    await assert.rejects(
      () => store.queueScan(user.id, project.id, { kind: 'combined' }),
      /ملكية/,
    );

    // Both ready -> succeeds and decodes kind='combined' with crawlOptions + repository
    await store.verifyProject(user.id, project.id);
    const queued = await store.queueScan(user.id, project.id, {
      kind: 'combined',
      mode: 'quick',
      maxPages: 5,
      dependencyAudit: true,
    });
    assert.equal(queued.kind, 'combined');
    assert.equal(queued.repository?.owner, 'o');
    assert.equal(queued.crawlOptions?.maxPages, 5);
    assert.equal(queued.dependencyAudit, true);
  } finally {
    await store.close();
  }
});

test('runCombinedJob runs both URL and Repository legs and merges partial success cleanly', async () => {
  const store = await Store.create(':memory:');
  try {
    const user = await store.createUser('runner@example.com', 'hash');
    const project = await store.createProject(user.id, 'App', 'https://app.example/');
    await store.linkRepository(
      user.id,
      project.id,
      { owner: 'acme', name: 'app', branch: 'main', private: false },
      '',
    );
    await store.verifyProject(user.id, project.id);
    const queued = await store.queueScan(user.id, project.id, {
      kind: 'combined',
      dependencyAudit: false,
    });
    const started = await store.startScan(queued.id);
    assert.ok(started);

    await runCombinedJob(store, started, {
      urlDelayMs: 0,
      urlFetchPage: async (url) => ({
        url,
        status: 200,
        contentType: 'text/html',
        body: '<html><head><title>App</title></head><body>Hi</body></html>',
        headers: {
          'content-type': 'text/html; charset=utf-8',
          'strict-transport-security': 'max-age=31536000',
        },
        cookies: [],
        bytes: 58,
        elapsedMs: 12,
      }),
      urlOptions: {
        budgetMs: 5000,
        fetchDiscovery: async () => ({
          url: 'https://app.example/robots.txt',
          status: 404,
          contentType: 'text/plain',
          body: '',
          headers: {},
          cookies: [],
          bytes: 0,
          elapsedMs: 5,
        }),
        crtshTransport: async () => '[]',
        urlhausAuthKey: '',
      },
      repoOptions: {
        budgetMs: 5000,
        reader: {
          snapshot: async () => ({
            commit: 'deadbeef1234',
            tree: 'tree-sha-1',
            truncated: false,
            excluded: 0,
            files: [{ path: 'src/app.ts', sha: '1', size: 30, url: '', mode: '100644' }],
          }),
          blob: async () => 'export const ok = true;\n',
        },
      },
    });

    const finalScan = await store.ownedScan(user.id, queued.id);
    assert.ok(finalScan);
    assert.equal(finalScan.kind, 'combined');
    assert.equal(finalScan.result?.engine, 'kestrel-combined@0.12.0');
    assert.ok(finalScan.result?.pages.length === 1);
    assert.equal(finalScan.result?.repository?.commit, 'deadbeef1234');
    assert.ok(finalScan.result?.checks?.some((c) => c.category === 'web_transport'));
    assert.ok(finalScan.result?.checks?.some((c) => c.category === 'code_auth_db'));
  } finally {
    await store.close();
  }
});

test('previousComparable isolates combined scans from url and repository scans', () => {
  const base: Scan = {
    id: 's1',
    project_id: 'p1',
    owner_id: 'u1',
    kind: 'url',
    status: 'completed',
    stage: 'done',
    created_at: 100,
    updated_at: 100,
    lease_until: 0,
    error: null,
    is_demo: 0,
    result: { findings: [], services: [], coverage: [], pages: [], errors: [], scope: '', engine: 'x' },
  };
  const comboNew: Scan = {
    ...base,
    id: 's2',
    kind: 'combined',
    created_at: 200,
    repository: { id: 'r1', project_id: 'p1', owner: 'o', name: 'r', branch: 'main', private: false, hasToken: false, updated_at: 1 },
  };
  assert.equal(previousComparable([base, comboNew], comboNew), undefined);

  const comboOld: Scan = { ...comboNew, id: 's0', created_at: 50 };
  assert.equal(previousComparable([base, comboOld, comboNew], comboNew)?.id, 's0');
});

test('NewScanModal renders all 3 scan kind cards including combined URL + Repo', () => {
  const html = renderToStaticMarkup(
    createElement(
      I18nProvider,
      { initialLang: 'ar' },
      createElement(NewScanModal, {
        projects: [
          {
            id: 'p1',
            owner_id: 'u1',
            name: 'Taskora',
            url: 'https://taskora.example/',
            token: 't',
            verified_until: Date.now() + 10000,
            created_at: 1,
          },
        ],
        repositories: [
          {
            id: 'r1',
            project_id: 'p1',
            owner: 'acme',
            name: 'taskora',
            branch: 'main',
            private: false,
            hasToken: false,
            updated_at: 1,
          },
        ],
        apiConfigs: [],
        initialKind: 'combined',
        preview: false,
        busy: '',
        onClose: () => {},
        onGoToRepos: () => {},
        onSubmit: async () => {},
      }),
    ),
  );
  assert.ok(html.includes('فحص شامل (الرابط + المستودع)'));
  assert.ok(html.includes('بدء الفحص الشامل (الرابط + المستودع)'));
});
