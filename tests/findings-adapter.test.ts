import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Store } from '../src/lib/db';
import { runJob } from '../src/lib/jobs';
import { normalizeLegacyResult } from '../src/lib/findings-adapter';
import type { Finding, ScanResult } from '../src/lib/types';

const rawFinding = (rule = 'repo.secret'): Finding => ({
  id: 'legacy-id',
  rule,
  category: 'secrets',
  severity: 'high',
  confidence: 'medium',
  title: 'Observed issue',
  description: 'Review source',
  url: 'https://example.com',
  file: 'src/config.ts',
  line: 2,
  evidence: 'FAKE \u0073k_live_1234567890abcdef',
  recommendation: 'Rotate credential',
  checks: [],
});

const result = (): ScanResult => ({
  findings: [rawFinding()],
  services: [],
  coverage: [],
  pages: [],
  errors: [],
  scope: 'fixture',
  engine: 'aegis-repository-security@0.12.0',
});

test('legacy compatibility adapter preserves rule/category/severity and redacts before persistence', () => {
  const r = normalizeLegacyResult(result());
  assert.equal(r.findings[0].rule, 'repo.secret');
  assert.equal(r.findings[0].category, 'secrets');
  assert.equal(r.findings[0].severity, 'high');
  assert.equal(r.findings[0].confidence, 'medium');
  assert.equal(r.normalizedFindings?.[0].rule, 'repo.secret');
  assert.ok(r.normalizedFindings![0].confidence >= 0 && r.normalizedFindings![0].confidence <= 1);
  assert.equal(JSON.stringify(r).includes('\u0073k_live_1234567890abcdef'), false);
});

test('unavailable dependency tool is visible as incomplete alongside valid custom findings', () => {
  const r = result();
  r.dependencyAudit = {
    status: 'unavailable',
    total: 1,
    queried: 0,
    checkedAt: 0,
    advisories: [],
    packages: [],
    errors: ['OSV connection unavailable'],
  };
  assert.equal(normalizeLegacyResult(r).findingNormalization?.toolStatus.osv, 'incomplete');
});

test('URL worker persists canonical normalized findings at progress and completion', async () => {
  const s = await Store.create(':memory:');
  try {
    const u = await s.createUser('normalizer@example.com', 'hash');
    const p = await s.createProject(u.id, 'Normalizer', 'https://example.com');
    await s.verifyProject(u.id, p.id);
    const queued = await s.queueScan(u.id, p.id, { mode: 'quick' });
    const job = (await s.startScan(queued.id))!;
    const snapshots: ScanResult[] = [];
    const publish = s.progress.bind(s);
    s.progress = async (id: string, stage: string, value: ScanResult) => {
      snapshots.push(structuredClone(value));
      await publish(id, stage, value);
    };

    await runJob(
      s,
      job,
      async (url) => ({
        url,
        status: 200,
        headers: { 'content-type': 'text/html' },
        body: '<html><body><h1>Test</h1></body></html>',
        elapsedMs: 1,
        bytes: 60,
      }),
      10,
      { crtshTransport: async () => '[]' }
    );
    const saved = (await s.ownedScan(u.id, job.id))!.result!;
    assert.ok(snapshots.length > 0);
    assert.ok(
      snapshots.every((r) => Array.isArray(r.normalizedFindings) && r.findingNormalization?.version === 1)
    );
    assert.ok(snapshots.some((r) => r.normalizedFindings!.length > 0));
    assert.ok(saved.normalizedFindings?.length);
    assert.equal(saved.findingNormalization?.version, 1);
    assert.ok(
      saved.findings.every((f) =>
        saved.normalizedFindings!.some((n) => n.rule === f.rule && n.severity === f.severity)
      )
    );
  } finally {
    await s.close();
  }
});

test('different authorized API matrix identities on one URL are not deduplicated', () => {
  const r = result();
  r.findings = ['api-A-B', 'api-A-anon'].map((id) => ({
    ...rawFinding('security.api-auth'),
    id,
    file: undefined,
    line: undefined,
    title: id,
    evidence: 'Same resource exposure',
  }));
  const normalized = normalizeLegacyResult(r);
  assert.equal(normalized.findings.length, 2);
  assert.equal(normalized.normalizedFindings!.length, 2);
  assert.notEqual(
    normalized.normalizedFindings![0].fingerprint,
    normalized.normalizedFindings![1].fingerprint
  );
});

test('runtime and API collection failures cannot report the custom tool as ok', () => {
  for (const extra of [
    { runtimeSecurity: { status: 'unavailable' as const, detail: 'HTTP timeout' } },
    { apiHttp: { status: 'partial' } },
    { checks: [{ status: 'unavailable', unavailableReason: 'collection_error' }] },
  ]) {
    const r = Object.assign(result(), extra) as ScanResult;
    assert.equal(normalizeLegacyResult(r).findingNormalization?.toolStatus.custom, 'incomplete');
  }
});

test('outer worker failure has canonical empty findings and explicit incomplete status', async () => {
  const module = await import('../src/lib/findings-adapter');
  assert.equal(typeof module.failedWorkerResult, 'function');
  const failed = module.failedWorkerResult('unchanged-score-version');
  assert.deepEqual(failed.normalizedFindings, []);
  assert.equal(failed.findingNormalization?.toolStatus.custom, 'incomplete');
  assert.equal(failed.scoreVersion, 'unchanged-score-version');
});

test('normalizer preserves CWE, OWASP, attackVector, EPSS, fingerprint, and status on findings and secretTools', () => {
  const r: ScanResult = {
    findings: [
      {
        id: 'dep-1',
        rule: 'repo.osv.lodash@4.17.20',
        category: 'dependencies',
        severity: 'high',
        confidence: 'high',
        title: 'CVE-2021-23337 — lodash@4.17.20',
        description: 'Prototype pollution',
        url: 'https://github.com/acme/app/blob/abc/package-lock.json',
        file: 'package-lock.json',
        line: 10,
        evidence: 'lodash@4.17.20 (npm) | GHSA-35jh-r3h4-6jhm | CVE-2021-23337',
        recommendation: 'Upgrade lodash',
        checks: ['Re-run OSV'],
        cweId: 'CWE-1104',
        owaspCategory: 'A06:2021',
        attackVector: 'Exploits known CVE in shipped dependency.',
        epssScore: 0.71,
        epssPercentile: 0.95,
        status: 'open',
      },
    ],
    secretTools: [
      {
        tool: 'bundle',
        state: 'ok',
        findings: [
          {
            rule: 'secret.bundle',
            category: 'secret',
            severity: 'high',
            location: 'dist/app.js:3',
            evidence: 'Credential fingerprint: sk_l********1234',
            fix: 'Remove secret from bundle',
          },
        ],
      },
    ],
    services: [],
    coverage: [],
    pages: [],
    errors: [],
    scope: 'https://github.com/acme/app',
    engine: 'aegis-repository-security@0.12.0',
  };

  const normalized = normalizeLegacyResult(r);
  assert.equal(normalized.findings.length, 2);

  const dep = normalized.findings.find((f) => f.rule === 'repo.osv.lodash@4.17.20')!;
  assert.equal(dep.cweId, 'CWE-1104');
  assert.equal(dep.owaspCategory, 'A06:2021');
  assert.equal(dep.attackVector, 'Exploits known CVE in shipped dependency.');
  assert.equal(dep.epssScore, 0.71);
  assert.equal(dep.epssPercentile, 0.95);
  assert.equal(dep.status, 'open');
  assert.match(dep.fingerprint ?? '', /^[a-f0-9]{64}$/);

  const bundleSecret = normalized.findings.find((f) => f.rule === 'secret.bundle')!;
  assert.equal(bundleSecret.category, 'secrets');
  assert.ok(bundleSecret.cweId);
  assert.ok(bundleSecret.owaspCategory);
  assert.ok(bundleSecret.attackVector);
  assert.equal(bundleSecret.status, 'open');
  assert.match(bundleSecret.fingerprint ?? '', /^[a-f0-9]{64}$/);
});
