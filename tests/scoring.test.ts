import test from 'node:test';
import assert from 'node:assert/strict';
import { categoryInfo, summarizeChecks, scoreReport, SCORE_VERSION } from '../src/lib/scoring.ts';
import type { AuditCheck, Finding, Scan, ScanResult } from '../src/lib/types.ts';
import { markdownReport } from '../src/lib/prompts.ts';

const c = (
  id: string,
  status: AuditCheck['status'],
  weight = 1,
  category: AuditCheck['category'] = 'web_transport',
): AuditCheck => ({
  id,
  rule: id,
  category,
  status,
  weight,
  title: id,
  url: 'https://example.com/',
  evidence: 'observed',
  recommendation: 'fix',
});

test('categoryInfo exposes strictly the 5 security-only axes in canonical order', () => {
  assert.deepEqual(
    categoryInfo.map((item) => item.id),
    ['web_transport', 'attack_surface', 'secrets', 'code_auth_db', 'dependencies'],
  );
  assert.equal(SCORE_VERSION, 'aegis-security-v1');
});

test('score uses performed weighted outcomes, not number of issues or presence of results', () => {
  const s = summarizeChecks([
    c('a', 'pass', 2),
    c('b', 'fail', 1),
    c('c', 'unavailable', 9),
    c('d', 'not_applicable', 20),
  ]);
  assert.equal(s.overall.score, 67);
  assert.equal(s.overall.coverage, 67);
  assert.equal(s.overall.passed, 1);
  assert.equal(s.overall.failed, 1);
  assert.equal(s.overall.unavailable, 1);
  assert.equal(s.overall.notApplicable, 1);
});

test('scoreReport computes weighted pass/fail scores across the 5 security categories and ignores suppressed findings when requested', () => {
  const checks: AuditCheck[] = [
    c('security.https', 'pass', 2, 'web_transport'),
    { ...c('security.csp', 'fail', 2, 'web_transport'), url: 'https://example.com/app' },
    c('exposure.env-file', 'pass', 4, 'attack_surface'),
    c('repo.secret', 'pass', 4, 'secrets'),
    c('repo.eval', 'fail', 2, 'code_auth_db'),
    c('repo.dependencies-cve', 'unavailable', 2, 'dependencies'),
  ];
  const findings: Finding[] = [
    {
      id: 'finding-csp',
      rule: 'security.csp',
      category: 'web_transport',
      severity: 'medium',
      confidence: 'high',
      title: 'Missing CSP',
      description: 'No CSP header',
      url: 'https://example.com/app',
      evidence: 'none',
      recommendation: 'Add CSP',
      checks: [],
      status: 'open',
    },
    {
      id: 'finding-eval',
      rule: 'repo.eval',
      category: 'code_auth_db',
      severity: 'high',
      confidence: 'high',
      title: 'Dynamic eval',
      description: 'eval usage',
      url: 'https://example.com/',
      evidence: 'eval(x)',
      recommendation: 'Remove eval',
      checks: [],
      status: 'suppressed',
      fingerprint: 'a'.repeat(64),
    },
  ];
  const result: ScanResult = {
    scoreVersion: SCORE_VERSION,
    checks,
    findings,
    coverage: [],
    pages: [],
    services: [],
    errors: [],
    scope: 'https://example.com/',
    engine: 'aegis-serverless',
  };

  const rawSummary = scoreReport(result);
  assert.equal(rawSummary.legacy, false);
  assert.equal(rawSummary.version, 'aegis-security-v1');
  assert.equal(rawSummary.overall.score, 71); // 10 / 14 = 71.4%
  assert.equal(rawSummary.overall.coverage, 83); // 5 / 6 = 83.3%
  assert.equal(rawSummary.categories.find((cat) => cat.id === 'web_transport')?.score, 50);
  assert.equal(rawSummary.categories.find((cat) => cat.id === 'attack_surface')?.score, 100);
  assert.equal(rawSummary.categories.find((cat) => cat.id === 'secrets')?.score, 100);
  assert.equal(rawSummary.categories.find((cat) => cat.id === 'code_auth_db')?.score, 0);
  assert.equal(rawSummary.categories.find((cat) => cat.id === 'dependencies')?.score, null);
  assert.equal(rawSummary.categories.find((cat) => cat.id === 'dependencies')?.coverage, 0);

  const filteredSummary = scoreReport(result, { excludeSuppressed: true });
  assert.equal(filteredSummary.overall.score, 83); // 10 / 12 = 83.3%
  assert.equal(filteredSummary.overall.coverage, 80); // 4 / 5 = 80%
  assert.equal(filteredSummary.overall.failed, 1);
  assert.equal(filteredSummary.overall.notApplicable, 1);
  assert.equal(filteredSummary.categories.find((cat) => cat.id === 'code_auth_db')?.score, null);
});

test('unavailable checks lower coverage without lowering score', () => {
  const result: ScanResult = {
    scoreVersion: SCORE_VERSION,
    checks: [
      c('security.https', 'pass', 4, 'web_transport'),
      c('security.csp', 'unavailable', 4, 'web_transport'),
    ],
    findings: [],
    coverage: [],
    pages: [],
    services: [],
    errors: [],
    scope: 'https://example.com/',
    engine: 'aegis-serverless',
  };
  const summary = scoreReport(result);
  assert.equal(summary.overall.score, 100);
  assert.equal(summary.overall.coverage, 50);
});

test('empty, unavailable-only and legacy records never report a perfect score', () => {
  assert.equal(summarizeChecks([]).overall.score, null);
  assert.equal(summarizeChecks([c('a', 'unavailable')]).overall.score, null);
  assert.equal(
    scoreReport({
      findings: [],
      coverage: [],
      pages: [],
      services: [],
      errors: [],
      scope: 'https://example.com',
      engine: 'old',
    }).legacy,
    true,
  );
  assert.equal(
    scoreReport({
      scoreVersion: SCORE_VERSION,
      checks: [],
      findings: [],
      coverage: [],
      pages: [],
      services: [],
      errors: [],
      scope: 'https://example.com',
      engine: 'new',
    }).overall.score,
    null,
  );
});

test('failed and passed pages both contribute to their category score', () => {
  const checks = [
    c('p1', 'pass', 1, 'web_transport'),
    { ...c('p2', 'fail', 1, 'web_transport'), url: 'https://example.com/other' },
  ];
  assert.equal(summarizeChecks(checks).categories.find((cat) => cat.id === 'web_transport')?.score, 50);
});

test('Markdown export contains the same calculated percentages and counts as the dashboard', () => {
  const scan = {
    status: 'completed',
    is_demo: 0,
    result: {
      checks: [c('a', 'pass', 2), c('b', 'fail')],
      scoreVersion: SCORE_VERSION,
      findings: [],
      coverage: [],
      pages: [],
      services: [],
      errors: [],
      scope: 'https://example.com',
      engine: 'test',
    },
  } as unknown as Scan;
  const md = markdownReport(scan);
  assert.ok(md.includes('67%'));
  assert.ok(md.includes('Web & Transport Hardening'));
  assert.ok(md.includes('Weighted pass rate'));
  const mdAr = markdownReport(scan, 'ar');
  assert.ok(mdAr.includes('67%'));
  assert.ok(mdAr.includes('Web & Transport Hardening'));
  assert.ok(mdAr.includes('نجاح الفحوص'));
});

test('pages collected without any check records are an invalid legacy pipeline, not a normal 0/0 report', () => {
  const summary = scoreReport({
    findings: [],
    coverage: [],
    pages: [{ url: 'https://example.com', status: 200, bytes: 1000, elapsedMs: 2358 }],
    services: [],
    errors: [],
    scope: 'https://example.com',
    engine: 'old-worker',
    scoreVersion: SCORE_VERSION,
    checks: [],
  });
  assert.equal(summary.legacy, true);
  assert.equal(summary.overall.score, null);
});

test('suppressing one finding on a shared (rule, url) never hides a sibling open finding from score/status', () => {
  const checks: AuditCheck[] = [
    {
      id: 'repo.secret|https://example.com/app.js',
      rule: 'repo.secret',
      category: 'secrets',
      status: 'fail',
      weight: 4,
      title: 'Exposed secret',
      url: 'https://example.com/app.js',
      evidence: 'secret present',
      recommendation: 'Rotate secret',
    },
    c('security.https', 'pass', 4, 'web_transport'),
  ];
  const findings: Finding[] = [
    {
      id: 'finding-secret-1',
      rule: 'repo.secret',
      category: 'secrets',
      severity: 'high',
      confidence: 'high',
      title: 'Secret A',
      description: 'First secret',
      url: 'https://example.com/app.js',
      evidence: 'sk_live_aaaa...1111',
      recommendation: 'Remove secret',
      checks: [],
      status: 'suppressed',
      fingerprint: 'b'.repeat(64),
    },
    {
      id: 'finding-secret-2',
      rule: 'repo.secret',
      category: 'secrets',
      severity: 'high',
      confidence: 'high',
      title: 'Secret B',
      description: 'Second open secret on same file/url',
      url: 'https://example.com/app.js',
      evidence: 'sk_live_bbbb...2222',
      recommendation: 'Remove secret',
      checks: [],
      status: 'open',
      fingerprint: 'c'.repeat(64),
    },
  ];
  const result: ScanResult = {
    scoreVersion: SCORE_VERSION,
    checks,
    findings,
    coverage: [],
    pages: [],
    services: [],
    errors: [],
    scope: 'https://example.com/',
    engine: 'aegis-serverless',
  };

  const summary = scoreReport(result, { excludeSuppressed: true });
  assert.equal(summary.overall.failed, 1);
  assert.equal(summary.overall.notApplicable, 0);
  assert.equal(summary.overall.score, 50);
  assert.equal(summary.categories.find((cat) => cat.id === 'secrets')?.score, 0);

  // When BOTH sibling findings are suppressed, check becomes not_applicable
  findings[1].status = 'suppressed';
  const allSuppressed = scoreReport(result, { excludeSuppressed: true });
  assert.equal(allSuppressed.overall.failed, 0);
  assert.equal(allSuppressed.overall.notApplicable, 1);
  assert.equal(allSuppressed.overall.score, 100);
});
