import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { previousComparable } from '../src/lib/comparison.ts';
import { SCORE_VERSION } from '../src/lib/scoring.ts';
import { demoReport, demoRepositoryReport } from '../src/lib/demo.ts';
import Modal from '../src/components/modal.tsx';
import type { AuditCheck, Finding, Scan, ScanResult } from '../src/lib/types.ts';

const ROOT = resolve(import.meta.dirname, '..');

test('historical reports compare only with older same-project same-kind reports', () => {
  const scans = [
    { id: 'future', created_at: 300, project_id: 'p', is_demo: 0, result: {}, status: 'completed' },
    { id: 'current', created_at: 200, project_id: 'p', is_demo: 0, result: {}, status: 'completed' },
    { id: 'older', created_at: 100, project_id: 'p', is_demo: 0, result: {}, status: 'completed' },
  ] as Scan[];
  assert.equal(previousComparable(scans, scans[1])?.id, 'older');
  assert.equal(previousComparable(scans, scans[2]), undefined);
});

test('a failed action appears inside the active dialog instead of behind its backdrop', () => {
  const markup = renderToStaticMarkup(
    createElement(Modal, {
      title: 'Verify',
      error: 'Verification failed',
      onClose: () => {},
      children: createElement('p', null, 'Content'),
    }),
  );
  assert.ok(markup.includes('role="alert"'));
  assert.ok(markup.includes('Verification failed'));
  assert.ok(markup.indexOf('Verification failed') > markup.indexOf('role="dialog"'));
});

test('layout.tsx defaults to lang="en", dir="ltr", pre-hydration theme/lang script, and English-primary metadata', () => {
  const layoutSrc = readFileSync(resolve(ROOT, 'src/app/layout.tsx'), 'utf8');
  assert.match(layoutSrc, /<html[^>]*lang="en"/);
  assert.match(layoutSrc, /<html[^>]*dir="ltr"/);
  assert.ok(layoutSrc.includes('aegis-theme'));
  assert.ok(layoutSrc.includes('aegis-lang'));
  assert.ok(!layoutSrc.includes('مساحة جودة مشروعك'));
});

test('workspace.css contains zero references to undefined var(--border) and auth.css uses logical mobile inset', () => {
  const css = readFileSync(resolve(ROOT, 'src/app/workspace.css'), 'utf8');
  assert.equal(css.includes('var(--border)'), false);
  const authCss = readFileSync(resolve(ROOT, 'src/app/auth.css'), 'utf8');
  assert.equal(authCss.includes('left: 16px'), false);
  assert.ok(authCss.includes('inset-inline-end: 16px'));
});

test('obsolete legacy UI widgets are deleted', () => {
  const obsolete = [
    'src/components/crawl-summary.tsx',
    'src/components/deep-tool-status.tsx',
    'src/components/score-dashboard.tsx',
    'src/components/check-ledger.tsx',
    'src/components/security-center.tsx',
    'src/components/security-details.tsx',
    'src/components/security-engines.tsx',
    'src/components/repository-report.tsx',
    'src/components/scan-activity.tsx',
    'src/components/scan-outputs.tsx',
  ];
  for (const rel of obsolete) {
    assert.equal(existsSync(resolve(ROOT, rel)), false, `Expected ${rel} to be deleted`);
  }
});

test('demo page and demo fixtures render clean security-only data without SEO/GEO/UX axes', async () => {
  const demoPageSrc = readFileSync(resolve(ROOT, 'src/app/demo/page.tsx'), 'utf8');
  assert.ok(!/\b(SEO|GEO|UX)\b/.test(demoPageSrc));

  const urlDemo = demoReport();
  const repoDemo = await demoRepositoryReport();
  const expectedAxes = ['web_transport', 'attack_surface', 'secrets', 'code_auth_db', 'dependencies'];
  assert.deepEqual(urlDemo.coverage.map((c) => c.id), expectedAxes);
  assert.deepEqual(repoDemo.coverage.map((c) => c.id), expectedAxes);
  for (const axis of ['seo', 'geo', 'ux', 'accessibility', 'performance']) {
    assert.ok(!urlDemo.coverage.some((c) => (c.id as string) === axis));
    assert.ok(!repoDemo.coverage.some((c) => (c.id as string) === axis));
  }
});

test('SecurityDashboard exposes 5 security axes, suppression state, EPSS/crt.sh/URLhaus intel, and legacy rescan path', async () => {
  const { default: SecurityDashboard } = await import(
    '../src/components/security/SecurityDashboard.tsx'
  );
  const checks: AuditCheck[] = [
    {
      id: 'a',
      rule: 'security.https',
      category: 'web_transport',
      status: 'pass',
      weight: 2,
      title: 'HTTPS Enforced',
      evidence: 'https://example.com',
      url: 'https://example.com',
      recommendation: 'Keep HTTPS enabled',
    },
    {
      id: 'b',
      rule: 'security.csp',
      category: 'web_transport',
      status: 'fail',
      weight: 1,
      title: 'Missing CSP',
      evidence: 'header absent',
      url: 'https://example.com',
      recommendation: 'Add CSP',
    },
  ];
  const findings: Finding[] = [
    {
      id: 'f-1',
      rule: 'repo.osv.CVE-2024-0001',
      category: 'dependencies',
      severity: 'high',
      confidence: 'high',
      title: 'Vulnerable package',
      description: 'Known advisory',
      url: 'https://example.com',
      evidence: 'demo@1.0.0',
      recommendation: 'Upgrade to 1.0.1',
      checks: ['Re-run scan'],
      cweId: 'CWE-1104',
      owaspCategory: 'A06:2021',
      epssScore: 0.42,
      epssPercentile: 0.91,
      status: 'open',
    },
    {
      id: 'f-2',
      rule: 'security.hsts',
      category: 'web_transport',
      severity: 'medium',
      confidence: 'high',
      title: 'Suppressed HSTS note',
      description: 'Test',
      url: 'https://example.com',
      evidence: 'header absent',
      recommendation: 'Add HSTS',
      checks: [],
      status: 'suppressed',
    },
  ];
  const result: ScanResult = {
    checks,
    scoreVersion: SCORE_VERSION,
    findings,
    services: [],
    pages: [{ url: 'https://example.com', status: 200, elapsedMs: 120, bytes: 1024 }],
    coverage: [],
    errors: [],
    engine: 'test-engine',
    scope: 'https://example.com',
    subdomains: [{ hostname: 'api.example.com', source: 'crtsh', firstSeen: '2026-01-01' }],
    threatIntel: {
      crtsh: { status: 'completed', count: 1, checkedAt: 1793970000000 },
      urlhaus: { status: 'completed', checkedHosts: 2, matches: 0, checkedAt: 1793970000000 },
    },
  };
  const scan: Scan = {
    id: 'scan-1',
    project_id: 'proj-1',
    owner_id: 'owner-1',
    status: 'completed',
    stage: 'done',
    created_at: 1793970000000,
    updated_at: 1793970000000,
    lease_until: 0,
    error: null,
    is_demo: 0,
    result,
  };

  const markup = renderToStaticMarkup(
    createElement(SecurityDashboard, {
      scan,
      projectName: 'Example',
      preview: false,
      busy: '',
      onSelectFinding: () => {},
      onToggleSuppress: async () => {},
      onRescan: () => {},
      onExportMarkdown: async () => {},
      onGenerateBundlePrompt: async () => '',
    }),
  );

  assert.ok(markup.includes('67%'));
  assert.ok(markup.includes('Web &amp; Transport Hardening') || markup.includes('Web & Transport'));
  assert.ok(markup.includes('Attack Surface'));
  assert.ok(markup.includes('api.example.com'));
  assert.ok(markup.includes('42.0%'));

  const issuesMarkup = renderToStaticMarkup(
    createElement(SecurityDashboard, {
      scan,
      projectName: 'Example',
      preview: false,
      busy: '',
      initialSubView: 'issues',
      onSelectFinding: () => {},
      onToggleSuppress: async () => {},
      onRescan: () => {},
      onExportMarkdown: async () => {},
      onGenerateBundlePrompt: async () => '',
    }),
  );
  assert.ok(issuesMarkup.includes('Export SARIF'));
  assert.ok(issuesMarkup.includes('Export JSON'));
  assert.ok(issuesMarkup.includes('Suppress'));
  assert.ok(issuesMarkup.includes('Restore'));

  const legacyScan: Scan = {
    ...scan,
    result: { ...result, checks: undefined, scoreVersion: undefined },
  };
  const legacyMarkup = renderToStaticMarkup(
    createElement(SecurityDashboard, {
      scan: legacyScan,
      projectName: 'Example',
      preview: false,
      busy: '',
      onSelectFinding: () => {},
      onToggleSuppress: async () => {},
      onRescan: () => {},
      onExportMarkdown: async () => {},
      onGenerateBundlePrompt: async () => '',
    }),
  );
  assert.ok(legacyMarkup.includes('Re-run'));
  assert.ok(!legacyMarkup.includes('axis-card'));
});

test('ScanProgressView shows actual warnings, offline worker notice, never an invented percentage, and omits completed events as active', async () => {
  const { default: ScanProgressView } = await import(
    '../src/components/scans/ScanProgressView.tsx'
  );
  const scan = {
    id: 'live',
    status: 'running',
    stage: 'Fetching pages',
    updated_at: Date.now(),
    result: {
      pages: [],
      checks: [],
      findings: [],
      events: [
        {
          id: '1',
          at: 1,
          phase: 'analyze',
          status: 'running',
          message: 'start',
          url: 'https://example.com/old-current-marker',
        },
        {
          id: '2',
          at: 2,
          phase: 'analyze',
          status: 'done',
          message: 'done',
        },
        {
          id: '3',
          at: 3,
          phase: 'fetch',
          status: 'warning',
          message: 'HTTP 404: https://example.com/missing',
        },
      ],
    },
  } as unknown as Scan;

  const html = renderToStaticMarkup(
    createElement(ScanProgressView, {
      scan,
      workerOnline: false,
      onResults: () => {},
      onCancel: () => {},
    }),
  );

  assert.ok(html.includes('HTTP 404'));
  assert.ok(html.includes('activity-warning'));
  assert.ok(html.includes('offline'));
  assert.ok(!html.includes('%'));
  const nowSection = html.slice(
    html.indexOf('class="activity-now"'),
    html.indexOf('class="activity-counts"'),
  );
  assert.ok(!nowSection.includes('old-current-marker'));
});

test('ScanProgressView crawl summary exposes remaining URLs, page_limit stop reason, and crawl-limit disclaimer', async () => {
  const { default: ScanProgressView } = await import(
    '../src/components/scans/ScanProgressView.tsx'
  );
  const scan = {
    id: 'crawl-bounded',
    status: 'completed',
    stage: 'Completed',
    updated_at: Date.now(),
    result: {
      pages: [],
      checks: [],
      findings: [],
      collection: { discovered: 40 },
      crawl: {
        mode: 'full',
        maxPages: 7,
        maxDurationMs: 60000,
        remaining: 33,
        failed: 0,
        skipped: 1,
        sitemaps: 2,
        discoveryLimited: false,
        stopReason: 'page_limit',
        skippedSamples: [],
        discoveryWarnings: [],
      },
    },
  } as unknown as Scan;

  const html = renderToStaticMarkup(
    createElement(ScanProgressView, {
      scan,
      workerOnline: true,
      onResults: () => {},
      onCancel: () => {},
    }),
  );
  assert.ok(html.includes('Reached max page limit'));
  assert.ok(html.includes('33'));
  assert.ok(html.includes('does not prove every server route was inspected'));
});

test('SecurityDashboard disables whole-scan Bundle Fix Prompt while scan status is running', async () => {
  const { default: SecurityDashboard } = await import(
    '../src/components/security/SecurityDashboard.tsx'
  );
  const runningScan: Scan = {
    id: 'running-scan',
    project_id: 'proj-1',
    owner_id: 'owner-1',
    status: 'running',
    stage: 'Analyzing',
    created_at: 1793970000000,
    updated_at: 1793970000000,
    lease_until: 0,
    error: null,
    is_demo: 0,
    result: {
      checks: [],
      scoreVersion: SCORE_VERSION,
      findings: [],
      services: [],
      pages: [],
      coverage: [],
      errors: [],
      engine: 'test-engine',
      scope: 'https://example.com',
    },
  };

  const html = renderToStaticMarkup(
    createElement(SecurityDashboard, {
      scan: runningScan,
      projectName: 'Example',
      preview: false,
      busy: '',
      initialSubView: 'issues',
      onSelectFinding: () => {},
      onToggleSuppress: async () => {},
      onRescan: () => {},
      onExportMarkdown: async () => {},
      onGenerateBundlePrompt: async () => '',
    }),
  );
  assert.match(html, /<button[^>]*disabled=""[^>]*>.*?Bundle Fix Prompt/s);
});

test('FindingDetailModal renders CWE, OWASP 2021, attack vector, EPSS, suppress toggle, and AI Explain controls', async () => {
  const { default: FindingDetailModal } = await import(
    '../src/components/security/FindingDetailModal.tsx'
  );
  const finding: Finding = {
    id: 'f-10',
    rule: 'repo.osv.CVE-2024-9999',
    category: 'dependencies',
    severity: 'critical',
    confidence: 'high',
    title: 'Critical Dependency CVE',
    description: 'Remote code execution in dependency',
    url: 'https://github.com/org/repo/blob/abc/package-lock.json',
    file: 'package-lock.json',
    line: 42,
    evidence: 'pkg@1.0.0',
    recommendation: 'Upgrade to 1.2.0',
    checks: ['Verify lockfile version'],
    cweId: 'CWE-1104',
    owaspCategory: 'A06:2021',
    attackVector: 'Exploitable dependency advisory',
    epssScore: 0.785,
    epssPercentile: 0.96,
    status: 'open',
  };

  const html = renderToStaticMarkup(
    createElement(FindingDetailModal, {
      finding,
      scanId: 'scan-1',
      preview: false,
      busy: '',
      onClose: () => {},
      onToggleSuppress: async () => {},
      onCopy: async () => {},
    }),
  );

  assert.ok(html.includes('CWE-1104'));
  assert.ok(html.includes('A06:2021'));
  assert.ok(html.includes('78.5%'));
  assert.ok(html.includes('Suppress'));
  assert.ok(html.includes('AI Explain'));
});

test('workspace terminal scan poller reschedules with bounded backoff when getScan and refresh both fail', async () => {
  const { createScanPoller } = await import('../src/components/workspace.tsx');
  const scheduledDelays: number[] = [];
  const scheduledFns: Array<() => void> = [];
  let getScanCalls = 0;
  let refreshCalls = 0;
  let completedId = '';
  let exhaustedId = '';

  const poller = createScanPoller({
    scanId: 'scan-retry',
    baseIntervalMs: 1000,
    maxTerminalRetries: 3,
    scheduleTimer: (fn, delayMs) => {
      scheduledDelays.push(delayMs);
      scheduledFns.push(fn);
      return scheduledFns.length as unknown as ReturnType<typeof setTimeout>;
    },
    cancelTimer: () => {},
    getScanStatus: async () => ({
      id: 'scan-retry',
      status: 'completed',
      stage: 'Done',
      updated_at: 2000,
      error: null,
      events: [],
    }),
    getScan: async () => {
      getScanCalls++;
      throw new Error('502 Bad Gateway');
    },
    refresh: async () => {
      refreshCalls++;
      return false;
    },
    onEvents: () => {},
    onActivePatch: () => {},
    onComplete: (scan) => {
      completedId = scan.id;
    },
    onTerminalRetryExhausted: (id) => {
      exhaustedId = id;
    },
  });

  // 3 retries -> delays 1000, 2000, 4000; 4th failure exhausts bound and stops scheduling
  await poller.pollOnce();
  assert.equal(getScanCalls, 1);
  assert.equal(refreshCalls, 1);
  assert.deepEqual(scheduledDelays, [1000]);

  await poller.pollOnce();
  await poller.pollOnce();
  assert.deepEqual(scheduledDelays, [1000, 2000, 4000]);
  assert.equal(exhaustedId, '');

  await poller.pollOnce();
  assert.equal(exhaustedId, 'scan-retry');
  assert.equal(completedId, '');
  assert.deepEqual(scheduledDelays, [1000, 2000, 4000]);

  // Verify recovery when getScan succeeds on a retry
  let attempt = 0;
  const recoveryDelays: number[] = [];
  const recoveryPoller = createScanPoller({
    scanId: 'scan-recover',
    baseIntervalMs: 1000,
    maxTerminalRetries: 3,
    scheduleTimer: (_fn, delayMs) => {
      recoveryDelays.push(delayMs);
      return recoveryDelays.length as unknown as ReturnType<typeof setTimeout>;
    },
    cancelTimer: () => {},
    getScanStatus: async () => ({
      id: 'scan-recover',
      status: 'completed',
      stage: 'Done',
      updated_at: 2000,
      error: null,
      events: [],
    }),
    getScan: async () => {
      attempt++;
      if (attempt === 1) throw new Error('temporary error');
      return {
        scan: {
          id: 'scan-recover',
          project_id: 'p1',
          owner_id: 'u1',
          status: 'completed',
          stage: 'Done',
          created_at: 1,
          updated_at: 2,
          lease_until: 0,
          error: null,
          is_demo: 0,
          result: null,
        },
      };
    },
    refresh: async () => false,
    onEvents: () => {},
    onActivePatch: () => {},
    onComplete: (scan) => {
      completedId = scan.id;
    },
  });

  await recoveryPoller.pollOnce();
  assert.deepEqual(recoveryDelays, [1000]);
  await recoveryPoller.pollOnce();
  assert.equal(completedId, 'scan-recover');
  assert.deepEqual(recoveryDelays, [1000]);
});
