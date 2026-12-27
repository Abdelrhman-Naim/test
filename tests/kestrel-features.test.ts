import test from 'node:test';
import assert from 'node:assert/strict';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { Store } from '../src/lib/db.ts';
import {
  createSharedReport,
  createWebhook,
  getWebhookWithUrl,
  lookupBadgeScoreByToken,
  resolveSharedReportByToken,
  revokeSharedReport,
  upsertProjectBadge,
  upsertProjectSchedule,
  listDueSchedules,
} from '../src/lib/db-extensions.ts';
import { parseOpenApiJson, OPENAPI_MAX_BYTES } from '../src/lib/openapi-import.ts';
import { buildTargetedPrompt } from '../src/lib/prompts.ts';
import { diffScans } from '../src/lib/scan-diff.ts';
import { SCORE_VERSION } from '../src/lib/scoring.ts';
import {
  formatWebhookBody,
  shouldTriggerWebhook,
  validateWebhookUrl,
} from '../src/lib/webhooks.ts';
import { activeAiStatus } from '../src/app/api/_shared.ts';
import KestrelSelect from '../src/components/shared/KestrelSelect.tsx';
import TrendSparkline from '../src/components/shared/TrendSparkline.tsx';
import ScanDiffCard from '../src/components/security/ScanDiffCard.tsx';
import type { Finding, Scan, ScanResult } from '../src/lib/types.ts';

function makeFinding(overrides: Partial<Finding> = {}): Finding {
  return {
    id: overrides.id ?? 'f1',
    rule: overrides.rule ?? 'security.csp',
    category: overrides.category ?? 'web_transport',
    severity: overrides.severity ?? 'high',
    confidence: 'high',
    title: overrides.title ?? 'Missing CSP',
    description: 'CSP header missing',
    url: overrides.url ?? 'https://example.com/',
    evidence: overrides.evidence ?? 'header absent',
    recommendation: 'Add CSP header',
    checks: ['Verify CSP header'],
    fingerprint: overrides.fingerprint,
    file: overrides.file,
    line: overrides.line,
    status: overrides.status ?? 'open',
  };
}

function makeScan(id: string, findings: Finding[], pass = 1, fail = 1): Scan {
  const result: ScanResult = {
    findings,
    services: [],
    coverage: [],
    pages: [],
    errors: [],
    scope: 'https://example.com/',
    engine: 'kestrel-test',
    scoreVersion: SCORE_VERSION,
    checks: [
      ...Array.from({ length: pass }, (_, i) => ({
        id: `p${i}`,
        rule: `rule.p${i}`,
        category: 'web_transport' as const,
        status: 'pass' as const,
        weight: 1,
        title: `Pass ${i}`,
        evidence: 'ok',
        url: 'https://example.com/',
        recommendation: '',
      })),
      ...Array.from({ length: fail }, (_, i) => ({
        id: `f${i}`,
        rule: `rule.f${i}`,
        category: 'web_transport' as const,
        status: 'fail' as const,
        weight: 1,
        title: `Fail ${i}`,
        evidence: 'bad',
        url: 'https://example.com/',
        recommendation: 'fix',
      })),
    ],
  };
  return {
    id,
    project_id: 'proj-1',
    owner_id: 'user-1',
    kind: 'url',
    status: 'completed',
    stage: 'done',
    created_at: 1000,
    updated_at: 1000,
    lease_until: 0,
    error: null,
    is_demo: 0,
    result,
  };
}

test('diffScans computes new, fixed, persisting findings and ignores suppressed rows', () => {
  const shared = makeFinding({ id: 'a', fingerprint: 'fp-shared' });
  const fixed = makeFinding({ id: 'b', fingerprint: 'fp-fixed', title: 'Old issue' });
  const introduced = makeFinding({ id: 'c', fingerprint: 'fp-new', title: 'New XSS' });
  const suppressed = makeFinding({ id: 'd', fingerprint: 'fp-sup', status: 'suppressed' });

  const prev = makeScan('s1', [shared, fixed], 3, 1);
  const curr = makeScan('s2', [shared, introduced, suppressed], 2, 2);

  const diff = diffScans(curr, prev);
  assert.equal(diff.scoreDelta, -25);
  assert.deepEqual(diff.newFindings.map((f) => f.id), ['c']);
  assert.deepEqual(diff.fixedFindings.map((f) => f.id), ['b']);
  assert.deepEqual(diff.persistingFindings.map((f) => f.id), ['a']);
});

test('diffScans matches duplicate rules without fingerprints deterministically', () => {
  const f1 = makeFinding({ id: '1', rule: 'r', file: 'a.ts', line: 10, title: 'T' });
  const f2 = makeFinding({ id: '2', rule: 'r', file: 'a.ts', line: 10, title: 'T' });
  const diff = diffScans(makeScan('s2', [f1, f2]), makeScan('s1', [f1]));
  assert.equal(diff.persistingFindings.length, 1);
  assert.equal(diff.newFindings.length, 1);
  assert.equal(diff.fixedFindings.length, 0);
});

test('buildTargetedPrompt supports all 5 targets, groupByFile, redaction, and untrusted notice', () => {
  const secretToken = 'ghp_1234567890abcdefghijklmnopqrstuvwx';
  const findings = [
    makeFinding({ id: '1', file: 'src/a.ts', line: 4, evidence: `token=${secretToken}` }),
    makeFinding({ id: '2', file: 'src/a.ts', line: 12, severity: 'critical', title: 'SQLi' }),
  ];

  for (const target of ['generic', 'cursor', 'claude-code', 'codex', 'copilot'] as const) {
    const out = buildTargetedPrompt(findings, { target, lang: 'en', groupByFile: true });
    assert.ok(out.includes('SECURITY NOTICE'));
    assert.ok(out.includes('### src/a.ts'));
    assert.ok(!out.includes(secretToken), `Secret leaked for target ${target}`);
  }
});

test('parseOpenApiJson accepts valid OpenAPI 3.0, skips write ops, and enforces 1 MiB limit', () => {
  const doc = JSON.stringify({
    openapi: '3.0.3',
    info: { title: 'Demo API', version: '1.0' },
    paths: {
      '/api/me': { get: { summary: 'Get me', security: [{ bearer: [] }] } },
      '/api/health': { head: { summary: 'Health' } },
      '/api/delete-all': { delete: { summary: 'Danger' }, post: { summary: 'Write' } },
    },
  });
  const parsed = parseOpenApiJson(doc);
  assert.equal(parsed.endpoints.length, 2);
  assert.equal(parsed.skippedUnsafeCount, 2);
  assert.equal(parsed.endpoints[0].requiresAuth, true);
  assert.equal(parsed.endpoints[1].requiresAuth, false);

  const oversized = ' '.repeat(OPENAPI_MAX_BYTES + 10);
  assert.throws(() => parseOpenApiJson(oversized), /1 MiB/);
  assert.throws(() => parseOpenApiJson('not-json'), /Invalid JSON/);
});

test('webhook validation enforces allowlists and HTTPS and formats redacted alerts', async () => {
  await assert.rejects(
    () => validateWebhookUrl('discord', 'http://discord.com/api/webhooks/1/2'),
    /HTTPS/,
  );
  await assert.rejects(
    () => validateWebhookUrl('discord', 'https://evil.example/webhook'),
    /not allowed/,
  );
  await assert.rejects(
    () => validateWebhookUrl('slack', 'https://evil.example/hook'),
    /not allowed/,
  );
  const okUrl = await validateWebhookUrl('discord', 'https://discord.com/api/webhooks/1/abc');
  assert.equal(okUrl.hostname, 'discord.com');

  const payload = {
    projectName: 'App',
    scanId: 's1',
    score: 70,
    scoreDelta: -10,
    criticalCount: 0,
    highCount: 1,
    mediumCount: 2,
  };
  assert.equal(shouldTriggerWebhook('critical', false, payload), false);
  assert.equal(shouldTriggerWebhook('high', true, payload), true);
  assert.equal(shouldTriggerWebhook('high', true, { ...payload, scoreDelta: 5 }), false);

  const body = formatWebhookBody('discord', payload);
  assert.ok(String(body.content).includes('Score: 70% (-10%)'));
});

test('activeAiStatus returns boolean-only configured map without leaking env keys', () => {
  const status = activeAiStatus();
  assert.equal(typeof status.configured.gemini, 'boolean');
  assert.equal(typeof status.configured.groq, 'boolean');
  assert.equal(typeof status.configured.ollama, 'boolean');
  assert.equal(typeof status.configured.urlhaus, 'boolean');
  assert.ok(!JSON.stringify(status).includes('AIza'));
});

test('DB extensions: badges, schedules, encrypted webhooks, and revocable/expiring share links', async () => {
  const store = await Store.create(':memory:');
  try {
    const user = await store.createUser('owner@example.com', 'hash');
    const project = await store.createProject(user.id, 'Bench', 'https://bench.example/');

    // Badge
    const badge = await upsertProjectBadge(store, user.id, project.id, { enabled: true });
    const badgeRes = await lookupBadgeScoreByToken(store, badge.token);
    assert.deepEqual(badgeRes, { found: true, score: null });
    await upsertProjectBadge(store, user.id, project.id, { enabled: false });
    assert.deepEqual(await lookupBadgeScoreByToken(store, badge.token), { found: false });

    // Schedule
    const sched = await upsertProjectSchedule(store, user.id, project.id, {
      kind: 'url',
      cadence: 'daily',
      enabled: true,
    });
    const due = await listDueSchedules(store, sched.next_run_at + 1000, 3);
    assert.equal(due.length, 1);

    // Encrypted webhook
    const hook = await createWebhook(store, user.id, {
      provider: 'discord',
      url: 'https://discord.com/api/webhooks/99/secret-hook',
      minSeverity: 'high',
      onRegressionOnly: false,
    });
    const fetched = await getWebhookWithUrl(store, user.id, hook.id);
    assert.equal(fetched?.url, 'https://discord.com/api/webhooks/99/secret-hook');

    // Shareable report
    await store.verifyProject(user.id, project.id);
    const scan = await store.queueScan(user.id, project.id, { kind: 'url' });
    const { token, share } = await createSharedReport(store, user.id, scan.id, {
      expiresInHours: 1,
      includeEvidence: false,
    });
    const resolved = await resolveSharedReportByToken(store, token);
    assert.equal(resolved?.includeEvidence, false);
    assert.equal(resolved?.scan.id, scan.id);
    // Expired
    assert.equal(await resolveSharedReportByToken(store, token, share.expires_at + 1000), null);
    // Revoked
    await revokeSharedReport(store, user.id, scan.id, share.id);
    assert.equal(await resolveSharedReportByToken(store, token), null);
  } finally {
    await store.close();
  }
});

test('TrendSparkline and ScanDiffCard render cleanly via SSR', () => {
  const spark = renderToStaticMarkup(
    createElement(TrendSparkline, {
      label: 'Demo',
      points: [
        { scanId: '1', at: 1, score: 65 },
        { scanId: '2', at: 2, score: 85 },
      ],
    }),
  );
  assert.ok(spark.includes('85%'));
  assert.ok(spark.includes('+20'));

  const diffHtml = renderToStaticMarkup(
    createElement(ScanDiffCard, {
      current: makeScan('s2', [makeFinding({ id: 'new', fingerprint: 'new' })], 3, 1),
      previous: makeScan('s1', [], 2, 2),
      lang: 'en',
    }),
  );
  assert.ok(diffHtml.includes('Scan Regression Diff'));
  assert.ok(diffHtml.includes('+25%'));

  const selectHtml = renderToStaticMarkup(
    createElement(KestrelSelect, {
      ariaLabel: 'Project filter',
      value: 'all',
      onChange: () => {},
      options: [
        { value: 'all', label: 'All projects' },
        { value: 'p1', label: 'Taskora' },
      ],
    }),
  );
  assert.ok(selectHtml.includes('aria-haspopup="listbox"'));
  assert.ok(selectHtml.includes('All projects'));
  assert.ok(selectHtml.includes('k-select-trigger'));
});
