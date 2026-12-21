import test from 'node:test';
import assert from 'node:assert/strict';
import { Store } from '../src/lib/db.ts';
import { hashPassword, verifyPassword } from '../src/lib/auth.ts';
import { normalizeLegacyResult } from '../src/lib/findings-adapter.ts';
import { redactText } from '../packages/findings/redact.ts';
import type { ScanResult } from '../src/lib/types.ts';

function sampleResult(overrides: Partial<ScanResult> = {}): ScanResult {
  return {
    findings: [],
    services: [],
    pages: [{ url: 'https://example.com/', status: 200, elapsedMs: 12, bytes: 120 }],
    coverage: [],
    errors: [],
    scope: 'https://example.com/',
    engine: 'test-engine',
    checks: [
      {
        id: 'security.https|https://example.com/',
        rule: 'security.https',
        category: 'web_transport',
        status: 'pass',
        weight: 2,
        title: 'HTTPS',
        url: 'https://example.com/',
        evidence: 'HTTPS active',
        recommendation: 'Keep HTTPS enabled',
      },
    ],
    ...overrides,
  };
}

test('passwords are salted and invalid or changed passwords are rejected', () => {
  const hash = hashPassword('test-password-123');
  assert.notEqual(hash, hashPassword('test-password-123'));
  assert.equal(verifyPassword('test-password-123', hash), true);
  assert.equal(verifyPassword('wrong-password', hash), false);
});

test('Store initializes normalized schema v2 tables on :memory: via @libsql/client', async () => {
  const s = await Store.create(':memory:');
  try {
    const tablesRes = await s.db.execute(
      "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
    );
    const tables = tablesRes.rows.map((r) => String(r.name));
    for (const expected of [
      'users',
      'sessions',
      'projects',
      'repository_links',
      'api_test_configs',
      'limits',
      'locks',
      'scans',
      'scan_findings',
      'suppressions',
      'scan_events',
    ]) {
      assert.ok(tables.includes(expected), `missing table ${expected}`);
    }
    const verRes = await s.db.execute('PRAGMA user_version');
    assert.equal(Number(verRes.rows[0].user_version), 2);
  } finally {
    await s.close();
  }
});

test('createProject respects MAX_PROJECTS_PER_USER and enforces cross-account ownership', async () => {
  const prev = process.env.MAX_PROJECTS_PER_USER;
  delete process.env.MAX_PROJECTS_PER_USER;
  const s = await Store.create(':memory:');
  try {
    const a = await s.createUser('a@example.com', 'hash');
    const b = await s.createUser('b@example.com', 'hash');

    // Default limit is 10
    for (let i = 0; i < 10; i++) {
      await s.createProject(a.id, `Project ${i}`, `https://example${i}.com/`);
    }
    await assert.rejects(() => s.createProject(a.id, 'Project 10', 'https://example10.com/'));

    // Cross-account ownership
    const projectsA = await s.projects(a.id);
    assert.equal(projectsA.length, 10);
    assert.equal(await s.ownedProject(b.id, projectsA[0].id), null);
    await assert.rejects(() => s.queueScan(a.id, projectsA[0].id, { mode: 'quick' }), /ملكية/);

    // Configurable MAX_PROJECTS_PER_USER
    process.env.MAX_PROJECTS_PER_USER = '2';
    await s.createProject(b.id, 'B1', 'https://b1.example.com/');
    await s.createProject(b.id, 'B2', 'https://b2.example.com/');
    await assert.rejects(() => s.createProject(b.id, 'B3', 'https://b3.example.com/'));
  } finally {
    if (prev === undefined) delete process.env.MAX_PROJECTS_PER_USER;
    else process.env.MAX_PROJECTS_PER_USER = prev;
    await s.close();
  }
});

test('sessions store hashes, expire, and can be revoked', async () => {
  const s = await Store.create(':memory:');
  try {
    const u = await s.createUser('a@example.com', 'hash');
    const token = await s.createSession(u.id, Date.now() + 10_000);
    assert.equal((await s.sessionUser(token))?.id, u.id);
    await s.deleteSession(token);
    assert.equal(await s.sessionUser(token), null);

    const old = await s.createSession(u.id, Date.now() - 1);
    assert.equal(await s.sessionUser(old), null);
  } finally {
    await s.close();
  }
});

test('startScan claims atomically, cancelScan blocks finishScan/progress, and getScanStatus returns latest 15 events', async () => {
  const s = await Store.create(':memory:');
  try {
    const u = await s.createUser('a@example.com', 'hash');
    const other = await s.createUser('other@example.com', 'hash');
    const p = await s.createProject(u.id, 'Academy', 'https://example.com/');
    await s.verifyProject(u.id, p.id);

    const scan = await s.queueScan(u.id, p.id, { mode: 'quick' });
    assert.equal(scan.status, 'queued');

    // Clean schema_version = 2 and status = 'queued' (no legacy queued_v3..v12)
    const rawRow = await s.db.execute({
      sql: 'SELECT status, schema_version FROM scans WHERE id = ?',
      args: [scan.id],
    });
    assert.equal(rawRow.rows[0].status, 'queued');
    assert.equal(Number(rawRow.rows[0].schema_version), 2);

    const started = await s.startScan(scan.id);
    assert.equal(started?.status, 'running');
    assert.equal(await s.startScan(scan.id), null);
    assert.equal(await s.isRunning(scan.id), true);

    const events = Array.from({ length: 20 }, (_, i) => ({
      id: String(i + 1),
      at: 1000 + i,
      phase: 'fetch' as const,
      status: 'done' as const,
      message: `Event ${i + 1}`,
      url: 'https://example.com/',
    }));
    await s.progress(scan.id, 'Collecting', sampleResult({ events }));

    assert.equal(await s.getScanStatus(other.id, scan.id), null);
    const status = await s.getScanStatus(u.id, scan.id);
    assert.ok(status);
    assert.equal(status.status, 'running');
    assert.equal(status.events.length, 15);
    assert.equal(status.events[0].message, 'Event 6');
    assert.equal(status.events[14].message, 'Event 20');

    await s.cancelScan(u.id, scan.id);
    assert.equal(await s.isRunning(scan.id), false);

    // Must never overwrite 'cancelled'
    await s.progress(scan.id, 'Should not overwrite', sampleResult());
    await s.finishScan(scan.id, 'completed', sampleResult());

    const after = await s.ownedScan(u.id, scan.id);
    assert.equal(after?.status, 'cancelled');
  } finally {
    await s.close();
  }
});

test('suppressFinding and restoreFinding persist across rescans by fingerprint with owner isolation', async () => {
  const s = await Store.create(':memory:');
  try {
    const u = await s.createUser('owner@example.com', 'hash');
    const other = await s.createUser('other@example.com', 'hash');
    const p = await s.createProject(u.id, 'SecApp', 'https://example.com/');
    await s.verifyProject(u.id, p.id);

    const findingTemplate = {
      id: 'csp-missing-1',
      rule: 'security.csp',
      category: 'web_transport' as const,
      severity: 'medium' as const,
      confidence: 'high' as const,
      title: 'Missing Content-Security-Policy',
      description: 'No CSP header present',
      url: 'https://example.com/',
      evidence: 'Header absent; bearer token sk_live_1234567890abcdef1234',
      recommendation: 'Add strict CSP header',
      checks: ['Verify CSP header'],
    };

    const scan1 = await s.queueScan(u.id, p.id, { mode: 'quick' });
    await s.startScan(scan1.id);
    await s.finishScan(scan1.id, 'completed', sampleResult({ findings: [findingTemplate] }));

    const loaded1 = await s.ownedScan(u.id, scan1.id);
    assert.equal(loaded1?.result?.findings.length, 1);
    assert.equal(loaded1?.result?.findings[0].status, 'open');
    assert.ok(!loaded1?.result?.findings[0].evidence.includes('sk_live_1234567890abcdef1234'));
    assert.match(loaded1?.result?.findings[0].fingerprint ?? '', /^[a-f0-9]{64}$/);

    // Cross-account suppress/restore/list rejected
    assert.equal(await s.suppressFinding(other.id, scan1.id, 'csp-missing-1', 'hack'), false);
    assert.equal(await s.restoreFinding(other.id, scan1.id, 'csp-missing-1'), false);
    assert.deepEqual(await s.listSuppressions(other.id, p.id), []);

    // Owner suppresses finding
    assert.equal(await s.suppressFinding(u.id, scan1.id, 'csp-missing-1', 'Intentional static site'), true);
    const loaded1After = await s.ownedScan(u.id, scan1.id);
    assert.equal(loaded1After?.result?.findings[0].status, 'suppressed');

    const sups = await s.listSuppressions(u.id, p.id);
    assert.equal(sups.length, 1);
    assert.equal(sups[0].reason, 'Intentional static site');
    assert.equal(sups[0].fingerprint, loaded1?.result?.findings[0].fingerprint);

    // Subsequent scan on same project with same fingerprint automatically marks finding 'suppressed'
    const scan2 = await s.queueScan(u.id, p.id, { mode: 'quick' });
    await s.startScan(scan2.id);
    await s.finishScan(scan2.id, 'completed', sampleResult({ findings: [{ ...findingTemplate, id: 'csp-missing-2' }] }));

    const loaded2 = await s.ownedScan(u.id, scan2.id);
    assert.equal(loaded2?.result?.findings[0].status, 'suppressed');

    // Restore finding removes suppression so future scan reports 'open'
    assert.equal(await s.restoreFinding(u.id, scan2.id, 'csp-missing-2'), true);
    assert.equal((await s.ownedScan(u.id, scan2.id))?.result?.findings[0].status, 'open');
    assert.equal((await s.listSuppressions(u.id, p.id)).length, 0);

    const scan3 = await s.queueScan(u.id, p.id, { mode: 'quick' });
    await s.startScan(scan3.id);
    await s.finishScan(scan3.id, 'completed', sampleResult({ findings: [{ ...findingTemplate, id: 'csp-missing-3' }] }));
    assert.equal((await s.ownedScan(u.id, scan3.id))?.result?.findings[0].status, 'open');
  } finally {
    await s.close();
  }
});

test('locks and rate limits behave atomically', async () => {
  const s = await Store.create(':memory:');
  try {
    assert.equal(await s.acquireLock('ai', 'one', Date.now() + 10_000), true);
    assert.equal(await s.acquireLock('ai', 'two', Date.now() + 10_000), false);
    await s.releaseLock('ai', 'wrong');
    assert.equal(await s.acquireLock('ai', 'two', Date.now() + 10_000), false);
    await s.releaseLock('ai', 'one');
    assert.equal(await s.acquireLock('ai', 'two', Date.now() + 10_000), true);

    assert.equal(await s.allow('k1', 2, 10_000), true);
    assert.equal(await s.allow('k1', 2, 10_000), true);
    assert.equal(await s.allow('k1', 2, 10_000), false);
  } finally {
    await s.close();
  }
});

test('progress and finishScan redact summary_json fields and align redactText + fingerprints with findings-adapter', async () => {
  const s = await Store.create(':memory:');
  try {
    const u = await s.createUser('redact@example.com', 'hash');
    const p = await s.createProject(u.id, 'RedactApp', 'https://example.com/');
    await s.verifyProject(u.id, p.id);

    const rawStripeSecret = 'sk_live_1234567890abcdef1234';
    const rawGithubSecret = 'github_pat_example_private_value123456789';

    const rawFinding = {
      id: 'finding-1',
      rule: 'security.csp',
      category: 'web_transport' as const,
      severity: 'high' as const,
      confidence: 'high' as const,
      title: 'Exposed token in header',
      description: 'Token leaked',
      url: 'https://example.com/',
      evidence: `Found secret ${rawStripeSecret}`,
      recommendation: 'Remove secret',
      checks: ['Verify response headers'],
    };

    const unredactedResult = sampleResult({
      findings: [rawFinding],
      errors: [`Fetch error with ${rawGithubSecret}`],
      checks: [
        {
          id: 'security.csp|https://example.com/',
          rule: 'security.csp',
          category: 'web_transport',
          status: 'fail',
          weight: 2,
          title: 'CSP',
          url: 'https://example.com/',
          evidence: `Leaked in check ${rawStripeSecret}`,
          recommendation: 'Fix CSP',
        },
      ],
    });

    const scan = await s.queueScan(u.id, p.id, { mode: 'quick' });
    await s.startScan(scan.id);
    await s.progress(scan.id, `Stage ${rawStripeSecret}`, unredactedResult);

    let row = await s.db.execute({
      sql: 'SELECT stage, summary_json FROM scans WHERE id = ?',
      args: [scan.id],
    });
    assert.ok(!String(row.rows[0].stage).includes(rawStripeSecret));
    assert.ok(!String(row.rows[0].summary_json).includes(rawStripeSecret));
    assert.ok(!String(row.rows[0].summary_json).includes(rawGithubSecret));
    assert.ok(String(row.rows[0].summary_json).includes(redactText(rawStripeSecret)));
    assert.ok(String(row.rows[0].summary_json).includes(redactText(rawGithubSecret)));

    await s.finishScan(scan.id, 'completed', unredactedResult, `Err ${rawGithubSecret}`);

    row = await s.db.execute({
      sql: 'SELECT summary_json, error FROM scans WHERE id = ?',
      args: [scan.id],
    });
    assert.ok(!String(row.rows[0].summary_json).includes(rawStripeSecret));
    assert.ok(!String(row.rows[0].summary_json).includes(rawGithubSecret));
    assert.ok(!String(row.rows[0].error).includes(rawGithubSecret));
    assert.ok(String(row.rows[0].error).includes(redactText(rawGithubSecret)));

    const hydrated = await s.ownedScan(u.id, scan.id);
    const expectedNormalized = normalizeLegacyResult(unredactedResult);
    assert.equal(hydrated?.result?.findings[0].evidence, expectedNormalized.findings[0].evidence);
    assert.equal(
      hydrated?.result?.findings[0].fingerprint,
      expectedNormalized.normalizedFindings?.[0].fingerprint
    );
  } finally {
    await s.close();
  }
});

test('stale running leases and stale queued scans recover to failed with redacted summary and allow new scans', async () => {
  const s = await Store.create(':memory:');
  try {
    const u = await s.createUser('lease@example.com', 'hash');
    const p = await s.createProject(u.id, 'LeaseApp', 'https://example.com/');
    await s.verifyProject(u.id, p.id);

    // 1. Expired-lease running scan with secret in partial summary
    const scan1 = await s.queueScan(u.id, p.id, { mode: 'quick' });
    await s.startScan(scan1.id);
    const rawSecret = 'sk_live_9876543210abcdef9876';
    await s.progress(
      scan1.id,
      'Fetching',
      sampleResult({
        errors: [`partial err ${rawSecret}`],
      })
    );
    await s.db.execute({
      sql: 'UPDATE scans SET lease_until = ? WHERE id = ?',
      args: [Date.now() - 1000, scan1.id],
    });

    // queueScan must recover expired-lease running scan and succeed for new scan
    const scan2 = await s.queueScan(u.id, p.id, { mode: 'quick' });
    assert.equal(scan2.status, 'queued');

    const recovered1 = await s.ownedScan(u.id, scan1.id);
    assert.equal(recovered1?.status, 'failed');
    assert.equal(recovered1?.lease_until, 0);
    assert.ok(recovered1?.error && recovered1.error.length > 0);
    assert.ok(!JSON.stringify(recovered1).includes(rawSecret));
    assert.ok((recovered1?.result?.errors.length ?? 0) >= 2);

    // 2. Stale queued scan (> 300_000ms without start)
    await s.db.execute({
      sql: 'UPDATE scans SET updated_at = ? WHERE id = ?',
      args: [Date.now() - 301_000, scan2.id],
    });

    // activeProjectScans via linkRepository should recover stale queued scan and allow linking
    const link = await s.linkRepository(
      u.id,
      p.id,
      { owner: 'acme', name: 'app', branch: 'main', private: false },
      ''
    );
    assert.equal(link.owner, 'acme');
    const recovered2 = await s.ownedScan(u.id, scan2.id);
    assert.equal(recovered2?.status, 'failed');
    assert.ok(recovered2?.error && recovered2.error.length > 0);

    // Subsequent queueScan also succeeds
    const scan3 = await s.queueScan(u.id, p.id, { mode: 'quick' });
    assert.equal(scan3.status, 'queued');
  } finally {
    await s.close();
  }
});

test('allow enforces atomic concurrency limit and resets after window rollover', async () => {
  const s = await Store.create(':memory:');
  try {
    const outcomes = await Promise.all(
      Array.from({ length: 12 }, () => s.allow('concurrent-limit-key', 5, 10_000))
    );
    assert.equal(outcomes.filter(Boolean).length, 5);
    assert.equal(outcomes.filter((v) => !v).length, 7);

    // Rollover when window expires
    await s.db.execute({
      sql: 'UPDATE limits SET reset = ? WHERE key = ?',
      args: [Date.now() - 1000, 'concurrent-limit-key'],
    });
    assert.equal(await s.allow('concurrent-limit-key', 5, 10_000), true);
  } finally {
    await s.close();
  }
});

test('getStore fails closed in production/Vercel when TURSO_DATABASE_URL and DATA_DIR are unset', async () => {
  const { getStore } = await import('../src/lib/db.ts');
  const prevVercel = process.env.VERCEL;
  const prevNodeEnv = process.env.NODE_ENV;
  const prevTurso = process.env.TURSO_DATABASE_URL;
  const prevDataDir = process.env.DATA_DIR;
  try {
    delete process.env.TURSO_DATABASE_URL;
    delete process.env.DATA_DIR;
    process.env.VERCEL = '1';
    await assert.rejects(() => getStore(), /TURSO_DATABASE_URL|DATA_DIR/);

    delete process.env.VERCEL;
    (process.env as Record<string, string | undefined>).NODE_ENV = 'production';
    await assert.rejects(() => getStore(), /TURSO_DATABASE_URL|DATA_DIR/);
  } finally {
    if (prevVercel === undefined) delete process.env.VERCEL;
    else process.env.VERCEL = prevVercel;
    if (prevNodeEnv === undefined) delete (process.env as Record<string, string | undefined>).NODE_ENV;
    else (process.env as Record<string, string | undefined>).NODE_ENV = prevNodeEnv;
    if (prevTurso === undefined) delete process.env.TURSO_DATABASE_URL;
    else process.env.TURSO_DATABASE_URL = prevTurso;
    if (prevDataDir === undefined) delete process.env.DATA_DIR;
    else process.env.DATA_DIR = prevDataDir;
  }
});
