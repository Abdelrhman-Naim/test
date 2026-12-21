import test from 'node:test';
import assert from 'node:assert/strict';
import { probeSensitivePaths } from '../src/lib/exposure.ts';
import type { HttpPage } from '../src/lib/types.ts';

test('probeSensitivePaths flags exposed .env and redacts secrets from checks and findings', async () => {
  const secret = 'sk_live_FAKEKEY999999999';
  const dbPass = 'super_secret_db_password_42';
  const seenOptions: Array<{ url: string; maxResponseBytes?: number; origin?: string }> = [];

  const transport = async (
    url: string,
    opts?: { maxResponseBytes?: number; origin?: string },
  ): Promise<HttpPage> => {
    seenOptions.push({ url, maxResponseBytes: opts?.maxResponseBytes, origin: opts?.origin });
    if (url.endsWith('/.env')) {
      return {
        url,
        status: 200,
        headers: { 'content-type': 'text/plain' },
        body: `STRIPE_SECRET=${secret}\nDB_PASSWORD=${dbPass}\n`,
        elapsedMs: 12,
        bytes: 64,
      };
    }
    return {
      url,
      status: 404,
      headers: { 'content-type': 'text/plain' },
      body: 'Not Found',
      elapsedMs: 10,
      bytes: 9,
    };
  };

  const result = await probeSensitivePaths('https://example.com', { transport: transport as never });

  assert.equal(seenOptions[0].maxResponseBytes, 16384);
  assert.equal(seenOptions[0].origin, 'https://example.com');

  const envCheck = result.checks.find((c) => c.rule === 'exposure.env-file');
  assert.equal(envCheck?.status, 'fail');
  assert.equal(envCheck?.category, 'attack_surface');

  const gitCheck = result.checks.find((c) => c.rule === 'exposure.git-head');
  assert.equal(gitCheck?.status, 'pass');
  assert.equal(gitCheck?.category, 'attack_surface');

  const envFinding = result.findings.find((f) => f.rule === 'exposure.env-file');
  assert.ok(envFinding);
  assert.equal(envFinding.category, 'attack_surface');
  assert.equal(envFinding.cweId, 'CWE-200');
  assert.equal(envFinding.owaspCategory, 'A05:2021');
  assert.ok(envFinding.attackVector && envFinding.attackVector.length > 0);
  assert.match(envFinding.fingerprint ?? '', /^[a-f0-9]{64}$/);
  assert.equal(envFinding.status, 'open');

  const serializedChecks = JSON.stringify(result.checks);
  const serializedFindings = JSON.stringify(result.findings);
  assert.equal(serializedChecks.includes(secret), false);
  assert.equal(serializedFindings.includes(secret), false);
  assert.equal(serializedChecks.includes(dbPass), false);
  assert.equal(serializedFindings.includes(dbPass), false);
});

test('probeSensitivePaths flags exposed .git/HEAD ref marker', async () => {
  const transport = async (url: string): Promise<HttpPage> => {
    if (url.endsWith('/.git/HEAD')) {
      return {
        url,
        status: 200,
        headers: { 'content-type': 'text/plain' },
        body: 'ref: refs/heads/main\n',
        elapsedMs: 8,
        bytes: 21,
      };
    }
    return {
      url,
      status: 403,
      headers: { 'content-type': 'text/plain' },
      body: 'Forbidden',
      elapsedMs: 8,
      bytes: 9,
    };
  };

  const result = await probeSensitivePaths('https://example.com/', { transport: transport as never });
  assert.equal(result.checks.find((c) => c.rule === 'exposure.env-file')?.status, 'pass');
  const gitCheck = result.checks.find((c) => c.rule === 'exposure.git-head');
  assert.equal(gitCheck?.status, 'fail');
  assert.equal(gitCheck?.category, 'attack_surface');

  const gitFinding = result.findings.find((f) => f.rule === 'exposure.git-head');
  assert.ok(gitFinding);
  assert.equal(gitFinding.cweId, 'CWE-538');
  assert.equal(gitFinding.owaspCategory, 'A05:2021');
});

test('probeSensitivePaths treats 404/403 and HTML SPA fallbacks as pass', async () => {
  const transport = async (url: string): Promise<HttpPage> => ({
    url,
    status: url.endsWith('/.env') ? 404 : 200,
    headers: { 'content-type': 'text/html' },
    body: '<!doctype html><html><body>Not found page</body></html>',
    elapsedMs: 5,
    bytes: 55,
  });

  const result = await probeSensitivePaths('https://example.com', { transport: transport as never });
  assert.equal(result.checks.length, 2);
  assert.ok(result.checks.every((c) => c.status === 'pass'));
  assert.equal(result.findings.length, 0);
});

test('probeSensitivePaths marks network or timeout errors as unavailable with collection_error', async () => {
  const transport = async (): Promise<HttpPage> => {
    throw new Error('ETIMEDOUT');
  };

  const result = await probeSensitivePaths('https://example.com', { transport: transport as never });
  assert.equal(result.checks.length, 2);
  for (const check of result.checks) {
    assert.equal(check.status, 'unavailable');
    assert.equal(check.unavailableReason, 'collection_error');
    assert.equal(check.category, 'attack_surface');
  }
  assert.equal(result.findings.length, 0);
});

test('probeSensitivePaths refuses non-origin paths and private SSRF targets without calling transport', async () => {
  let called = 0;
  const transport = async (): Promise<HttpPage> => {
    called++;
    throw new Error('should not be called');
  };

  for (const bad of [
    'https://example.com/admin',
    'https://example.com/?token=abc',
    'https://example.com/#section',
    'https://user:pass@example.com',
    'https://example.com:8443',
    'http://127.0.0.1',
    'http://localhost',
    'not-a-url',
  ]) {
    await assert.rejects(() => probeSensitivePaths(bad, { transport: transport as never }));
  }
  assert.equal(called, 0);
});
