import test from 'node:test';
import assert from 'node:assert/strict';
import { analyze } from '../src/lib/audit.ts';
import type { HttpPage } from '../src/lib/types.ts';

const page = (body: string, headers: Record<string, string> = {}): HttpPage => ({
  url: 'https://academy.example/',
  status: 200,
  headers: { 'content-type': 'text/html', ...headers },
  body,
  elapsedMs: 40,
  bytes: body.length,
});

test('emits security-only checks and enriches findings with CWE, OWASP, attackVector, and deterministic fingerprint', () => {
  const output = analyze(
    page(
      '<html><body><form method="GET"><input name="password" type="password"></form><img src="http://cdn.academy.example/x.png"></body></html>',
    ),
  );
  assert.ok(output.checks.every((c) => !/^(?:seo|geo|a11y|ux|performance)\./.test(c.rule)));
  assert.ok(output.findings.every((f) => !f.file));
  assert.equal(output.coverage.find((c) => c.id === 'web_transport')?.status, 'partial');

  const pwFinding = output.findings.find((f) => f.rule === 'security.password-form');
  assert.ok(pwFinding);
  assert.equal(pwFinding.cweId, 'CWE-523');
  assert.equal(pwFinding.owaspCategory, 'A02:2021');
  assert.ok(pwFinding.attackVector && pwFinding.attackVector.length > 0);
  assert.match(pwFinding.fingerprint ?? '', /^[a-f0-9]{64}$/);
  assert.equal(pwFinding.status, 'open');

  const outputAgain = analyze(
    page(
      '<html><body><form method="GET"><input name="password" type="password"></form><img src="http://cdn.academy.example/x.png"></body></html>',
    ),
  );
  assert.equal(
    outputAgain.findings.find((f) => f.rule === 'security.password-form')?.fingerprint,
    pwFinding.fingerprint,
  );
});

test('discovers an external Supabase reference without claiming to have probed it', () => {
  const output = analyze(
    page(
      '<script>const api="https://abc.supabase.co/rest/v1/courses"; const key="sb_publishable_abcdefghijklmno";</script>',
    ),
  );
  assert.equal(output.services[0].origin, 'https://abc.supabase.co');
  assert.equal(output.services[0].status, 'observed_reference');
  assert.ok(!output.findings.some((f) => f.rule === 'security.secret'));
});

test('flags privileged secret with CWE-798 and never returns the raw value', () => {
  const raw = 'sb_secret_abcdefghijklmnopqrstuvwxyz012345';
  const output = analyze(page(`<script>const admin="${raw}";</script>`));
  const secretFinding = output.findings.find((f) => f.rule === 'security.secret');
  assert.ok(secretFinding);
  assert.equal(secretFinding.cweId, 'CWE-798');
  assert.equal(secretFinding.owaspCategory, 'A07:2021');
  assert.ok(!JSON.stringify(output).includes(raw));
});

test('hardened headers and secure form produce zero header/form findings', () => {
  const output = analyze(
    page('<form method="POST" action="https://academy.example/login"><input type="password" name="pw"></form>', {
      'content-security-policy': "default-src 'self'; script-src 'self'; object-src 'none'",
      'strict-transport-security': 'max-age=31536000; includeSubDomains',
      'x-content-type-options': 'nosniff',
      'x-frame-options': 'DENY',
      'referrer-policy': 'strict-origin-when-cross-origin',
      'permissions-policy': 'camera=(), microphone=(), geolocation=()',
    }),
  );
  assert.equal(output.findings.length, 0);
});

test('identifies secret service-role JWTs but accepts public anon JWT references', () => {
  const token = (role: string) =>
    `eyJhbGciOiJIUzI1NiJ9.${Buffer.from(JSON.stringify({ role })).toString('base64url')}.testsignature123456789`;
  assert.ok(analyze(page(`<script>${token('service_role')}</script>`)).findings.some((f) => f.rule === 'security.secret'));
  assert.ok(!analyze(page(`<script>${token('anon')}</script>`)).findings.some((f) => f.rule === 'security.secret'));
});
