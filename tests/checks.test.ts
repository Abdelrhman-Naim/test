import test from 'node:test';
import assert from 'node:assert/strict';
import { evaluateChecks } from '../src/lib/checks.ts';
import { summarizeChecks } from '../src/lib/scoring.ts';
import type { HttpPage } from '../src/lib/types.ts';

const page = (
  body: string,
  status = 200,
  headers: Record<string, string> = { 'content-type': 'text/html' },
): HttpPage => ({
  url: 'https://example.com/',
  status,
  headers,
  body,
  bytes: 1000,
  elapsedMs: 120,
});

const NON_SECURITY_PREFIXES = ['seo.', 'geo.', 'a11y.', 'ux.', 'performance.'];

test('evaluateChecks is security-only and emits zero non-security checks', () => {
  const checks = evaluateChecks(
    page(
      '<html lang="ar"><head><title>عنوان</title></head><body><h1>مرحبا</h1><img src="x.png"></body></html>',
    ),
  );
  assert.ok(checks.length > 0);
  for (const check of checks) {
    assert.ok(
      !NON_SECURITY_PREFIXES.some((prefix) => check.rule.startsWith(prefix)),
      `Unexpected non-security rule emitted: ${check.rule}`,
    );
  }
  assert.equal(checks.find((c) => c.rule === 'technical.http'), undefined);
  assert.equal(checks.find((c) => c.rule === 'technical.html'), undefined);
  assert.equal(checks.find((c) => c.rule === 'technical.doctype'), undefined);
  assert.equal(checks.find((c) => c.rule === 'technical.console'), undefined);
});

test('checks capture passes as well as failures across active security categories', () => {
  const checks = evaluateChecks(
    page('<html><body><img src="http://cdn.example.com/pic.png"></body></html>'),
  );
  assert.equal(checks.find((c) => c.rule === 'security.https')?.status, 'pass');
  assert.equal(checks.find((c) => c.rule === 'security.csp')?.status, 'fail');
  const mixed = checks.find((c) => c.rule === 'technical.mixed');
  assert.equal(mixed?.status, 'fail');
  assert.equal(mixed?.category, 'web_transport');
  for (const id of ['web_transport', 'secrets'] as const) {
    assert.ok(checks.some((c) => c.category === id));
  }
});

test('secret pattern in HTML fails security.secret without persisting raw secret content', () => {
  const checks = evaluateChecks(
    page('<script type="application/ld+json">{"token":"sb_secret_abcdefghijklmnop"}</script>'),
  );
  assert.equal(checks.find((c) => c.rule === 'security.secret')?.status, 'fail');
  assert.ok(!JSON.stringify(checks).includes('sb_secret_abcdefghijklmnop'));
});

test('HTTP errors mark document checks unavailable rather than infer success from an error document', () => {
  const checks = evaluateChecks(page('<html><title>404 not found</title></html>', 404));
  assert.equal(checks.find((c) => c.rule === 'technical.mixed')?.status, 'unavailable');
  assert.equal(checks.find((c) => c.rule === 'security.password-form')?.status, 'unavailable');
  assert.equal(checks.find((c) => c.rule === 'security.active-mixed')?.status, 'unavailable');
  assert.equal(
    summarizeChecks(checks.filter((c) => c.rule === 'technical.mixed')).overall.score,
    null,
  );
});

test('removing an inline script from rendered DOM cannot hide a secret exposed in original HTML', () => {
  const checks = evaluateChecks({
    ...page('<h1>Rendered</h1>'),
    sourceBody:
      '<script>const key="sb_secret_abcdefghijklmnopqrstuvwxyz";document.currentScript.remove()</script>',
  });
  assert.equal(checks.find((c) => c.rule === 'security.secret')?.status, 'fail');
  assert.ok(!JSON.stringify(checks).includes('sb_secret_abcdefghijklmnopqrstuvwxyz'));
});
