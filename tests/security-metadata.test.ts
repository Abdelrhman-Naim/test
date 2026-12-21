import test from 'node:test';
import assert from 'node:assert/strict';
import { getRuleSecurityMeta, RULE_METADATA } from '../src/lib/security-metadata.ts';

test('getRuleSecurityMeta returns CWE-89 and A03:2021 with bilingual attackVector for repo.sql-concat', () => {
  const meta = getRuleSecurityMeta('repo.sql-concat');
  assert.equal(meta.cweId, 'CWE-89');
  assert.equal(meta.owaspCategory, 'A03:2021');
  assert.ok(meta.attackVector.en.trim().length > 0);
  assert.ok(meta.attackVector.ar.trim().length > 0);
});

test('getRuleSecurityMeta covers core web, exposure, secrets, code/auth/db, and OSV dependency rules', () => {
  const expectedRules = [
    'security.https',
    'security.csp',
    'security.hsts',
    'security.cookies',
    'security.cors',
    'security.permissions-policy',
    'security.secret',
    'repo.secret',
    'repo.public-secret',
    'repo.eval',
    'repo.html-sink',
    'repo.shell',
    'repo.jwt-expiry',
    'repo.jwt-none',
    'repo.cors-reflection',
    'repo.weak-hash',
    'repo.tls-bypass',
    'repo.rls-disabled',
    'repo.sql.policy-open-write',
    'repo.dependencies-cve',
    'repo.osv.lodash@4.17.20',
    'exposure.env-file',
  ];

  for (const rule of expectedRules) {
    const meta = getRuleSecurityMeta(rule);
    assert.match(meta.cweId, /^CWE-\d+$/, `Missing CWE for ${rule}`);
    assert.match(meta.owaspCategory, /^A\d{2}:2021$/, `Missing OWASP category for ${rule}`);
    assert.ok(meta.attackVector.en.trim().length > 0, `Missing EN attackVector for ${rule}`);
    assert.ok(meta.attackVector.ar.trim().length > 0, `Missing AR attackVector for ${rule}`);
  }

  assert.ok(Object.keys(RULE_METADATA).length >= 25);
});

test('getRuleSecurityMeta returns safe CWE-693 / A05:2021 defaults for unknown rules without throwing', () => {
  const meta = getRuleSecurityMeta('custom.unknown-rule-xyz');
  assert.equal(meta.cweId, 'CWE-693');
  assert.equal(meta.owaspCategory, 'A05:2021');
  assert.ok(meta.attackVector.en.trim().length > 0);
  assert.ok(meta.attackVector.ar.trim().length > 0);
});
