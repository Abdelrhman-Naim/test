import test from 'node:test';
import assert from 'node:assert/strict';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { en, ar, I18nProvider, useI18n } from '../src/lib/i18n/index.ts';

function collectShapeIssues(
  a: unknown,
  b: unknown,
  path: string,
  issues: string[],
): void {
  if (typeof a === 'string' && typeof b === 'string') {
    if (!a.trim()) issues.push(`en.${path} is empty`);
    if (!b.trim()) issues.push(`ar.${path} is empty`);
    return;
  }
  if (Array.isArray(a) && Array.isArray(b)) {
    if (a.length !== b.length) {
      issues.push(`${path}: array length mismatch (en=${a.length}, ar=${b.length})`);
      return;
    }
    for (let i = 0; i < a.length; i += 1) {
      collectShapeIssues(a[i], b[i], `${path}[${i}]`, issues);
    }
    return;
  }
  if (
    a !== null &&
    b !== null &&
    typeof a === 'object' &&
    typeof b === 'object' &&
    !Array.isArray(a) &&
    !Array.isArray(b)
  ) {
    const aKeys = Object.keys(a as Record<string, unknown>).sort();
    const bKeys = Object.keys(b as Record<string, unknown>).sort();
    for (const k of aKeys) {
      if (!bKeys.includes(k)) {
        issues.push(`ar missing key: ${path ? `${path}.${k}` : k}`);
      }
    }
    for (const k of bKeys) {
      if (!aKeys.includes(k)) {
        issues.push(`en missing key: ${path ? `${path}.${k}` : k}`);
      }
    }
    for (const k of aKeys) {
      if (bKeys.includes(k)) {
        collectShapeIssues(
          (a as Record<string, unknown>)[k],
          (b as Record<string, unknown>)[k],
          path ? `${path}.${k}` : k,
          issues,
        );
      }
    }
    return;
  }
  issues.push(`type mismatch at ${path}: en=${typeof a}, ar=${typeof b}`);
}

test('en and ar dictionaries have identical deep key structure and no empty strings', () => {
  const issues: string[] = [];
  collectShapeIssues(en, ar, '', issues);
  assert.deepEqual(issues, []);
});

function Probe() {
  const { lang, dir, t } = useI18n();
  return createElement(
    'div',
    { 'data-lang': lang, 'data-dir': dir },
    t.common.appName,
  );
}

test('useI18n defaults to en / ltr standalone and inside I18nProvider, and supports ar / rtl', () => {
  const standaloneHtml = renderToStaticMarkup(createElement(Probe));
  assert.ok(standaloneHtml.includes('data-lang="en"'));
  assert.ok(standaloneHtml.includes('data-dir="ltr"'));

  const defaultProviderHtml = renderToStaticMarkup(
    createElement(I18nProvider, null, createElement(Probe)),
  );
  assert.ok(defaultProviderHtml.includes('data-lang="en"'));
  assert.ok(defaultProviderHtml.includes('data-dir="ltr"'));

  const arProviderHtml = renderToStaticMarkup(
    createElement(I18nProvider, { initialLang: 'ar' }, createElement(Probe)),
  );
  assert.ok(arProviderHtml.includes('data-lang="ar"'));
  assert.ok(arProviderHtml.includes('data-dir="rtl"'));
});
