import { load } from 'cheerio';
import { redact } from './network';
import { securityChecks } from './security';
import type { AuditCheck, CheckStatus, HttpPage } from './types';

export { secretCount } from './secret-patterns';

export function evaluateChecks(page: HttpPage): AuditCheck[] {
  const $ = load(page.body);
  const out: AuditCheck[] = [];
  const usable =
    page.status >= 200 &&
    page.status < 300 &&
    /html/i.test(page.headers['content-type'] ?? '');

  const mixed = $('[src]')
    .toArray()
    .filter((el) => /^http:\/\//i.test($(el).attr('src') ?? '')).length;
  const mixedStatus: CheckStatus = !usable
    ? 'unavailable'
    : page.url.startsWith('https:')
      ? mixed === 0
        ? 'pass'
        : 'fail'
      : 'not_applicable';
  const mixedEvidence = !usable
    ? 'لم تجمع صفحة HTML ناجحة؛ لا يمكن تقييم هذه القاعدة.'
    : `موارد src تبدأ HTTP: ${mixed}`;

  out.push({
    id: 'technical.mixed|' + redact(page.url),
    rule: 'technical.mixed',
    category: 'web_transport',
    title: 'لا موارد HTTP صريحة داخل HTTPS',
    status: mixedStatus,
    weight: 2,
    url: redact(page.url),
    evidence: redact(mixedEvidence).slice(0, 600),
    recommendation: 'انقل الموارد إلى HTTPS؛ لم تنفذ requests ديناميكية.',
    severity: 'low',
  });

  out.push(...securityChecks(page));

  return [
    ...new Map(
      out.map((c) => [
        c.rule === 'security.api-discovery' || c.rule === 'security.api-reference-https'
          ? c.id
          : c.rule + '|' + c.url,
        c,
      ]),
    ).values(),
  ];
}
