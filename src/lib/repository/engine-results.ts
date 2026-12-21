import { createHash } from 'node:crypto';
import { redact } from '../redaction';
import { getRuleSecurityMeta } from '../security-metadata';
import type { AuditCheck, Finding, Severity } from '../types';
import type { DependencyAudit } from './osv';

export function dependencyResults(
  audit: DependencyAudit,
  base: string,
  urlFor: (file: string) => string
) {
  const checks: AuditCheck[] = [];
  const findings: Finding[] = [];

  for (const p of audit.packages) {
    const ecosystem = p.ecosystem ?? 'npm';
    const advisories = audit.advisories.filter(
      (a) =>
        (a.ecosystem ?? 'npm') === ecosystem &&
        a.name === p.name &&
        a.version === p.version
    );
    const ids = p.vulnerabilityIds;
    const order: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];
    const severity =
      order.find((s) => advisories.some((a) => a.severity === s)) ?? 'info';
    const url = urlFor(p.file);
    const rule = 'repo.osv.' + p.name + '@' + p.version;
    const meta = getRuleSecurityMeta(rule);

    const check: AuditCheck = {
      id: rule + '|' + url,
      rule,
      category: 'dependencies',
      status: ids.length ? 'fail' : p.checked && p.complete ? 'pass' : 'unavailable',
      weight: ['critical', 'high'].includes(severity) ? 4 : 2,
      severity,
      title: 'OSV: ' + p.name + '@' + p.version,
      url,
      file: redact(p.file),
      line: p.line,
      evidence: redact(
        `استعلام OSV (${ecosystem}) بتاريخ ${new Date(audit.checkedAt).toISOString()}؛ ${ids.length} نشرات مطابقة: ${ids.join(', ')}. ${p.complete ? 'اكتملت صفحة الاستعلام.' : 'نتيجة جزئية/غير منفذة.'} وجود النشرة لا يثبت استغلالها في التطبيق.`
      ),
      recommendation:
        'راجع النشرات ومسارات الترقية، وحدّث ملف الاعتماديات المثبتة واختبر توافق التطبيق دون تثبيت آلي.',
      ...(!p.checked || !p.complete
        ? { unavailableReason: 'collection_error' as const }
        : {}),
    };
    checks.push(check);

    for (const a of advisories) {
      const fix =
        'راجع ' +
        a.id +
        (a.fixedVersions.length
          ? '؛ إصدارات إصلاح تذكرها النشرة: ' + a.fixedVersions.join(', ')
          : '؛ افتح النشرة لتحديد مسار الإصلاح') +
        ' ثم حدّث الحزمة وملف الاعتماديات واختبر التوافق.';
      const epssText =
        typeof a.epssScore === 'number'
          ? ` | EPSS: ${(a.epssScore * 100).toFixed(2)}%` +
            (typeof a.epssPercentile === 'number'
              ? ` (p${Math.round(a.epssPercentile * 100)})`
              : '')
          : '';
      const evidence = redact(
        `${p.name}@${p.version} (${ecosystem}) | ${a.id} | ${a.aliases.join(', ')} | ${new Date(audit.checkedAt).toISOString()} | ${a.severityKnown ? 'خطورة النشرة: ' + a.severity : 'خطورة النشرة غير محددة؛ لم تفترض درجة.'}${epssText}`
      );

      findings.push({
        id: createHash('sha256')
          .update(rule + '|' + p.file + '|' + a.id)
          .digest('hex')
          .slice(0, 20),
        rule,
        category: 'dependencies',
        severity: a.severity,
        confidence: 'high',
        title:
          (!a.severityKnown ? '[خطورة غير محددة] ' : '') +
          a.id +
          ' — ' +
          p.name +
          '@' +
          p.version,
        description:
          redact(a.summary) +
          ' مطابقة إصدار مع قاعدة OSV، وليست إثبات استغلال داخل التطبيق.',
        url,
        file: redact(p.file),
        line: p.line,
        evidence,
        recommendation: fix,
        checks: [
          'راجع أن الإصدار المنشور يطابق ملف الاعتماديات وأعد فحص OSV بعد التحديث.',
          'شغّل اختبارات التوافق والأمان قبل النشر.',
        ],
        cweId: meta.cweId,
        owaspCategory: meta.owaspCategory,
        attackVector: meta.attackVector.en,
        status: 'open',
        ...(typeof a.epssScore === 'number' ? { epssScore: a.epssScore } : {}),
        ...(typeof a.epssPercentile === 'number'
          ? { epssPercentile: a.epssPercentile }
          : {}),
        security: {
          group: 'dependencies',
          basis: 'configuration',
          method: `استعلام OSV عن اسم ${ecosystem} والإصدار المثبت؛ لم ينفذ استغلال أو تحليل وصول للكود المصاب.`,
          impact:
            'قد ينطبق أثر النشرة عند استخدام مسار متأثر؛ راجع شروطها وصلاحية الإصلاح.',
          fixSteps: [fix],
          verification: [
            'أعد بناء ملف الاعتماديات بأداة موثوقة ثم أعد الفحص.',
            'تحقق من اختبارات التطبيق ومسارات استخدام الاعتماد المتأثر.',
          ],
          references: [{ label: 'نشرة OSV', url: a.url }],
        },
      });
    }
  }

  if (audit.status !== 'completed') {
    checks.push({
      id: 'repo.dependencies-cve|' + base,
      rule: 'repo.dependencies-cve',
      category: 'dependencies',
      status: 'unavailable',
      unavailableReason:
        audit.unavailableReason ??
        (audit.status === 'not_enabled'
          ? 'configuration_required'
          : 'collection_error'),
      weight: 2,
      title: 'اكتمال فحص الاعتماديات OSV',
      url: base,
      evidence:
        audit.errors.join(' ') ||
        'لم يفعّل إرسال أسماء وإصدارات الحزم إلى OSV لهذا الفحص.',
      recommendation:
        audit.status === 'not_enabled'
          ? 'فعّل فحص OSV عند بدء التحليل العميق؛ لا يرسل المصدر أو التوكن.'
          : 'راجع اتصال api.osv.dev والملفات المثبتة ثم أعد الفحص؛ لا تحسب الطلبات الفاشلة نجاحًا.',
    });
  }

  return { checks, findings };
}
