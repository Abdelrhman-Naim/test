'use client';

import { ArrowDownRight, ArrowRight, ArrowUpRight, CheckCircle2, GitCompare } from 'lucide-react';
import { diffScans } from '@/lib/scan-diff';
import type { Finding, Scan } from '@/lib/types';

export type ScanDiffCardProps = {
  current: Scan;
  previous: Scan;
  lang: 'en' | 'ar';
  onSelectFinding?: (finding: Finding) => void;
};

export default function ScanDiffCard({
  current,
  previous,
  lang,
  onSelectFinding,
}: ScanDiffCardProps) {
  const diff = diffScans(current, previous);
  const isAr = lang === 'ar';

  const deltaLabel =
    diff.scoreDelta === null
      ? isAr
        ? 'غير مقاس'
        : 'N/A'
      : `${diff.scoreDelta > 0 ? '+' : ''}${diff.scoreDelta}%`;

  const deltaClass =
    diff.scoreDelta === null
      ? 'flat'
      : diff.scoreDelta > 0
        ? 'up'
        : diff.scoreDelta < 0
          ? 'down'
          : 'flat';

  return (
    <section className="card k-diff-card k-reticle">
      <div className="k-diff-header">
        <div>
          <span className="k-diff-title">
            <GitCompare size={16} />
            {isAr ? 'مقارنة الفحص مع السابق' : 'Scan Regression Diff'}
          </span>
          <small>
            {isAr
              ? `مقابل الفحص ${previous.id.slice(0, 8)}`
              : `vs scan ${previous.id.slice(0, 8)}`}
          </small>
        </div>
        <span className={`k-diff-delta ${deltaClass}`}>
          {deltaClass === 'up' && <ArrowUpRight size={15} />}
          {deltaClass === 'down' && <ArrowDownRight size={15} />}
          {deltaClass === 'flat' && <ArrowRight size={14} />}
          {deltaLabel}
        </span>
      </div>

      <div className="k-diff-grid">
        <div className="k-diff-stat new">
          <span>{isAr ? 'ثغرات جديدة' : 'New'}</span>
          <b>{diff.newFindings.length}</b>
        </div>
        <div className="k-diff-stat fixed">
          <span>{isAr ? 'تم إصلاحها' : 'Fixed'}</span>
          <b>{diff.fixedFindings.length}</b>
        </div>
        <div className="k-diff-stat persisting">
          <span>{isAr ? 'مستمرة' : 'Persisting'}</span>
          <b>{diff.persistingFindings.length}</b>
        </div>
      </div>

      {diff.newFindings.length > 0 && onSelectFinding ? (
        <div className="k-diff-list">
          <small>{isAr ? 'أبرز الثغرات الجديدة' : 'New findings introduced'}</small>
          {diff.newFindings.slice(0, 4).map((f) => (
            <button
              key={f.id}
              type="button"
              className="k-diff-row"
              onClick={() => onSelectFinding(f)}
            >
              <span className={`badge ${f.severity}`}>{f.severity}</span>
              <span>{f.title}</span>
            </button>
          ))}
        </div>
      ) : (
        diff.newFindings.length === 0 && (
          <p className="k-diff-clean">
            <CheckCircle2 size={14} />{' '}
            {isAr ? 'لا توجد تراجعات أمنية جديدة مقارنة بالفحص السابق.' : 'No new security regressions detected since the previous scan.'}
          </p>
        )
      )}
    </section>
  );
}
