'use client';

// 1. Imports
import React from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Code2,
  FileCode2,
  Globe,
  Network,
  RefreshCw,
  ShieldCheck,
} from 'lucide-react';
import { DirectionArrow } from '@/components/shared/ui-helpers';
import { useI18n, type Dictionary } from '@/lib/i18n';
import { scoreReport, type ScoreMetric } from '@/lib/scoring';
import type { ScanResult, SecurityCategory, Severity } from '@/lib/types';

// 2. Config / Constants
const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

const SEVERITY_COLORS: Record<Severity, string> = {
  critical: '#E5484D',
  high: '#E06D3B',
  medium: '#E5A00D',
  low: '#58A6FF',
  info: '#7F8994',
};

const AXIS_ICONS: Record<SecurityCategory, typeof ShieldCheck> = {
  web_transport: ShieldCheck,
  attack_surface: Network,
  secrets: FileCode2,
  code_auth_db: Code2,
  dependencies: Activity,
};

// 3. Types
export type ScoreOverviewSectionProps = {
  result: ScanResult;
  selectedCategory: string;
  onSelectCategory: (cat: SecurityCategory) => void;
  onRescan: () => void;
};

// 4. Helpers / Hooks
function formatPercent(n: number | null): string {
  return n === null ? '—' : `${n}%`;
}

function resolveTone(n: number | null): string {
  if (n === null) return 'unknown';
  if (n >= 90) return 'excellent';
  if (n >= 75) return 'good';
  if (n >= 50) return 'fair';
  return 'poor';
}

function resolveHealthMessage(
  m: ScoreMetric,
  highCount: number,
  t: Dictionary,
): { copy: string; verdict: string; verdictClass: string } {
  if (m.score === null) {
    return {
      copy: t.dashboard.healthNoData,
      verdict: t.dashboard.verdictUnmeasured,
      verdictClass: 'unknown',
    };
  }
  if (highCount > 0) {
    return {
      copy: t.dashboard.healthHighRisk,
      verdict: t.dashboard.verdictHighRisk,
      verdictClass: 'risk',
    };
  }
  if (m.score >= 90) {
    return {
      copy: t.dashboard.healthGood,
      verdict: t.dashboard.verdictGood,
      verdictClass: 'excellent',
    };
  }
  if (m.score >= 75) {
    return {
      copy: t.dashboard.healthNeedsWork,
      verdict: t.dashboard.verdictFair,
      verdictClass: 'good',
    };
  }
  if (m.score >= 50) {
    return {
      copy: t.dashboard.healthNeedsWork,
      verdict: t.dashboard.verdictFair,
      verdictClass: 'fair',
    };
  }
  return {
    copy: t.dashboard.healthNeedsWork,
    verdict: t.dashboard.verdictPoor,
    verdictClass: 'poor',
  };
}

function avgPageLatency(result: ScanResult): number | null {
  const times = result.pages.map((p) => p.elapsedMs).filter((n) => Number.isFinite(n) && n > 0);
  if (!times.length) return null;
  return Math.round(times.reduce((a, b) => a + b, 0) / times.length);
}

// 5. Sub-components
function CollectionMetricsCard({ result }: { result: ScanResult }) {
  const { t } = useI18n();
  const avgMs = avgPageLatency(result);
  const totalBytes = result.pages.reduce((sum, p) => sum + p.bytes, 0);

  return (
    <article className="collection-panel">
      <div className="panel-title">
        <h3>{t.dashboard.collectionHeading}</h3>
        <Globe size={17} />
      </div>
      {result.repository ? (
        <div className="collection-metrics">
          <div>
            <span>{t.dashboard.filesAnalyzed}</span>
            <b>{result.repository.analyzed}</b>
          </div>
          <div>
            <span>{t.dashboard.filesEligible}</span>
            <b>{result.repository.eligible}</b>
          </div>
          <div>
            <span>{t.dashboard.textCollected}</span>
            <b>
              {(result.repository.bytes / 1024).toFixed(1)} <small>KiB</small>
            </b>
          </div>
          <div>
            <span>{t.dashboard.filesPending}</span>
            <b>{result.repository.pending}</b>
          </div>
        </div>
      ) : (
        <div className="collection-metrics">
          <div>
            <span>{t.dashboard.pagesCollected}</span>
            <b>
              {result.pages.length}
              <small>
                {' '}
                / {result.collection?.discovered ?? '—'} {t.dashboard.discoveredLinks}
              </small>
            </b>
          </div>
          <div>
            <span>{t.dashboard.avgHttp}</span>
            <b dir="ltr">
              {avgMs ?? '—'} <small>{avgMs === null ? t.dashboard.unmeasured : 'ms'}</small>
            </b>
          </div>
          <div>
            <span>{t.dashboard.htmlSize}</span>
            <b dir="ltr">
              {result.pages.length ? (totalBytes / 1024).toFixed(1) : '—'} <small>KiB</small>
            </b>
          </div>
          <div>
            <span>{t.dashboard.jsSources}</span>
            <b>
              {result.collection?.scriptSuccesses ?? '—'}
              <small> / {result.collection?.scriptAttempts ?? '—'}</small>
            </b>
          </div>
        </div>
      )}
      <small className="metric-footnote">
        {result.repository ? t.dashboard.collectionFootRepo : t.dashboard.collectionFootUrl}
      </small>
    </article>
  );
}

// 6. Main Component
export default function ScoreOverviewSection({
  result,
  selectedCategory,
  onSelectCategory,
  onRescan,
}: ScoreOverviewSectionProps) {
  const { t, dir } = useI18n();
  const summary = scoreReport(result, { excludeSuppressed: true });
  const m = summary.overall;

  if (summary.legacy) {
    return (
      <section className="analysis-diagnostic">
        <AlertTriangle size={28} />
        <h2>{t.dashboard.legacyTitle}</h2>
        <p>{t.dashboard.legacyBody}</p>
        <button type="button" className="primary" onClick={onRescan}>
          <RefreshCw size={16} /> {t.dashboard.legacyRescanBtn}
        </button>
      </section>
    );
  }

  const activeFindings = (result.findings ?? []).filter((f) => f.status !== 'suppressed');
  const distribution = SEVERITY_ORDER.map((id) => ({
    id,
    label: t.severity[id],
    color: SEVERITY_COLORS[id],
    count: activeFindings.filter((f) => f.severity === id).length,
  }));
  const highCount = distribution.slice(0, 2).reduce((sum, d) => sum + d.count, 0);
  const health = resolveHealthMessage(m, highCount, t);

  return (
    <section className="score-dashboard" aria-label={t.dashboard.ariaLabel}>
      <div className="intelligence-heading">
        <div>
          <span className="eyebrow">{t.dashboard.eyebrow}</span>
          <h2>{result.repository ? t.dashboard.headingRepo : t.dashboard.headingUrl}</h2>
        </div>
        <span className="method-chip">
          <Activity size={13} /> {summary.version}
        </span>
      </div>

      <div className="score-overview">
        <article className="overall-score-panel k-reticle k-reticle-accent">
          <div
            className={`score-ring ${resolveTone(m.score)}`}
            style={{ '--score': m.score ?? 0 } as React.CSSProperties}
            role="img"
            aria-label={`${t.dashboard.weightedPassLabel}: ${formatPercent(m.score)}`}
          >
            <div>
              <b>{formatPercent(m.score)}</b>
              <span>{t.dashboard.weightedScoreSub}</span>
            </div>
          </div>
          <div className="overall-copy">
            <span className="micro-label">{t.dashboard.checksHealthKicker}</span>
            <h3>{t.dashboard.checksHealthTitle}</h3>
            <p>{health.copy}</p>
            <div className={`overall-verdict ${health.verdictClass}`}>
              <i />
              {health.verdict}
            </div>
            <small>
              {m.passedWeight} / {m.executedWeight} · {t.dashboard.severityFootnote}
            </small>
          </div>
        </article>

        <article className="execution-panel">
          <div className="panel-title">
            <span>{t.dashboard.ruleCoverageLabel}</span>
            <span className="execution-value">{formatPercent(m.coverage)}</span>
          </div>
          <div className="execution-bar">
            <i style={{ width: `${m.coverage ?? 0}%` }} />
          </div>
          <p>
            <b>{m.executed}</b> / <b>{m.planned}</b> {t.dashboard.executedOfPlanned}
          </p>
          <div className="execution-counts">
            <span>
              <i className="dot-pass" /> {m.passed} {t.dashboard.passedLabel}
            </span>
            <span>
              <i className="dot-fail" /> {m.failed} {t.dashboard.failedLabel}
            </span>
            <span>
              <i className="dot-unavailable" /> {m.unavailable} {t.dashboard.unavailableLabel}
            </span>
          </div>
          <small>{result.repository ? t.dashboard.coverageFootRepo : t.dashboard.coverageFootUrl}</small>
        </article>
      </div>

      <div className="axis-heading">
        <h3>
          {t.dashboard.axesHeading} <span>{t.dashboard.axesHint}</span>
        </h3>
        <span>{t.dashboard.axisScoreUnit}</span>
      </div>

      <div className="axis-grid axis-grid-5">
        {summary.categories.map((cat) => {
          const Icon = AXIS_ICONS[cat.id];
          const catCopy = t.categories[cat.id];
          const isSelected = selectedCategory === cat.id;
          return (
            <button
              key={cat.id}
              type="button"
              className={`axis-card ${resolveTone(cat.score)}${isSelected ? ' is-selected' : ''}`}
              onClick={() => onSelectCategory(cat.id)}
              aria-pressed={isSelected}
              aria-label={`${catCopy.label}: ${formatPercent(cat.score)}, ${t.dashboard.axisCoverage} ${formatPercent(cat.coverage)}`}
            >
              <div className="axis-label">
                <Icon size={18} />
                <b>{catCopy.label}</b>
                <DirectionArrow dir={dir} kind="up" size={13} />
              </div>
              <div className="axis-score">
                <strong>{formatPercent(cat.score)}</strong>
                <span>{cat.score === null ? t.dashboard.axisUnmeasured : t.dashboard.axisWeightedPass}</span>
              </div>
              <p>{catCopy.subtitle}</p>
              <div className="axis-progress">
                <i style={{ width: `${cat.score ?? 0}%` }} />
              </div>
              <div className="axis-counts">
                <span>
                  <CheckCircle2 size={11} /> {cat.passed} {t.dashboard.passedLabel}
                </span>
                <span>
                  {cat.failed} {t.dashboard.failedLabel}
                </span>
              </div>
              <div className="axis-coverage">
                {t.dashboard.axisCoverage} <b>{formatPercent(cat.coverage)}</b>
                <span>
                  {cat.executed}/{cat.planned}
                </span>
              </div>
            </button>
          );
        })}
      </div>

      <div className="metrics-lower">
        <article className="issue-distribution">
          <div className="panel-title">
            <h3>{t.dashboard.severityHeading}</h3>
            <span>
              <b>{activeFindings.length}</b> {t.dashboard.issuesCountLabel}
            </span>
          </div>
          <div className="severity-stack" aria-label={t.dashboard.severityHeading}>
            {distribution.map((item) => (
              <i
                key={item.id}
                style={{
                  width: activeFindings.length ? `${(item.count / activeFindings.length) * 100}%` : '0%',
                  background: item.color,
                }}
                title={`${item.label}: ${item.count}`}
              />
            ))}
          </div>
          <div className="severity-legend">
            {distribution.map((item) => (
              <div key={item.id}>
                <span>
                  <i style={{ background: item.color }} />
                  {item.label}
                </span>
                <b>{item.count}</b>
                <small>
                  {activeFindings.length ? Math.round((item.count / activeFindings.length) * 100) : 0}%
                </small>
              </div>
            ))}
          </div>
          <small className="metric-footnote">{t.dashboard.severityFootnote}</small>
        </article>

        <CollectionMetricsCard result={result} />
      </div>
    </section>
  );
}
