'use client';

// 1. Imports
import React, { useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowUpLeft,
  ArrowUpRight,
  CheckCircle2,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  Clock,
  Code2,
  Copy,
  Database,
  Download,
  Eye,
  EyeOff,
  FileCode2,
  Globe,
  Info,
  Layers,
  ListChecks,
  MinusCircle,
  Network,
  RefreshCw,
  RotateCcw,
  Search,
  Shield,
  ShieldCheck,
  Sparkles,
  Terminal,
  XCircle,
} from 'lucide-react';
import { previousComparable } from '@/lib/comparison';
import { buildJsonExport, buildSarifExport, triggerFileDownload } from '@/lib/exporters';
import { useI18n, type Dictionary } from '@/lib/i18n';
import { scanRemediationPrompt } from '@/lib/prompts';
import { scoreReport, type ScoreMetric } from '@/lib/scoring';
import type {
  AuditCheck,
  CheckStatus,
  Finding,
  Scan,
  ScanResult,
  SecurityCategory,
  Severity,
} from '@/lib/types';

// 2. Config / Constants
const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

const SEVERITY_COLORS: Record<Severity, string> = {
  critical: '#b94856',
  high: '#d16b45',
  medium: '#c69b32',
  low: '#4d85aa',
  info: '#8a9b92',
};

const AXIS_ICONS: Record<SecurityCategory, typeof ShieldCheck> = {
  web_transport: ShieldCheck,
  attack_surface: Network,
  secrets: FileCode2,
  code_auth_db: Code2,
  dependencies: Activity,
};

// 3. Types
type SubView = 'summary' | 'issues' | 'intel' | 'checks';

export type SecurityDashboardProps = {
  scan: Scan;
  previousScan?: Scan;
  projectName: string;
  preview: boolean;
  busy: string;
  initialSubView?: SubView;
  onSelectFinding: (finding: Finding) => void;
  onToggleSuppress: (finding: Finding) => Promise<void>;
  onRescan: () => void;
  onExportMarkdown: (scan: Scan) => Promise<void>;
  onGenerateBundlePrompt: (scan: Scan, findingIds: string[]) => Promise<string>;
  onCopy?: (text: string) => Promise<void>;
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

function resolveHealthMessage(m: ScoreMetric, highCount: number, t: Dictionary): { copy: string; verdict: string; verdictClass: string } {
  if (m.score === null) {
    return { copy: t.dashboard.healthNoData, verdict: t.dashboard.verdictUnmeasured, verdictClass: 'unknown' };
  }
  if (highCount > 0) {
    return { copy: t.dashboard.healthHighRisk, verdict: t.dashboard.verdictHighRisk, verdictClass: 'risk' };
  }
  if (m.score >= 90) {
    return { copy: t.dashboard.healthGood, verdict: t.dashboard.verdictGood, verdictClass: 'excellent' };
  }
  if (m.score >= 75) {
    return { copy: t.dashboard.healthNeedsWork, verdict: t.dashboard.verdictFair, verdictClass: 'good' };
  }
  if (m.score >= 50) {
    return { copy: t.dashboard.healthNeedsWork, verdict: t.dashboard.verdictFair, verdictClass: 'fair' };
  }
  return { copy: t.dashboard.healthNeedsWork, verdict: t.dashboard.verdictPoor, verdictClass: 'poor' };
}

function sortFindingsBySeverity(findings: Finding[]): Finding[] {
  return [...findings].sort(
    (a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity),
  );
}

function filterFindings(
  findings: Finding[],
  category: string,
  risk: string,
  query: string,
  showSuppressed: boolean,
): Finding[] {
  const needle = query.trim().toLowerCase();
  return findings.filter((f) => {
    if (!showSuppressed && f.status === 'suppressed') return false;
    if (category !== 'all' && f.category !== category) return false;
    if (risk !== 'all' && f.severity !== risk) return false;
    if (!needle) return true;
    const haystack = [f.title, f.rule, f.cweId ?? '', f.owaspCategory ?? '', f.evidence, f.url, f.file ?? '']
      .join(' ')
      .toLowerCase();
    return haystack.includes(needle);
  });
}

function resolveFindingPath(f: Finding): string {
  if (f.file) return f.line ? `${f.file}:${f.line}` : f.file;
  try {
    return new URL(f.url).pathname;
  } catch {
    return f.url;
  }
}

function resolveCheckIcon(status: CheckStatus) {
  if (status === 'pass') return CheckCircle2;
  if (status === 'fail') return XCircle;
  if (status === 'unavailable') return Clock;
  return MinusCircle;
}

function avgPageLatency(result: ScanResult): number | null {
  const times = result.pages.map((p) => p.elapsedMs).filter((n) => Number.isFinite(n) && n > 0);
  if (!times.length) return null;
  return Math.round(times.reduce((a, b) => a + b, 0) / times.length);
}

// 5. Sub-components
function ScoreOverviewSection({
  result,
  selectedCategory,
  onSelectCategory,
  onRescan,
}: {
  result: ScanResult;
  selectedCategory: string;
  onSelectCategory: (cat: SecurityCategory) => void;
  onRescan: () => void;
}) {
  const { t, dir } = useI18n();
  const UpArrow = dir === 'rtl' ? ArrowUpLeft : ArrowUpRight;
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

  const allFindings = result.findings ?? [];
  const activeFindings = allFindings.filter((f) => f.status !== 'suppressed');
  const distribution = SEVERITY_ORDER.map((id) => ({
    id,
    label: t.severity[id],
    color: SEVERITY_COLORS[id],
    count: activeFindings.filter((f) => f.severity === id).length,
  }));
  const highCount = distribution.slice(0, 2).reduce((sum, d) => sum + d.count, 0);
  const health = resolveHealthMessage(m, highCount, t);
  const avgMs = avgPageLatency(result);
  const totalBytes = result.pages.reduce((sum, p) => sum + p.bytes, 0);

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
        <article className="overall-score-panel">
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
                <UpArrow size={13} />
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
                <small>{activeFindings.length ? Math.round((item.count / activeFindings.length) * 100) : 0}%</small>
              </div>
            ))}
          </div>
          <small className="metric-footnote">{t.dashboard.severityFootnote}</small>
        </article>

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
      </div>
    </section>
  );
}

function FindingRow({
  finding,
  isNew,
  preview,
  busy,
  onOpen,
  onToggleSuppress,
}: {
  finding: Finding;
  isNew: boolean;
  preview: boolean;
  busy: string;
  onOpen: () => void;
  onToggleSuppress: () => void;
}) {
  const { t, dir } = useI18n();
  const RowArrow = dir === 'rtl' ? ChevronLeft : ChevronRight;
  const suppressed = finding.status === 'suppressed';
  const catLabel = t.categories[finding.category]?.label ?? finding.category;
  const epssPct = typeof finding.epssScore === 'number' ? `${(finding.epssScore * 100).toFixed(1)}%` : null;

  return (
    <div className={`finding-row-wrap${suppressed ? ' is-suppressed' : ''}`}>
      <button type="button" className="finding-row" onClick={onOpen}>
        <span className={`finding-symbol ${finding.severity}`}>
          {['web_transport', 'secrets', 'attack_surface'].includes(finding.category) ? (
            <Shield size={19} />
          ) : (
            <FileCode2 size={19} />
          )}
        </span>
        <span className="finding-copy">
          <b>
            {finding.title}
            {isNew && <em>{t.dashboard.newBadge}</em>}
            {suppressed && <span className="badge warning">{t.dashboard.suppressedTag}</span>}
          </b>
          <small>
            <span>{catLabel}</span>
            <span>•</span>
            {finding.cweId && (
              <>
                <span dir="ltr">{finding.cweId}</span>
                <span>•</span>
              </>
            )}
            {epssPct && (
              <>
                <span dir="ltr">EPSS {epssPct}</span>
                <span>•</span>
              </>
            )}
            <span dir="ltr">{resolveFindingPath(finding)}</span>
          </small>
        </span>
        <span className={`badge ${finding.severity}`}>
          <i />
          {t.severity[finding.severity]}
        </span>
        <RowArrow size={16} className="muted" />
      </button>
      <button
        type="button"
        className="secondary suppress-inline-btn"
        disabled={!!busy || preview}
        onClick={onToggleSuppress}
        title={suppressed ? t.findingModal.restoreBtn : t.findingModal.suppressBtn}
      >
        {suppressed ? <RotateCcw size={14} /> : <EyeOff size={14} />}
        {suppressed ? t.findingModal.restoreBtn : t.findingModal.suppressBtn}
      </button>
    </div>
  );
}

function IntelAndDepsSection({ result }: { result: ScanResult }) {
  const { t } = useI18n();
  const [fileFilter, setFileFilter] = useState('all');
  const dep = result.dependencyAudit;
  const intel = result.threatIntel;
  const subdomains = result.subdomains ?? [];
  const repo = result.repository;
  const secretTools = result.secretTools ?? [];
  const filteredFiles = (repo?.files ?? []).filter((f) => fileFilter === 'all' || f.status === fileFilter);

  return (
    <div className="intel-grid">
      <section className="card intel-card">
        <div className="card-heading">
          <h3>
            <Database size={17} /> {t.dashboard.depSummaryTitle}
          </h3>
        </div>
        {dep ? (
          <>
            <div className="intel-metrics">
              <div>
                <small>{t.dashboard.depStatusLabel}</small>
                <b>{dep.status}</b>
              </div>
              <div>
                <small>{t.dashboard.depQueriedLabel}</small>
                <b>
                  {dep.queried} / {dep.total}
                </b>
              </div>
              <div>
                <small>{t.dashboard.depAdvisoriesLabel}</small>
                <b>{dep.advisories.length}</b>
              </div>
            </div>
            {dep.advisories.length > 0 ? (
              <div className="advisory-list">
                {dep.advisories.slice(0, 25).map((adv, idx) => (
                  <details key={`${adv.id}-${adv.name}-${idx}`}>
                    <summary>
                      <span>
                        <bdi>
                          {adv.name}@{adv.version}
                        </bdi>{' '}
                        <b>{adv.id}</b>
                      </span>
                      <span>
                        {typeof adv.epssScore === 'number' && (
                          <span className="badge medium" dir="ltr">
                            {t.dashboard.depEpssLabel} {(adv.epssScore * 100).toFixed(1)}%
                          </span>
                        )}{' '}
                        <span className={`badge ${adv.severity}`}>{t.severity[adv.severity]}</span>
                      </span>
                    </summary>
                    <p>{adv.summary}</p>
                    {adv.fixedVersions.length > 0 && (
                      <p>
                        {t.dashboard.depFixedIn}: <code dir="ltr">{adv.fixedVersions.join(', ')}</code>
                      </p>
                    )}
                    <a href={adv.url} target="_blank" rel="noopener noreferrer">
                      {adv.url} ↗
                    </a>
                  </details>
                ))}
              </div>
            ) : (
              <p className="muted">{t.dashboard.depNoAdvisories}</p>
            )}
          </>
        ) : (
          <p className="muted">{t.dashboard.depNotEnabled}</p>
        )}
      </section>

      <section className="card intel-card">
        <div className="card-heading">
          <h3>
            <Network size={17} /> {t.dashboard.attackSurfaceTitle}
          </h3>
        </div>
        <div className="intel-metrics">
          <div>
            <small>{t.dashboard.crtshLabel}</small>
            <b>{intel?.crtsh ? `${intel.crtsh.status} (${intel.crtsh.count})` : t.common.na}</b>
          </div>
          <div>
            <small>{t.dashboard.urlhausLabel}</small>
            <b>
              {intel?.urlhaus
                ? `${intel.urlhaus.status} · ${intel.urlhaus.matches} ${t.dashboard.matchesFound}`
                : t.common.na}
            </b>
          </div>
          {intel?.urlhaus && (
            <div>
              <small>{t.dashboard.hostsChecked}</small>
              <b>{intel.urlhaus.checkedHosts}</b>
            </div>
          )}
        </div>
        <h4>{t.dashboard.subdomainsLabel}</h4>
        {subdomains.length > 0 ? (
          <div className="subdomain-list">
            {subdomains.slice(0, 30).map((sub) => (
              <div key={sub.hostname} className="subdomain-item">
                <code dir="ltr">{sub.hostname}</code>
                <small dir="ltr">{sub.firstSeen ?? sub.source}</small>
              </div>
            ))}
          </div>
        ) : (
          <p className="muted">{t.dashboard.noSubdomains}</p>
        )}
      </section>

      {repo && (
        <section className="card intel-card full">
          <div className="card-heading">
            <h3>
              <Code2 size={17} /> {t.dashboard.repoFindingsTitle}
            </h3>
            <code dir="ltr">
              {repo.owner}/{repo.name} · {repo.branch}
            </code>
          </div>
          <p className="repository-commit">
            {t.dashboard.repoCommit}: <code dir="ltr">{repo.commit}</code>
          </p>
          <div className="repository-counts">
            <div>
              <b>{repo.analyzed}</b>
              <small>{t.dashboard.filesAnalyzed}</small>
            </div>
            <div>
              <b>{repo.discovered}</b>
              <small>{t.dashboard.filesEligible}</small>
            </div>
            <div>
              <b>{repo.excluded}</b>
              <small>{t.dashboard.coverageNotRun}</small>
            </div>
          </div>
          <div className="repo-filter-row">
            <label>
              {t.dashboard.repoFilesHeader}
              <select value={fileFilter} onChange={(e) => setFileFilter(e.target.value)}>
                <option value="all">{t.dashboard.allCategories}</option>
                <option value="analyzed">analyzed</option>
                <option value="excluded">excluded</option>
                <option value="unavailable">unavailable</option>
              </select>
            </label>
          </div>
          <div className="repository-file-list">
            {filteredFiles.slice(0, 30).map((f, idx) => (
              <div key={`${f.file}-${idx}`}>
                <FileCode2 size={16} />
                <span>
                  <bdi>{f.file}</bdi>
                  <small>{f.reason ?? 'static'}</small>
                </span>
                {f.status === 'analyzed' ? (
                  <a href={f.url} target="_blank" rel="noopener noreferrer">
                    {t.common.openSource} ↗
                  </a>
                ) : (
                  <small>{f.status}</small>
                )}
              </div>
            ))}
          </div>
        </section>
      )}

      {secretTools.length > 0 && (
        <section className="card intel-card full">
          <div className="card-heading">
            <h3>
              <Shield size={17} /> {t.dashboard.secretToolsTitle}
            </h3>
          </div>
          <div className="secret-tools-list">
            {secretTools.map((tool) => (
              <div key={tool.tool} className="secret-tool-row">
                <b dir="ltr">{tool.tool}</b>
                <span className={`badge ${tool.state === 'ok' ? 'low' : 'medium'}`}>{tool.state}</span>
                <small>
                  {tool.findings.length} {t.dashboard.secretFindingsCount}
                </small>
              </div>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}

function CheckLedgerSection({ checks }: { checks: AuditCheck[] }) {
  const { t } = useI18n();
  const [filter, setFilter] = useState<'all' | CheckStatus>('all');
  const [query, setQuery] = useState('');
  const [limit, setLimit] = useState(25);

  const needle = query.trim().toLowerCase();
  const visible = checks.filter((c) => {
    if (filter !== 'all' && c.status !== filter) return false;
    if (!needle) return true;
    return [c.title, c.rule, c.file ?? '', c.url, c.evidence].join(' ').toLowerCase().includes(needle);
  });

  const statuses: CheckStatus[] = ['pass', 'fail', 'unavailable', 'not_applicable'];

  return (
    <section className="check-ledger" id="check-ledger">
      <header>
        <div>
          <span>
            <ListChecks size={20} />
          </span>
          <div>
            <h2>{t.dashboard.checkLedgerTitle}</h2>
            <p>{t.dashboard.checkLedgerDesc}</p>
          </div>
        </div>
        <b>{checks.length}</b>
      </header>

      <div className="ledger-tools">
        <label>
          <input
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setLimit(25);
            }}
            placeholder={t.dashboard.checkSearchPlaceholder}
          />
        </label>
        <button
          type="button"
          className="secondary"
          onClick={() =>
            triggerFileDownload(
              JSON.stringify({ total: checks.length, checks }, null, 2),
              'aegis-check-ledger.json',
              'application/json;charset=utf-8',
            )
          }
        >
          <Download size={15} /> {t.dashboard.exportJson} ({checks.length})
        </button>
      </div>

      <div className="ledger-tabs">
        <button
          type="button"
          className={filter === 'all' ? 'active' : ''}
          onClick={() => {
            setFilter('all');
            setLimit(25);
          }}
        >
          {t.dashboard.checkFilterAll} <span>{checks.length}</span>
        </button>
        {statuses.map((st) => {
          const Icon = resolveCheckIcon(st);
          const count = checks.filter((c) => c.status === st).length;
          return (
            <button
              key={st}
              type="button"
              className={filter === st ? `active ${st}` : st}
              onClick={() => {
                setFilter(st);
                setLimit(25);
              }}
            >
              <Icon size={14} /> {t.dashboard.checkStatuses[st]} <span>{count}</span>
            </button>
          );
        })}
      </div>

      <div className="ledger-rows">
        {visible.slice(0, limit).map((c, idx) => {
          const Icon = resolveCheckIcon(c.status);
          return (
            <details key={`${c.id}-${idx}`} className={`ledger-row ${c.status}`}>
              <summary>
                <Icon size={17} />
                <span className="ledger-title">
                  <b>{c.title}</b>
                  <small>
                    {t.categories[c.category]?.label ?? c.category} <span>·</span> <code>{c.rule}</code>
                  </small>
                </span>
                <span className="ledger-state">{t.dashboard.checkStatuses[c.status]}</span>
                <span className="ledger-weight">
                  {t.dashboard.checkWeightLabel} {c.weight}
                </span>
                <ChevronDown size={14} />
              </summary>
              <div className="ledger-evidence">
                <p>{c.evidence}</p>
                <p>{c.recommendation}</p>
                <code dir="ltr">{c.url}</code>
                {c.file && (
                  <p>
                    <bdi>
                      {c.file}:{c.line ?? '—'}
                    </bdi>
                  </p>
                )}
              </div>
            </details>
          );
        })}
      </div>

      {visible.length > limit && (
        <button type="button" className="ledger-more" onClick={() => setLimit((prev) => prev + 25)}>
          +{Math.min(25, visible.length - limit)} <ChevronDown size={15} />
        </button>
      )}
    </section>
  );
}

function OverviewIntelStrip({
  result,
  onOpenIntel,
}: {
  result: ScanResult;
  onOpenIntel: () => void;
}) {
  const { t } = useI18n();
  const subdomains = result.subdomains ?? [];
  const advisories = result.dependencyAudit?.advisories ?? [];
  const maxEpss = advisories.reduce<number | null>(
    (max, a) => (typeof a.epssScore === 'number' && (max === null || a.epssScore > max) ? a.epssScore : max),
    null,
  );
  const findingsMaxEpss = result.findings.reduce<number | null>(
    (max, f) => (typeof f.epssScore === 'number' && (max === null || f.epssScore > max) ? f.epssScore : max),
    maxEpss,
  );

  if (!subdomains.length && !result.threatIntel && !result.dependencyAudit && findingsMaxEpss === null) {
    return null;
  }

  return (
    <section className="overview-intel-strip card">
      <div>
        <small>{t.dashboard.crtshLabel}</small>
        <b>{subdomains.length > 0 ? subdomains.slice(0, 2).map((s) => s.hostname).join(', ') : t.dashboard.noSubdomains}</b>
      </div>
      <div>
        <small>{t.dashboard.urlhausLabel}</small>
        <b>
          {result.threatIntel?.urlhaus
            ? `${result.threatIntel.urlhaus.status} · ${result.threatIntel.urlhaus.matches} ${t.dashboard.matchesFound}`
            : t.common.na}
        </b>
      </div>
      <div>
        <small>{t.dashboard.depSummaryTitle}</small>
        <b>
          {advisories.length} {t.dashboard.depAdvisoriesLabel}
          {findingsMaxEpss !== null ? ` · EPSS ${(findingsMaxEpss * 100).toFixed(1)}%` : ''}
        </b>
      </div>
      <button type="button" className="secondary" onClick={onOpenIntel}>
        {t.dashboard.subViews.intel}
      </button>
    </section>
  );
}

// 6. Main Component
export default function SecurityDashboard({
  scan,
  previousScan,
  projectName,
  preview,
  busy,
  initialSubView = 'summary',
  onSelectFinding,
  onToggleSuppress,
  onRescan,
  onExportMarkdown,
  onGenerateBundlePrompt,
  onCopy,
}: SecurityDashboardProps) {
  const { t, lang } = useI18n();
  const [subView, setSubView] = useState<SubView>(initialSubView);
  const [category, setCategory] = useState('all');
  const [risk, setRisk] = useState('all');
  const [query, setQuery] = useState('');
  const [showSuppressed, setShowSuppressed] = useState(true);
  const [compare, setCompare] = useState(false);
  const [bundlePrompt, setBundlePrompt] = useState('');

  const result = scan.result;
  if (!result) {
    return (
      <section className="analysis-diagnostic">
        <Activity size={28} />
        <h2>{t.dashboard.waitingTitle}</h2>
        <p>{t.dashboard.waitingBody}</p>
      </section>
    );
  }

  const allFindings = sortFindingsBySeverity(result.findings ?? []);
  const visibleFindings = filterFindings(allFindings, category, risk, query, showSuppressed);
  const suppressedCount = allFindings.filter((f) => f.status === 'suppressed').length;
  const previous = previousScan ?? previousComparable([scan], scan);
  const isNewFinding = (f: Finding) =>
    previous ? !previous.result?.findings.some((prev) => prev.id === f.id) : false;

  async function handleBundlePrompt() {
    const activeIds = visibleFindings.filter((f) => f.status !== 'suppressed').map((f) => f.id);
    if (preview) {
      setBundlePrompt(scanRemediationPrompt(scan, activeIds, lang));
      return;
    }
    const text = await onGenerateBundlePrompt(scan, activeIds);
    setBundlePrompt(text);
  }

  return (
    <div className="security-dashboard-root">
      <nav className="result-navigation" aria-label={t.dashboard.ariaLabel}>
        {(['summary', 'issues', 'intel', 'checks'] as const).map((viewId) => (
          <button
            key={viewId}
            type="button"
            className={subView === viewId ? 'selected' : ''}
            aria-current={subView === viewId ? 'page' : undefined}
            onClick={() => setSubView(viewId)}
          >
            {t.dashboard.subViews[viewId]}
            {viewId === 'issues' ? ` (${allFindings.length})` : ''}
          </button>
        ))}
      </nav>

      {subView === 'summary' && (
        <>
          <ScoreOverviewSection
            result={result}
            selectedCategory={category}
            onSelectCategory={(cat) => {
              setCategory((prev) => (prev === cat ? 'all' : cat));
              setRisk('all');
              setSubView('issues');
            }}
            onRescan={onRescan}
          />
          <OverviewIntelStrip result={result} onOpenIntel={() => setSubView('intel')} />
        </>
      )}

      {subView === 'issues' && (
        <>
          <div className="section-line">
            <h2>
              {t.dashboard.findingsSectionTitle} <span>{t.dashboard.findingsSectionEyebrow}</span>
            </h2>
            <div className="export-actions-row">
              <button
                type="button"
                className="secondary"
                onClick={() =>
                  triggerFileDownload(
                    buildJsonExport(scan),
                    `aegis-${scan.id.slice(0, 8)}.json`,
                    'application/json;charset=utf-8',
                  )
                }
              >
                <Download size={14} /> {t.dashboard.exportJson}
              </button>
              <button
                type="button"
                className="secondary"
                onClick={() =>
                  triggerFileDownload(
                    buildSarifExport(scan),
                    `aegis-${scan.id.slice(0, 8)}.sarif.json`,
                    'application/sarif+json;charset=utf-8',
                  )
                }
              >
                <Download size={14} /> {t.dashboard.exportSarif}
              </button>
              <button
                type="button"
                className="secondary"
                disabled={!!busy}
                onClick={() => void onExportMarkdown(scan)}
              >
                <Download size={14} /> {t.dashboard.exportMarkdown}
              </button>
              <button
                type="button"
                className="primary"
                disabled={!!busy || !['completed', 'partial'].includes(scan.status)}
                onClick={() => void handleBundlePrompt()}
              >
                <Sparkles size={14} /> {t.dashboard.exportBundlePrompt}
              </button>
            </div>
          </div>

          <section className="report-layout">
            <div className="findings-card">
              <div className="card-header">
                <div>
                  <span className="project-letter">{projectName[0] ?? 'A'}</span>
                  <div>
                    <h3>{projectName}</h3>
                    <span className="ltr muted small">{result.scope}</span>
                  </div>
                </div>
                <span className={`status ${scan.status === 'completed' ? 'complete' : 'pending'}`}>
                  <i />
                  {t.scanStatus[scan.status]}
                </span>
              </div>

              <div className="report-toolbar">
                <div className="search-field">
                  <Search size={16} />
                  <input
                    placeholder={t.dashboard.searchPlaceholder}
                    aria-label={t.dashboard.searchAria}
                    value={query}
                    onChange={(e) => setQuery(e.target.value)}
                  />
                </div>
                <select
                  aria-label={t.dashboard.severityFilterAria}
                  value={risk}
                  onChange={(e) => setRisk(e.target.value)}
                >
                  <option value="all">{t.severity.all}</option>
                  {SEVERITY_ORDER.map((sev) => (
                    <option key={sev} value={sev}>
                      {t.severity[sev]}
                    </option>
                  ))}
                </select>
                <button
                  type="button"
                  className="secondary"
                  onClick={() => setShowSuppressed((prev) => !prev)}
                >
                  {showSuppressed ? <EyeOff size={14} /> : <Eye size={14} />}
                  {showSuppressed ? t.dashboard.hideSuppressed : t.dashboard.showSuppressed} ({suppressedCount})
                </button>
              </div>

              <div className="category-tabs">
                <button
                  type="button"
                  className={category === 'all' ? 'selected' : ''}
                  onClick={() => setCategory('all')}
                >
                  {t.dashboard.allCategories} <span>{allFindings.length}</span>
                </button>
                {(Object.keys(t.categories) as Array<keyof typeof t.categories>)
                  .filter((k): k is SecurityCategory => k !== 'all')
                  .map((catId) => (
                    <button
                      key={catId}
                      type="button"
                      className={category === catId ? 'selected' : ''}
                      onClick={() => setCategory(catId)}
                    >
                      {t.categories[catId].label}
                    </button>
                  ))}
              </div>

              {visibleFindings.length > 0 ? (
                <div className="findings-list">
                  {visibleFindings.map((f) => (
                    <FindingRow
                      key={f.id}
                      finding={f}
                      isNew={compare && isNewFinding(f)}
                      preview={preview}
                      busy={busy}
                      onOpen={() => onSelectFinding(f)}
                      onToggleSuppress={() => void onToggleSuppress(f)}
                    />
                  ))}
                </div>
              ) : (
                <div className="small-empty">
                  {['running', 'queued'].includes(scan.status)
                    ? t.dashboard.emptyRunning
                    : t.dashboard.emptyFiltered}
                </div>
              )}

              <div className="table-footer">
                <span>
                  {t.dashboard.showingCount} {visibleFindings.length} / {allFindings.length}
                </span>
                <button
                  type="button"
                  onClick={() => setCompare((prev) => !prev)}
                  disabled={!previous}
                >
                  {t.dashboard.comparePrevious} <Layers size={14} />
                </button>
              </div>
            </div>

            <aside className="coverage-card">
              <div className="card-heading">
                <h3>{t.dashboard.coverageCardTitle}</h3>
                <ShieldCheck size={18} />
              </div>
              <p>{t.dashboard.coverageCardDesc}</p>
              <div className="coverage-summary">
                <span>{result.repository?.analyzed ?? result.pages.length}</span>
                <div>
                  <b>{result.repository ? t.dashboard.filesAnalyzed : t.dashboard.pagesCollected}</b>
                  <small>{result.repository ? t.dashboard.collectionFootRepo : t.dashboard.collectionFootUrl}</small>
                </div>
              </div>
              <div className="coverage-list">
                {result.coverage.map((cov) => (
                  <div key={cov.id}>
                    <div>
                      <span>{t.categories[cov.id]?.label ?? cov.label}</span>
                      <span className={cov.status === 'partial' ? 'covered' : 'not-covered'}>
                        {cov.status === 'partial' ? t.dashboard.coveragePartial : t.dashboard.coverageNotRun}
                      </span>
                    </div>
                    <details>
                      <summary>{t.dashboard.coverageDetails}</summary>
                      <p>{cov.detail}</p>
                    </details>
                  </div>
                ))}
              </div>
              <div className="coverage-footnote">
                <Info size={15} />
                <span>{t.dashboard.coverageFootnote}</span>
              </div>
            </aside>
          </section>

          {compare && previous && (
            <section className="comparison card">
              <div>
                <h3>{t.dashboard.compareTitle}</h3>
                <p>{t.dashboard.compareDesc}</p>
              </div>
              <div className="comparison-values">
                <span>
                  <b>{allFindings.filter(isNewFinding).length}</b> {t.dashboard.compareNew}
                </span>
                <span>
                  <b>{allFindings.filter((f) => !isNewFinding(f)).length}</b> {t.dashboard.comparePersisted}
                </span>
                <span>
                  <b>
                    {(previous.result?.findings ?? []).filter(
                      (prev) => !allFindings.some((f) => f.id === prev.id),
                    ).length}
                  </b>{' '}
                  {t.dashboard.compareMissing}
                </span>
              </div>
            </section>
          )}

          {bundlePrompt && (
            <section className="generated-prompt card">
              <div>
                <h3>{t.dashboard.bundlePromptTitle}</h3>
                {onCopy && (
                  <button type="button" className="secondary" onClick={() => void onCopy(bundlePrompt)}>
                    <Copy size={15} /> {t.common.copy}
                  </button>
                )}
                <button
                  type="button"
                  className="secondary"
                  onClick={() =>
                    triggerFileDownload(bundlePrompt, `aegis-fix-prompt-${scan.id.slice(0, 8)}.md`)
                  }
                >
                  <Download size={15} /> {t.common.download}
                </button>
              </div>
              <textarea readOnly aria-label={t.dashboard.bundlePromptTitle} rows={14} value={bundlePrompt} />
              <p>{t.dashboard.bundlePromptHint}</p>
            </section>
          )}
        </>
      )}

      {subView === 'intel' && <IntelAndDepsSection result={result} />}
      {subView === 'checks' && <CheckLedgerSection checks={result.checks ?? []} />}

      <div className="engine-strip">
        <span>
          <Terminal size={14} /> {result.engine}
        </span>
        <span>
          <Clock size={14} /> {new Intl.DateTimeFormat(lang, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }).format(scan.updated_at)}
        </span>
        <details>
          <summary>{result.errors.length} warnings</summary>
          {result.errors.map((err, idx) => (
            <p key={idx}>{err}</p>
          ))}
        </details>
      </div>
    </div>
  );
}
