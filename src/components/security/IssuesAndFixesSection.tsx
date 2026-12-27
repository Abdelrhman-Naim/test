'use client';

// 1. Imports
import { useState } from 'react';
import {
  Copy,
  Download,
  Eye,
  EyeOff,
  FileCode2,
  Info,
  Layers,
  RotateCcw,
  Search,
  Shield,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import KestrelSelect from '@/components/shared/KestrelSelect';
import { DirectionArrow } from '@/components/shared/ui-helpers';
import { buildJsonExport, buildSarifExport, triggerFileDownload } from '@/lib/exporters';
import { useI18n } from '@/lib/i18n';
import { scanRemediationPrompt } from '@/lib/prompts';
import type { Finding, Scan, ScanResult, SecurityCategory, Severity } from '@/lib/types';

// 2. Config / Constants
const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

// 3. Types
export type IssuesAndFixesSectionProps = {
  scan: Scan;
  result: ScanResult;
  previous?: Scan;
  projectName: string;
  preview: boolean;
  busy: string;
  category: string;
  onCategory: (cat: string) => void;
  onSelectFinding: (finding: Finding) => void;
  onToggleSuppress: (finding: Finding) => Promise<void>;
  onExportMarkdown: (scan: Scan) => Promise<void>;
  onGenerateBundlePrompt: (scan: Scan, findingIds: string[]) => Promise<string | null>;
  onCopy?: (text: string) => Promise<void>;
};

// 4. Helpers / Hooks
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
    const haystack = [
      f.title,
      f.rule,
      f.cweId ?? '',
      f.owaspCategory ?? '',
      f.evidence,
      f.url,
      f.file ?? '',
    ]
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

// 5. Sub-components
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
  const suppressed = finding.status === 'suppressed';
  const catLabel = t.categories[finding.category]?.label ?? finding.category;
  const epssPct =
    typeof finding.epssScore === 'number' ? `${(finding.epssScore * 100).toFixed(1)}%` : null;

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
        <DirectionArrow dir={dir} kind="chevron" size={16} className="muted" />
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

function CoverageAside({ result }: { result: ScanResult }) {
  const { t } = useI18n();
  return (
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
  );
}

// 6. Main Component
export default function IssuesAndFixesSection({
  scan,
  result,
  previous,
  projectName,
  preview,
  busy,
  category,
  onCategory,
  onSelectFinding,
  onToggleSuppress,
  onExportMarkdown,
  onGenerateBundlePrompt,
  onCopy,
}: IssuesAndFixesSectionProps) {
  const { t, lang } = useI18n();
  const [risk, setRisk] = useState('all');
  const [query, setQuery] = useState('');
  const [showSuppressed, setShowSuppressed] = useState(true);
  const [compare, setCompare] = useState(false);
  const [bundlePrompt, setBundlePrompt] = useState('');

  const allFindings = [...(result.findings ?? [])].sort(
    (a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity),
  );
  const visibleFindings = filterFindings(allFindings, category, risk, query, showSuppressed);
  const suppressedCount = allFindings.filter((f) => f.status === 'suppressed').length;
  const isNewFinding = (f: Finding) =>
    previous ? !previous.result?.findings.some((prev) => prev.id === f.id) : false;

  async function handleBundlePrompt() {
    const activeIds = visibleFindings.filter((f) => f.status !== 'suppressed').map((f) => f.id);
    if (preview) {
      setBundlePrompt(scanRemediationPrompt(scan, activeIds, lang));
      return;
    }
    const text = await onGenerateBundlePrompt(scan, activeIds);
    if (text !== null) {
      setBundlePrompt(text);
    }
  }

  return (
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
                `kestrel-${scan.id.slice(0, 8)}.json`,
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
                `kestrel-${scan.id.slice(0, 8)}.sarif.json`,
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
            <KestrelSelect
              ariaLabel={t.dashboard.severityFilterAria}
              value={risk}
              onChange={(val) => setRisk(val)}
              options={[
                { value: 'all', label: t.severity.all },
                ...SEVERITY_ORDER.map((sev) => ({
                  value: sev,
                  label: t.severity[sev],
                })),
              ]}
            />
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
              onClick={() => onCategory('all')}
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
                  onClick={() => onCategory(catId)}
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
            <button type="button" onClick={() => setCompare((prev) => !prev)} disabled={!previous}>
              {t.dashboard.comparePrevious} <Layers size={14} />
            </button>
          </div>
        </div>

        <CoverageAside result={result} />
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
                triggerFileDownload(bundlePrompt, `kestrel-fix-prompt-${scan.id.slice(0, 8)}.md`)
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
  );
}
