'use client';

// 1. Imports
import { useState } from 'react';
import { Activity, Clock, Terminal } from 'lucide-react';
import { formatDate } from '@/components/shared/ui-helpers';
import { useI18n } from '@/lib/i18n';
import type { Finding, Scan, ScanResult } from '@/lib/types';
import CheckLedgerSection from './CheckLedgerSection';
import IntelAndDepsSection from './IntelAndDepsSection';
import IssuesAndFixesSection from './IssuesAndFixesSection';
import ScanDiffCard from './ScanDiffCard';
import ScoreOverviewSection from './ScoreOverviewSection';

// 2. Config / Constants
const SUB_VIEWS = ['summary', 'issues', 'intel', 'checks'] as const;

// 3. Types
type SubView = (typeof SUB_VIEWS)[number];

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
  onGenerateBundlePrompt: (scan: Scan, findingIds: string[]) => Promise<string | null>;
  onCopy?: (text: string) => Promise<void>;
};

// 4. Helpers / Hooks
function findHighestEpss(result: ScanResult): number | null {
  const advisoryMax = (result.dependencyAudit?.advisories ?? []).reduce<number | null>(
    (max, a) =>
      typeof a.epssScore === 'number' && (max === null || a.epssScore > max) ? a.epssScore : max,
    null,
  );
  return result.findings.reduce<number | null>(
    (max, f) =>
      typeof f.epssScore === 'number' && (max === null || f.epssScore > max) ? f.epssScore : max,
    advisoryMax,
  );
}

// 5. Sub-components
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
  const maxEpss = findHighestEpss(result);

  if (!subdomains.length && !result.threatIntel && !result.dependencyAudit && maxEpss === null) {
    return null;
  }

  return (
    <section className="overview-intel-strip card">
      <div>
        <small>{t.dashboard.crtshLabel}</small>
        <b>
          {subdomains.length > 0
            ? subdomains
                .slice(0, 2)
                .map((s) => s.hostname)
                .join(', ')
            : t.dashboard.noSubdomains}
        </b>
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
          {maxEpss !== null ? ` · EPSS ${(maxEpss * 100).toFixed(1)}%` : ''}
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

  const totalFindings = result.findings?.length ?? 0;

  return (
    <div className="security-dashboard-root">
      <nav className="result-navigation" aria-label={t.dashboard.ariaLabel}>
        {SUB_VIEWS.map((viewId) => (
          <button
            key={viewId}
            type="button"
            className={subView === viewId ? 'selected' : ''}
            aria-current={subView === viewId ? 'page' : undefined}
            onClick={() => setSubView(viewId)}
          >
            {t.dashboard.subViews[viewId]}
            {viewId === 'issues' ? ` (${totalFindings})` : ''}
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
              setSubView('issues');
            }}
            onRescan={onRescan}
          />
          <OverviewIntelStrip result={result} onOpenIntel={() => setSubView('intel')} />
          {previousScan && (
            <ScanDiffCard
              current={scan}
              previous={previousScan}
              lang={lang}
              onSelectFinding={onSelectFinding}
            />
          )}
        </>
      )}

      {subView === 'issues' && (
        <IssuesAndFixesSection
          scan={scan}
          result={result}
          previous={previousScan}
          projectName={projectName}
          preview={preview}
          busy={busy}
          category={category}
          onCategory={setCategory}
          onSelectFinding={onSelectFinding}
          onToggleSuppress={onToggleSuppress}
          onExportMarkdown={onExportMarkdown}
          onGenerateBundlePrompt={onGenerateBundlePrompt}
          onCopy={onCopy}
        />
      )}

      {subView === 'intel' && <IntelAndDepsSection result={result} />}
      {subView === 'checks' && <CheckLedgerSection checks={result.checks ?? []} />}

      <div className="engine-strip">
        <span>
          <Terminal size={14} /> {result.engine}
        </span>
        <span>
          <Clock size={14} /> {formatDate(scan.updated_at, lang)}
        </span>
        <details>
          <summary>
            {result.errors.length} {t.dashboard.warningsCountLabel}
          </summary>
          {result.errors.map((err, idx) => (
            <p key={idx}>{err}</p>
          ))}
        </details>
      </div>
    </div>
  );
}
