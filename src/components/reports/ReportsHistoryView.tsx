'use client';

// 1. Imports
import { DirectionArrow, formatDate } from '@/components/shared/ui-helpers';
import { useI18n } from '@/lib/i18n';
import type { Scan } from '@/lib/types';

// 2. Config / Constants
const FALLBACK_CELL = '—';

// 3. Types
export type ReportsHistoryViewProps = {
  scans: Scan[];
  projectName: (id: string) => string;
  onOpenScan: (scanId: string) => void;
};

// 4. Helpers / Hooks
function resolveScanItemCount(scan: Scan): string | number {
  return scan.result?.repository?.analyzed ?? scan.result?.pages.length ?? FALLBACK_CELL;
}

// 5. Sub-components
function ReportRow({
  scan,
  name,
  onOpen,
}: {
  scan: Scan;
  name: string;
  onOpen: () => void;
}) {
  const { t, lang, dir } = useI18n();
  const demoSuffix = scan.is_demo ? ` · ${t.reports.demoTag}` : '';

  return (
    <tr>
      <td>
        <b>{name}</b>
        <small>
          {formatDate(scan.created_at, lang)}
          {demoSuffix}
        </small>
      </td>
      <td>{t.scanStatus[scan.status]}</td>
      <td>{resolveScanItemCount(scan)}</td>
      <td>{scan.result?.findings.length ?? FALLBACK_CELL}</td>
      <td>
        <button type="button" className="text-button" onClick={onOpen}>
          {t.reports.openResults} <DirectionArrow dir={dir} kind="up" size={15} />
        </button>
      </td>
    </tr>
  );
}

// 6. Main Component
export default function ReportsHistoryView({
  scans,
  projectName,
  onOpenScan,
}: ReportsHistoryViewProps) {
  const { t } = useI18n();

  return (
    <section className="history-card">
      <header>
        <div>
          <h2>{t.reports.title}</h2>
          <p>{t.reports.subtitle}</p>
        </div>
        <span>
          {scans.length} {t.reports.countSuffix}
        </span>
      </header>
      {scans.length > 0 ? (
        <div className="table-scroll">
          <table>
            <thead>
              <tr>
                <th>{t.reports.colProjectDate}</th>
                <th>{t.reports.colStatus}</th>
                <th>{t.reports.colPages}</th>
                <th>{t.reports.colFindings}</th>
                <th>{t.reports.colAction}</th>
              </tr>
            </thead>
            <tbody>
              {scans.map((s) => (
                <ReportRow
                  key={s.id}
                  scan={s}
                  name={projectName(s.project_id)}
                  onOpen={() => onOpenScan(s.id)}
                />
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="activity-empty">{t.reports.empty}</div>
      )}
    </section>
  );
}
