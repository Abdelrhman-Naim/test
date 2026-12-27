'use client';

// 1. Imports
import { useState } from 'react';
import {
  CheckCircle2,
  ChevronDown,
  Clock,
  Download,
  ListChecks,
  MinusCircle,
  XCircle,
} from 'lucide-react';
import { triggerFileDownload } from '@/lib/exporters';
import { useI18n } from '@/lib/i18n';
import type { AuditCheck, CheckStatus } from '@/lib/types';

// 2. Config / Constants
const PAGE_SIZE = 25;
const CHECK_STATUSES: CheckStatus[] = ['pass', 'fail', 'unavailable', 'not_applicable'];

// 3. Types
export type CheckLedgerSectionProps = {
  checks: AuditCheck[];
};

// 4. Helpers / Hooks
function resolveCheckIcon(status: CheckStatus) {
  if (status === 'pass') return CheckCircle2;
  if (status === 'fail') return XCircle;
  if (status === 'unavailable') return Clock;
  return MinusCircle;
}

// 5. Sub-components
function LedgerCheckRow({ check }: { check: AuditCheck }) {
  const { t } = useI18n();
  const Icon = resolveCheckIcon(check.status);

  return (
    <details className={`ledger-row ${check.status}`}>
      <summary>
        <Icon size={17} />
        <span className="ledger-title">
          <b>{check.title}</b>
          <small>
            {t.categories[check.category]?.label ?? check.category} <span>·</span>{' '}
            <code>{check.rule}</code>
          </small>
        </span>
        <span className="ledger-state">{t.dashboard.checkStatuses[check.status]}</span>
        <span className="ledger-weight">
          {t.dashboard.checkWeightLabel} {check.weight}
        </span>
        <ChevronDown size={14} />
      </summary>
      <div className="ledger-evidence">
        <p>{check.evidence}</p>
        <p>{check.recommendation}</p>
        <code dir="ltr">{check.url}</code>
        {check.file && (
          <p>
            <bdi>
              {check.file}:{check.line ?? '—'}
            </bdi>
          </p>
        )}
      </div>
    </details>
  );
}

// 6. Main Component
export default function CheckLedgerSection({ checks }: CheckLedgerSectionProps) {
  const { t } = useI18n();
  const [filter, setFilter] = useState<'all' | CheckStatus>('all');
  const [query, setQuery] = useState('');
  const [limit, setLimit] = useState(PAGE_SIZE);

  const needle = query.trim().toLowerCase();
  const visible = checks.filter((c) => {
    if (filter !== 'all' && c.status !== filter) return false;
    if (!needle) return true;
    return [c.title, c.rule, c.file ?? '', c.url, c.evidence]
      .join(' ')
      .toLowerCase()
      .includes(needle);
  });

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
              setLimit(PAGE_SIZE);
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
              'kestrel-check-ledger.json',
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
            setLimit(PAGE_SIZE);
          }}
        >
          {t.dashboard.checkFilterAll} <span>{checks.length}</span>
        </button>
        {CHECK_STATUSES.map((st) => {
          const Icon = resolveCheckIcon(st);
          const count = checks.filter((c) => c.status === st).length;
          return (
            <button
              key={st}
              type="button"
              className={filter === st ? `active ${st}` : st}
              onClick={() => {
                setFilter(st);
                setLimit(PAGE_SIZE);
              }}
            >
              <Icon size={14} /> {t.dashboard.checkStatuses[st]} <span>{count}</span>
            </button>
          );
        })}
      </div>

      <div className="ledger-rows">
        {visible.slice(0, limit).map((c, idx) => (
          <LedgerCheckRow key={`${c.id}-${idx}`} check={c} />
        ))}
      </div>

      {visible.length > limit && (
        <button
          type="button"
          className="ledger-more"
          onClick={() => setLimit((prev) => prev + PAGE_SIZE)}
        >
          +{Math.min(PAGE_SIZE, visible.length - limit)} <ChevronDown size={15} />
        </button>
      )}
    </section>
  );
}
