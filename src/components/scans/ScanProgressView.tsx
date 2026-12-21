'use client';

// 1. Imports
import {
  Activity,
  ArrowUpLeft,
  ArrowUpRight,
  CheckCircle2,
  Clock,
  FileCode2,
  Globe,
  LoaderCircle,
  TriangleAlert,
} from 'lucide-react';
import { useI18n, type Dictionary } from '@/lib/i18n';
import type { CrawlState, Scan, ScanEvent, ScanResult } from '@/lib/types';

// 2. Config / Constants
const TIME_OPTIONS: Intl.DateTimeFormatOptions = {
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
};

// 3. Types
export type ScanProgressViewProps = {
  scan?: Scan;
  workerOnline: boolean;
  onResults: () => void;
  onCancel: () => void;
};

// 4. Helpers / Hooks
function resolveHeaderTitle(scan: Scan | undefined, t: Dictionary): string {
  if (!scan) return t.progress.titleEmpty;
  if (scan.status === 'queued') return t.progress.titleQueued;
  if (scan.status === 'running') return t.progress.titleRunning;
  if (scan.status === 'completed') return t.progress.titleCompleted;
  if (scan.status === 'partial') return t.progress.titlePartial;
  if (scan.status === 'cancelled') return t.progress.titleCancelled;
  return t.progress.titleFailed;
}

function resolvePhaseLabel(
  phase: ScanEvent['phase'],
  isRepo: boolean,
  phases: Dictionary['progress']['phases'],
): string {
  if (phase === 'discovery') return isRepo ? phases.discoveryRepo : phases.discoveryUrl;
  if (phase === 'fetch') return isRepo ? phases.fetchRepo : phases.fetchUrl;
  if (phase === 'analyze') return phases.analyze;
  if (phase === 'asset') return phases.asset;
  return phases.complete;
}

function resolveEventStatusLabel(
  status: ScanEvent['status'],
  labels: Dictionary['progress']['eventStatus'],
): string {
  if (status === 'done') return labels.done;
  if (status === 'warning') return labels.warning;
  return labels.running;
}

function resolveStopLabel(
  reason: CrawlState['stopReason'],
  stops: Dictionary['progress']['crawlSummary']['stops'],
  inProgress: string,
): string {
  if (!reason) return inProgress;
  return stops[reason] ?? inProgress;
}

function formatTime(at: number, lang: 'en' | 'ar'): string {
  return new Intl.DateTimeFormat(lang, TIME_OPTIONS).format(at);
}

// 5. Sub-components
function ProgressOrb({ active, status }: { active: boolean; status: Scan['status'] }) {
  if (active) return <LoaderCircle className="spin" size={24} />;
  if (status === 'completed') return <CheckCircle2 size={24} />;
  return <TriangleAlert size={24} />;
}

function EventStatusIcon({ status }: { status: ScanEvent['status'] }) {
  if (status === 'warning') return <TriangleAlert size={16} />;
  if (status === 'done') return <CheckCircle2 size={16} />;
  return <FileCode2 size={16} />;
}

function CrawlSummaryBox({ result }: { result?: ScanResult | null }) {
  const { t } = useI18n();
  const crawl = result?.crawl;
  if (!crawl) return null;

  const cs = t.progress.crawlSummary;
  const stopText = resolveStopLabel(crawl.stopReason, cs.stops, cs.inProgress);

  return (
    <section className="crawl-summary">
      <header>
        <div>
          <Globe size={18} />
          <h3>{cs.title}</h3>
        </div>
        <b>{stopText}</b>
      </header>
      <div className="crawl-numbers">
        <div>
          <strong>{result?.collection?.discovered ?? 0}</strong>
          <span>{cs.discovered}</span>
        </div>
        <div>
          <strong>{result?.pages.length ?? 0}</strong>
          <span>{cs.fetched}</span>
        </div>
        <div>
          <strong>{crawl.remaining}</strong>
          <span>{cs.remaining}</span>
        </div>
        <div>
          <strong>{crawl.failed}</strong>
          <span>{cs.failed}</span>
        </div>
        <div>
          <strong>{crawl.skipped}</strong>
          <span>{cs.skipped}</span>
        </div>
        <div>
          <strong>{crawl.sitemaps}</strong>
          <span>{cs.sitemaps}</span>
        </div>
      </div>
      <p>{cs.limitNote}</p>
      {crawl.discoveryWarnings.map((w, idx) => (
        <p key={idx} className="crawl-warning">
          {w}
        </p>
      ))}
    </section>
  );
}

function EventTimeline({
  events,
  isRepo,
  queued,
  running,
}: {
  events: ScanEvent[];
  isRepo: boolean;
  queued: boolean;
  running: boolean;
}) {
  const { t, lang } = useI18n();

  if (!events.length) {
    let emptyText = t.progress.emptyLegacy;
    if (queued) emptyText = t.progress.emptyQueued;
    else if (running) emptyText = t.progress.emptyRunning;
    return <div className="activity-empty">{emptyText}</div>;
  }

  return (
    <ol>
      {events.map((ev) => (
        <li key={ev.id} className={`event-${ev.status}`}>
          <span className="event-icon">
            <EventStatusIcon status={ev.status} />
          </span>
          <div>
            <small>
              {resolvePhaseLabel(ev.phase, isRepo, t.progress.phases)} ·{' '}
              {resolveEventStatusLabel(ev.status, t.progress.eventStatus)}
            </small>
            <p>{ev.message}</p>
            {ev.url && <code dir="ltr">{ev.url}</code>}
          </div>
          <time>{formatTime(ev.at, lang)}</time>
        </li>
      ))}
    </ol>
  );
}

// 6. Main Component
export default function ScanProgressView({
  scan,
  workerOnline,
  onResults,
  onCancel,
}: ScanProgressViewProps) {
  const { t, lang, dir } = useI18n();
  const UpArrow = dir === 'rtl' ? ArrowUpLeft : ArrowUpRight;

  const running = scan?.status === 'running';
  const queued = scan?.status === 'queued';
  const active = running || queued;
  const isRepo = scan?.kind === 'repository';
  const events = scan?.result?.events ?? [];
  const latest = events.at(-1);
  const current = latest?.status === 'running' ? latest : undefined;

  return (
    <section className="activity-center" aria-label={t.progress.ariaLabel}>
      <header>
        <div className="section-kicker">
          <Activity size={15} /> {t.progress.kicker}
        </div>
        <h2>{resolveHeaderTitle(scan, t)}</h2>
        <p>{t.progress.subtitle}</p>
      </header>

      {scan ? (
        <>
          <div className="activity-now" role="status">
            <span className={active ? 'activity-orb is-active' : 'activity-orb'}>
              <ProgressOrb active={active} status={scan.status} />
            </span>
            <div>
              <small>{active ? t.progress.nowLabel : t.progress.lastStateLabel}</small>
              <h3>{scan.stage}</h3>
              {current && active && (
                <p>
                  {resolvePhaseLabel(current.phase, isRepo, t.progress.phases)}{' '}
                  {current.url && <bdi>{current.url}</bdi>}
                </p>
              )}
              <span className="activity-update">
                <Clock size={13} /> {t.progress.updatedAt} {formatTime(scan.updated_at, lang)}
              </span>
            </div>
            {active ? (
              <button type="button" className="secondary" onClick={onCancel}>
                {t.progress.cancelBtn}
              </button>
            ) : (
              scan.result && (
                <button type="button" className="primary" onClick={onResults}>
                  {t.progress.viewResultsBtn} <UpArrow size={16} />
                </button>
              )
            )}
          </div>

          {active && !workerOnline && (
            <p className="activity-warning">
              <TriangleAlert size={16} /> {t.progress.workerOfflineWarning}
            </p>
          )}

          <div className="activity-counts">
            <div>
              <b>{scan.result?.repository?.analyzed ?? scan.result?.pages.length ?? 0}</b>
              <span>{isRepo ? t.progress.countAnalyzedFiles : t.progress.countFetchedPages}</span>
            </div>
            <div>
              <b>{scan.result?.checks?.length ?? 0}</b>
              <span>{t.progress.countChecks}</span>
            </div>
            <div>
              <b>{scan.result?.findings.length ?? 0}</b>
              <span>{t.progress.countFindings}</span>
            </div>
            <div>
              <b>{scan.result?.repository?.pending ?? scan.result?.collection?.scriptSuccesses ?? 0}</b>
              <span>{isRepo ? t.progress.countPendingFiles : t.progress.countScripts}</span>
            </div>
          </div>

          <CrawlSummaryBox result={scan.result} />

          <div className="activity-log">
            <div className="activity-log-title">
              <h3>{t.progress.timelineTitle}</h3>
              <span>
                {events.length} {t.progress.eventsCount}
              </span>
            </div>
            <EventTimeline events={events} isRepo={isRepo} queued={queued} running={running} />
          </div>
        </>
      ) : (
        <div className="activity-empty">
          <Activity size={30} />
          <h3>{t.progress.emptyNoneTitle}</h3>
          <p>{t.progress.emptyNoneBody}</p>
        </div>
      )}
    </section>
  );
}
