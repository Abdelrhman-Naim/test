'use client';

// 1. Imports
import React, { useCallback, useEffect, useState } from 'react';
import {
  ArrowUpLeft,
  ArrowUpRight,
  Code2,
  GitBranch,
  Info,
  LoaderCircle,
  Network,
  Plus,
  ScanLine,
  Shield,
  ShieldCheck,
} from 'lucide-react';
import ApiTestPanel from '@/components/api-test-panel';
import AuthScreen from '@/components/auth/AuthScreen';
import AppShell, { BrandLogo } from '@/components/layout/AppShell';
import Modal from '@/components/modal';
import ProjectsView from '@/components/projects/ProjectsView';
import VerifyDomainModal from '@/components/projects/VerifyDomainModal';
import RepositoryPanel from '@/components/repository-panel';
import NewScanModal, { type NewScanPayload } from '@/components/scans/NewScanModal';
import ScanProgressView from '@/components/scans/ScanProgressView';
import FindingDetailModal from '@/components/security/FindingDetailModal';
import SecurityDashboard from '@/components/security/SecurityDashboard';
import type { ApiConfigInfo } from '@/lib/api-tests';
import {
  api,
  ApiError,
  exportScanMarkdown,
  generateScanPrompt,
  getScanStatus,
  restoreFinding,
  suppressFinding,
} from '@/lib/client-api';
import { previousComparable } from '@/lib/comparison';
import { triggerFileDownload } from '@/lib/exporters';
import { I18nProvider, useI18n, type AppTab } from '@/lib/i18n';
import { markdownReport } from '@/lib/prompts';
import { selectedScan as chooseScan } from '@/lib/scan-selection';
import type { Finding, Project, RepositoryLink, Scan } from '@/lib/types';

// 2. Config / Constants
const POLL_INTERVAL_MS = 3000;
const ACTIVE_STATUSES = new Set<Scan['status']>(['queued', 'running']);

// 3. Types
export type State = {
  user: { id: string; email: string };
  projects: Project[];
  repositories?: RepositoryLink[];
  apiConfigs?: ApiConfigInfo[];
  scans: Scan[];
  workerOnline: boolean;
  worker?: {
    online: boolean;
    compatible: boolean;
    version: string | null;
    mode: string;
    detail: string;
  };
  ai: {
    provider: string;
    model: string;
    vision: boolean;
    patch: boolean;
  };
};

// 4. Helpers / Hooks
function formatDate(ts: number, lang: 'en' | 'ar'): string {
  return new Intl.DateTimeFormat(lang, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  }).format(ts);
}

function mergeScanStatus(
  scans: Scan[],
  scanId: string,
  patch: Awaited<ReturnType<typeof getScanStatus>>,
): Scan[] {
  return scans.map((s) => {
    if (s.id !== scanId) return s;
    const baseResult = s.result ?? {
      findings: [],
      services: [],
      coverage: [],
      pages: [],
      errors: [],
      scope: '',
      engine: 'aegis-serverless@0.12.0',
    };
    return {
      ...s,
      status: patch.status,
      stage: patch.stage,
      updated_at: patch.updated_at,
      error: patch.error,
      result: { ...baseResult, events: patch.events },
    };
  });
}

// 5. Sub-components
function ReportsHistoryView({
  scans,
  projectName,
  onOpenScan,
}: {
  scans: Scan[];
  projectName: (id: string) => string;
  onOpenScan: (scanId: string) => void;
}) {
  const { t, lang, dir } = useI18n();
  const UpArrow = dir === 'rtl' ? ArrowUpLeft : ArrowUpRight;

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
                <tr key={s.id}>
                  <td>
                    <b>{projectName(s.project_id)}</b>
                    <small>
                      {formatDate(s.created_at, lang)}
                      {s.is_demo ? ` · ${t.reports.demoTag}` : ''}
                    </small>
                  </td>
                  <td>{t.scanStatus[s.status]}</td>
                  <td>{s.result?.repository?.analyzed ?? s.result?.pages.length ?? '—'}</td>
                  <td>{s.result?.findings.length ?? '—'}</td>
                  <td>
                    <button type="button" className="text-button" onClick={() => onOpenScan(s.id)}>
                      {t.reports.openResults} <UpArrow size={15} />
                    </button>
                  </td>
                </tr>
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

function ServicesView({
  scan,
  projectName,
  onPickReport,
  onDemo,
}: {
  scan?: Scan;
  projectName: string;
  onPickReport: () => void;
  onDemo: () => void;
}) {
  const { t, lang, dir } = useI18n();
  const UpArrow = dir === 'rtl' ? ArrowUpLeft : ArrowUpRight;
  const services = scan?.result?.services ?? [];

  function statusLabel(status: 'observed_reference' | 'observed_request' | 'blocked_request'): string {
    if (status === 'observed_request') return t.services.statusObservedRequest;
    if (status === 'blocked_request') return t.services.statusBlockedRequest;
    return t.services.statusObservedRef;
  }

  return (
    <>
      <section className="selected-scan">
        <div>
          <span className="section-kicker">{t.services.kicker}</span>
          <h2>{scan ? projectName : t.services.noScan}</h2>
          <p>{scan ? formatDate(scan.created_at, lang) : t.services.noScanHint}</p>
        </div>
        <button type="button" className="secondary" onClick={onPickReport}>
          {t.services.pickOtherBtn} <UpArrow size={16} />
        </button>
      </section>

      <div className="alert info">
        <Info size={18} />
        <span>{t.services.infoBanner}</span>
      </div>

      {services.length > 0 ? (
        <div className="services-grid">
          {services.map((svc) => (
            <article key={svc.origin} className="service-card">
              <span className="service-icon">
                <Network size={25} />
              </span>
              <div>
                <h3>{svc.type}</h3>
                <p dir="ltr">{svc.origin}</p>
              </div>
              <span className="status pending">{statusLabel(svc.status)}</span>
              <div className="service-details">
                <small>{t.services.sourceLabel}</small>
                <code>{svc.source}</code>
                <small>{t.services.pathsLabel}</small>
                {svc.paths.map((p) => (
                  <code key={p}>{p}</code>
                ))}
                <p>
                  <Shield size={14} /> {t.services.authNote}
                </p>
              </div>
            </article>
          ))}
        </div>
      ) : (
        <section className="empty-state">
          <Network size={38} />
          <h2>{t.services.emptyTitle}</h2>
          <p>{t.services.emptyDesc}</p>
          <button type="button" className="secondary" onClick={onDemo}>
            {t.services.tryDemoBtn}
          </button>
        </section>
      )}
    </>
  );
}

function SettingsView({ ai }: { ai: State['ai'] }) {
  const { t } = useI18n();
  const roadmapItems = [
    t.settings.roadmap.patchPr,
    t.settings.roadmap.rlsMatrix,
    t.settings.roadmap.runtimeHeader,
  ];

  return (
    <div className="settings-grid">
      <section className="card settings-card">
        <span className="setting-icon">
          <Code2 size={23} />
        </span>
        <span className="tiny-badge">SERVER-SIDE ONLY</span>
        <h2>{t.settings.aiCardTitle}</h2>
        <p>{t.settings.aiCardDesc}</p>
        <dl>
          <div>
            <dt>{t.settings.providerLabel}</dt>
            <dd dir="ltr">{ai.provider}</dd>
          </div>
          <div>
            <dt>{t.settings.modelLabel}</dt>
            <dd dir="ltr">{ai.model}</dd>
          </div>
          <div>
            <dt>{t.settings.capabilityLabel}</dt>
            <dd>{t.settings.capabilityVal}</dd>
          </div>
          <div>
            <dt>{t.settings.timeoutLabel}</dt>
            <dd>{t.settings.timeoutVal}</dd>
          </div>
          <div>
            <dt>{t.settings.inputTypeLabel}</dt>
            <dd>{t.settings.inputTypeVal}</dd>
          </div>
        </dl>
        <div className="notice-box">{t.settings.aiNotice}</div>
      </section>

      <section className="card settings-card">
        <span className="setting-icon">
          <GitBranch size={23} />
        </span>
        <h2>{t.settings.deepCardTitle}</h2>
        <p>{t.settings.deepCardDesc}</p>
        {roadmapItems.map((item) => (
          <div key={item.title} className="roadmap-item">
            <span>
              <b>{item.title}</b>
              <small>{item.sub}</small>
            </span>
            <span className="planned">{t.settings.plannedBadge}</span>
          </div>
        ))}
      </section>

      <section className="card settings-card full">
        <h3>{t.settings.runtimeCardTitle}</h3>
        <div className="run-grid">
          {t.settings.runtimeItems.map((item) => (
            <div key={item.title}>
              <b>{item.title}</b>
              <code dir="ltr">{item.code}</code>
            </div>
          ))}
        </div>
        <p className="muted">{t.settings.runtimeNote}</p>
      </section>
    </div>
  );
}

function AddProjectModal({
  busy,
  error,
  onClose,
  onCreate,
}: {
  busy: string;
  error: string;
  onClose: () => void;
  onCreate: (name: string, url: string) => Promise<void>;
}) {
  const { t } = useI18n();
  const [name, setName] = useState('');
  const [url, setUrl] = useState('');

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    await onCreate(name, url);
  }

  return (
    <Modal
      error={error}
      title={t.projects.newModalTitle}
      subtitle={t.projects.newModalSubtitle}
      onClose={onClose}
    >
      <form onSubmit={(e) => void handleSubmit(e)}>
        <label>
          {t.projects.projectNameLabel}
          <input
            autoFocus
            required
            minLength={2}
            maxLength={80}
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder={t.projects.projectNamePlaceholder}
          />
        </label>
        <label>
          {t.projects.projectUrlLabel}
          <input
            dir="ltr"
            type="url"
            required
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder={t.projects.projectUrlPlaceholder}
          />
        </label>
        <p className="form-hint">{t.projects.projectUrlHint}</p>
        <button type="submit" className="primary wide" disabled={!!busy}>
          <Plus size={17} /> {t.projects.createAndVerifyBtn}
        </button>
      </form>
    </Modal>
  );
}

function WorkspaceContent({
  preview = false,
  initial = null,
}: {
  preview?: boolean;
  initial?: State | null;
}) {
  const { t, lang, dir } = useI18n();
  const UpArrow = dir === 'rtl' ? ArrowUpLeft : ArrowUpRight;

  const [state, setState] = useState<State | null>(initial);
  const [loading, setLoading] = useState(!preview);
  const [tab, setTab] = useState<AppTab>('overview');
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState('');

  const [scanId, setScanId] = useState('');
  const [selectedProject, setSelectedProject] = useState('all');

  const [newProjectOpen, setNewProjectOpen] = useState(false);
  const [verifyTarget, setVerifyTarget] = useState<Project | null>(null);
  const [newScanConfig, setNewScanConfig] = useState<{
    projectId?: string;
    kind: 'url' | 'repository';
  } | null>(null);
  const [detailFinding, setDetailFinding] = useState<Finding | null>(null);

  useEffect(() => {
    window.scrollTo({ top: 0 });
  }, [tab]);

  const refresh = useCallback(async () => {
    if (preview) return;
    try {
      const next = await api<State>('state');
      setState(next);
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) {
        setState(null);
      } else {
        setError(e instanceof Error ? e.message : t.errors.refreshFailed);
      }
    } finally {
      setLoading(false);
    }
  }, [preview, t.errors.refreshFailed]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const activeScan = state?.scans.find((s) => ACTIVE_STATUSES.has(s.status));
  const activeScanId = activeScan?.id;

  useEffect(() => {
    if (!activeScanId || preview) return;
    const timer = setInterval(() => {
      void getScanStatus(activeScanId)
        .then((statusPatch) => {
          setState((prev) =>
            prev
              ? { ...prev, scans: mergeScanStatus(prev.scans, activeScanId, statusPatch) }
              : prev,
          );
          if (!ACTIVE_STATUSES.has(statusPatch.status)) {
            void refresh();
          }
        })
        .catch(() => {
          // Keep polling quietly; explicit refresh handles recovery.
        });
    }, POLL_INTERVAL_MS);
    return () => clearInterval(timer);
  }, [activeScanId, preview, refresh]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setDetailFinding(null);
        setVerifyTarget(null);
        setNewProjectOpen(false);
        setNewScanConfig(null);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  async function runAction(key: string, fn: () => Promise<void>) {
    if (preview) {
      setError(t.errors.previewReadOnly);
      return;
    }
    if (busy) return;
    setBusy(key);
    setError('');
    try {
      await fn();
    } catch (e) {
      setError(e instanceof Error ? e.message : t.errors.actionFailed);
    } finally {
      setBusy('');
    }
  }

  async function copyText(text: string) {
    try {
      await navigator.clipboard.writeText(text);
      setNotice(t.common.copied);
    } catch {
      setNotice(t.common.copyFailed);
    }
  }

  async function loadDemo() {
    await runAction('demo', async () => {
      const data = await api<{ scan: Scan }>('demo', 'POST', {});
      await refresh();
      setScanId(data.scan.id);
      setTab('overview');
      setNotice(t.errors.demoLoaded);
    });
  }

  if (loading) {
    return (
      <div className="loading-screen">
        <BrandLogo />
        <LoaderCircle className="spin" />
        <p>{t.common.loadingWorkspace}</p>
      </div>
    );
  }

  if (!state) {
    return (
      <AuthScreen
        busy={busy}
        error={error}
        onSubmit={async (mode, email, password) => {
          await runAction('auth', async () => {
            await api(`auth/${mode}`, 'POST', { email, password });
            await refresh();
          });
        }}
      />
    );
  }

  const projectScans = state.scans.filter(
    (s) => selectedProject === 'all' || s.project_id === selectedProject,
  );
  const currentScan = chooseScan(state.scans, selectedProject, scanId, tab === 'activity');
  const previous = previousComparable(projectScans, currentScan);
  const projectName = (id: string) =>
    state.projects.find((p) => p.id === id)?.name ?? t.common.projectFallback;

  const openNewScan = (p?: Project, kind: 'url' | 'repository' = 'url') => {
    setNewScanConfig({ projectId: p?.id ?? state.projects[0]?.id, kind });
  };

  async function handleToggleSuppress(finding: Finding, reason = '') {
    if (!currentScan) return;
    await runAction('suppress', async () => {
      const isSuppressed = finding.status === 'suppressed';
      if (isSuppressed) {
        await restoreFinding(currentScan.id, finding.id);
        setNotice(t.errors.restoredNotice);
      } else {
        await suppressFinding(currentScan.id, finding.id, reason);
        setNotice(t.errors.suppressedNotice);
      }
      const nextStatus: Finding['status'] = isSuppressed ? 'open' : 'suppressed';
      setDetailFinding((prev) =>
        prev && prev.id === finding.id ? { ...prev, status: nextStatus } : prev,
      );
      await refresh();
    });
  }

  async function handleExportMarkdown(scan: Scan) {
    if (preview) {
      triggerFileDownload(markdownReport(scan, lang), 'aegis-demo-report.md', 'text/markdown;charset=utf-8');
      return;
    }
    await runAction('export', async () => {
      const { markdown } = await exportScanMarkdown(scan.id, lang);
      triggerFileDownload(markdown, `aegis-report-${scan.id.slice(0, 8)}.md`, 'text/markdown;charset=utf-8');
    });
  }

  async function handleGenerateBundlePrompt(scan: Scan, findingIds: string[]): Promise<string> {
    if (preview) {
      return '';
    }
    let output = '';
    await runAction('prompt', async () => {
      const res = await generateScanPrompt(scan.id, findingIds, lang);
      output = res.prompt;
    });
    return output;
  }

  const monitorScan = activeScan ?? currentScan;

  return (
    <AppShell
      userEmail={state.user.email}
      tab={tab}
      onTab={setTab}
      projectsCount={state.projects.length}
      scansCount={state.scans.length}
      workerOnline={state.workerOnline}
      workerDetail={state.worker?.detail}
      preview={preview}
      error={error}
      notice={notice}
      onDismissError={() => setError('')}
      onDismissNotice={() => setNotice('')}
      onAddProject={() => setNewProjectOpen(true)}
      onNewScan={() => (state.projects.length ? openNewScan() : setNewProjectOpen(true))}
      onLogout={() =>
        void runAction('logout', async () => {
          await api('auth/logout', 'POST', {});
          await refresh();
        })
      }
      activeScan={
        activeScan
          ? { projectName: projectName(activeScan.project_id), stage: activeScan.stage }
          : undefined
      }
    >
      {tab === 'projects' && (
        <ProjectsView
          projects={state.projects}
          scans={state.scans}
          onVerify={(p) => setVerifyTarget(p)}
          onNewScan={(p) => openNewScan(p, 'url')}
          onOpenRepos={() => setTab('repositories')}
          onAddProject={() => setNewProjectOpen(true)}
          onDeleteProject={(p) => {
            if (confirm(t.common.confirmDeleteProject)) {
              void runAction('delete', async () => {
                await api(`projects/${p.id}`, 'DELETE', {});
                await refresh();
              });
            }
          }}
        />
      )}

      {tab === 'activity' && (
        <>
          <div className="section-line">
            <h2>{t.progress.selectLabel}</h2>
            <select
              aria-label={t.progress.selectLabel}
              value={monitorScan?.id ?? ''}
              onChange={(e) => setScanId(e.target.value)}
              disabled={!!activeScan}
            >
              {state.scans.map((s) => (
                <option key={s.id} value={s.id}>
                  {projectName(s.project_id)} ·{' '}
                  {s.kind === 'repository' ? t.progress.repoScanKind : t.progress.urlScanKind} ·{' '}
                  {formatDate(s.created_at, lang)} · {t.scanStatus[s.status]}
                </option>
              ))}
            </select>
          </div>
          {monitorScan?.is_demo === 1 && <div className="demo-note">{t.progress.demoBanner}</div>}
          <ScanProgressView
            scan={monitorScan}
            workerOnline={state.workerOnline}
            onResults={() => {
              if (monitorScan) setScanId(monitorScan.id);
              setSelectedProject('all');
              setTab('overview');
            }}
            onCancel={() => {
              if (!monitorScan) return;
              void runAction('cancel', async () => {
                await api(`scans/${monitorScan.id}/cancel`, 'POST', {});
                await refresh();
              });
            }}
          />
        </>
      )}

      {tab === 'reports' && (
        <ReportsHistoryView
          scans={state.scans}
          projectName={projectName}
          onOpenScan={(id) => {
            setSelectedProject('all');
            setScanId(id);
            setTab('overview');
          }}
        />
      )}

      {tab === 'repositories' && (
        <div className="repository-grid">
          {state.projects.map((p) => {
            const link = (state.repositories ?? []).find((r) => r.project_id === p.id);
            return (
              <div key={p.id}>
                <RepositoryPanel
                  key={p.id + (link?.id ?? '')}
                  projectId={p.id}
                  projectName={p.name}
                  link={link}
                  preview={preview}
                  onChanged={refresh}
                  onScan={() => openNewScan(p, 'repository')}
                />
                <ApiTestPanel
                  project={p}
                  config={state.apiConfigs?.find((c) => c.projectId === p.id)}
                  preview={preview}
                  onChanged={refresh}
                />
              </div>
            );
          })}
          {!state.projects.length && <div className="notice-box">{t.repository.noProjectsNotice}</div>}
        </div>
      )}

      {tab === 'services' && (
        <ServicesView
          scan={currentScan}
          projectName={currentScan ? projectName(currentScan.project_id) : ''}
          onPickReport={() => setTab('reports')}
          onDemo={() => void loadDemo()}
        />
      )}

      {tab === 'settings' && <SettingsView ai={state.ai} />}

      {tab === 'overview' && (
        <>
          {state.scans.length === 0 && (
            <section className="start-panel">
              <div>
                <span className="tiny-badge">{t.dashboard.startPanelBadge}</span>
                <h2>{t.dashboard.startPanelTitle}</h2>
                <p>{t.dashboard.startPanelBody}</p>
              </div>
              <button type="button" className="secondary" onClick={() => void loadDemo()} disabled={!!busy}>
                {t.dashboard.startPanelBtn} <UpArrow size={17} />
              </button>
            </section>
          )}

          <div className="section-line report-heading">
            <h2>
              {t.dashboard.selectorHeading} <span>{t.dashboard.selectorEyebrow}</span>
            </h2>
            <div className="selectors">
              <select
                aria-label={t.dashboard.projectSelectorAria}
                value={selectedProject}
                onChange={(e) => {
                  setSelectedProject(e.target.value);
                  setScanId('');
                }}
              >
                <option value="all">{t.dashboard.allProjects}</option>
                {state.projects.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </select>
              {projectScans.length > 0 && (
                <select
                  aria-label={t.dashboard.reportSelectorAria}
                  value={currentScan?.id ?? ''}
                  onChange={(e) => setScanId(e.target.value)}
                >
                  {projectScans.map((s) => (
                    <option key={s.id} value={s.id}>
                      {projectName(s.project_id)} ·{' '}
                      {s.kind === 'repository' ? t.progress.repoScanKind : t.progress.urlScanKind} ·{' '}
                      {formatDate(s.created_at, lang)}
                      {s.is_demo ? ` · ${t.reports.demoTag}` : ''}
                    </option>
                  ))}
                </select>
              )}
            </div>
          </div>

          {!currentScan ? (
            <section className="empty-state">
              <div className="empty-icon">
                <ScanLine size={34} />
              </div>
              <h2>{t.dashboard.emptyStateTitle}</h2>
              <p>{t.dashboard.emptyStateBody}</p>
              <div>
                <button type="button" className="primary" onClick={() => setNewProjectOpen(true)}>
                  <Plus size={17} /> {t.dashboard.emptyStateAddBtn}
                </button>
                <button type="button" className="secondary" disabled={!!busy} onClick={() => void loadDemo()}>
                  {t.dashboard.emptyStateDemoBtn} <UpArrow size={16} />
                </button>
              </div>
              <span className="empty-note">
                <ShieldCheck size={14} /> {t.dashboard.emptyStateNote}
              </span>
            </section>
          ) : (
            <>
              {currentScan.is_demo === 1 && (
                <div className="demo-note">
                  <Info size={16} />
                  <span>{t.common.demoBanner}</span>
                </div>
              )}
              <section className="selected-scan">
                <div>
                  <span className="section-kicker">{t.dashboard.selectedScanKicker}</span>
                  <h2>{projectName(currentScan.project_id)}</h2>
                  <p dir="ltr">
                    {currentScan.result?.scope ??
                      state.projects.find((p) => p.id === currentScan.project_id)?.url}
                  </p>
                  <small>
                    {formatDate(currentScan.created_at, lang)} · {t.scanStatus[currentScan.status]} ·{' '}
                    {currentScan.result?.repository
                      ? `${currentScan.result.repository.analyzed} ${t.dashboard.filesUnit}`
                      : `${currentScan.result?.pages.length ?? 0} ${t.dashboard.pagesUnit}`}
                  </small>
                </div>
              </section>

              <SecurityDashboard
                key={currentScan.id}
                scan={currentScan}
                previousScan={previous}
                projectName={projectName(currentScan.project_id)}
                preview={preview}
                busy={busy}
                onSelectFinding={(f) => setDetailFinding(f)}
                onToggleSuppress={(f) => handleToggleSuppress(f)}
                onRescan={() => {
                  const p = state.projects.find((item) => item.id === currentScan.project_id);
                  if (!p) return;
                  if (p.verified_until > Date.now()) openNewScan(p, currentScan.kind ?? 'url');
                  else setVerifyTarget(p);
                }}
                onExportMarkdown={handleExportMarkdown}
                onGenerateBundlePrompt={handleGenerateBundlePrompt}
                onCopy={copyText}
              />
            </>
          )}
        </>
      )}

      {newProjectOpen && (
        <AddProjectModal
          busy={busy}
          error={error}
          onClose={() => setNewProjectOpen(false)}
          onCreate={async (name, url) => {
            await runAction('project', async () => {
              const data = await api<{ project: Project }>('projects', 'POST', { name, url });
              await refresh();
              setNewProjectOpen(false);
              setVerifyTarget(data.project);
              setTab('projects');
            });
          }}
        />
      )}

      {verifyTarget && (
        <VerifyDomainModal
          project={verifyTarget}
          busy={busy}
          error={error}
          onClose={() => setVerifyTarget(null)}
          onCopy={copyText}
          onVerify={async (method) => {
            await runAction('verify', async () => {
              await api(`projects/${verifyTarget.id}/verify`, 'POST', { method });
              setVerifyTarget(null);
              await refresh();
              setNotice(
                method === 'file' ? t.errors.verifiedFileNotice : t.errors.verifiedDnsNotice,
              );
            });
          }}
        />
      )}

      {newScanConfig && (
        <NewScanModal
          projects={state.projects}
          repositories={state.repositories ?? []}
          apiConfigs={state.apiConfigs ?? []}
          initialProjectId={newScanConfig.projectId}
          initialKind={newScanConfig.kind}
          preview={preview}
          busy={busy}
          error={error}
          onClose={() => setNewScanConfig(null)}
          onGoToRepos={() => {
            setNewScanConfig(null);
            setTab('repositories');
          }}
          onSubmit={async (payload: NewScanPayload) => {
            await runAction('scan', async () => {
              const { projectId, ...body } = payload;
              const data = await api<{ scan: Scan }>(`projects/${projectId}/scan`, 'POST', body);
              await refresh();
              setSelectedProject('all');
              setScanId(data.scan.id);
              setNewScanConfig(null);
              setTab('activity');
            });
          }}
        />
      )}

      {detailFinding && currentScan && (
        <FindingDetailModal
          finding={detailFinding}
          scanId={currentScan.id}
          preview={preview}
          busy={busy}
          onClose={() => setDetailFinding(null)}
          onToggleSuppress={handleToggleSuppress}
          onCopy={copyText}
        />
      )}

      {busy && busy !== 'auth' && (
        <div className="working" role="status">
          <LoaderCircle size={16} className="spin" />
          {busy === 'ai' ? t.common.waitingAi : t.common.working}
        </div>
      )}
    </AppShell>
  );
}

// 6. Main Component
export default function Workspace({
  preview = false,
  initial = null,
}: {
  preview?: boolean;
  initial?: State | null;
}) {
  return (
    <I18nProvider>
      <WorkspaceContent preview={preview} initial={initial} />
    </I18nProvider>
  );
}
