'use client';

// 1. Imports
import { useCallback, useEffect, useRef, useState } from 'react';
import { Info, LoaderCircle, Plus, ScanLine, ShieldCheck } from 'lucide-react';
import ApiTestPanel from '@/components/api-test-panel';
import AuthScreen from '@/components/auth/AuthScreen';
import AppShell, { BrandLogo } from '@/components/layout/AppShell';
import AddProjectModal from '@/components/projects/AddProjectModal';
import ProjectsView from '@/components/projects/ProjectsView';
import VerifyDomainModal from '@/components/projects/VerifyDomainModal';
import ReportsHistoryView from '@/components/reports/ReportsHistoryView';
import RepositoryPanel from '@/components/repository-panel';
import NewScanModal, { type NewScanPayload } from '@/components/scans/NewScanModal';
import ScanProgressView from '@/components/scans/ScanProgressView';
import FindingDetailModal from '@/components/security/FindingDetailModal';
import SecurityDashboard from '@/components/security/SecurityDashboard';
import ServicesView from '@/components/services/ServicesView';
import SettingsView from '@/components/settings/SettingsView';
import { DirectionArrow, formatDate } from '@/components/shared/ui-helpers';
import type { ApiConfigInfo } from '@/lib/api-tests';
import {
  api,
  ApiError,
  exportScanMarkdown,
  generateScanPrompt,
  getScan,
  getScanStatus,
  restoreFinding,
  suppressFinding,
  type ScanStatusSummary,
} from '@/lib/client-api';
import { previousComparable } from '@/lib/comparison';
import { triggerFileDownload } from '@/lib/exporters';
import { I18nProvider, useI18n, type AppTab } from '@/lib/i18n';
import { markdownReport } from '@/lib/prompts';
import { selectedScan as chooseScan } from '@/lib/scan-selection';
import type { Finding, Project, RepositoryLink, Scan, ScanEvent } from '@/lib/types';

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
function patchActiveScanMeta(
  scans: Scan[],
  scanId: string,
  patch: ScanStatusSummary,
): Scan[] {
  return scans.map((s) =>
    s.id === scanId
      ? {
          ...s,
          status: patch.status,
          stage: patch.stage,
          updated_at: patch.updated_at,
          error: patch.error,
        }
      : s,
  );
}

function replaceScanRecord(scans: Scan[], updated: Scan): Scan[] {
  return scans.map((s) => (s.id === updated.id ? updated : s));
}

// 5. Sub-components
function OverviewEmptyPrompt({
  busy,
  onAddProject,
  onLoadDemo,
}: {
  busy: string;
  onAddProject: () => void;
  onLoadDemo: () => void;
}) {
  const { t, dir } = useI18n();
  return (
    <section className="empty-state">
      <div className="empty-icon">
        <ScanLine size={34} />
      </div>
      <h2>{t.dashboard.emptyStateTitle}</h2>
      <p>{t.dashboard.emptyStateBody}</p>
      <div>
        <button type="button" className="primary" onClick={onAddProject}>
          <Plus size={17} /> {t.dashboard.emptyStateAddBtn}
        </button>
        <button type="button" className="secondary" disabled={!!busy} onClick={onLoadDemo}>
          {t.dashboard.emptyStateDemoBtn} <DirectionArrow dir={dir} kind="up" size={16} />
        </button>
      </div>
      <span className="empty-note">
        <ShieldCheck size={14} /> {t.dashboard.emptyStateNote}
      </span>
    </section>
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

  const [state, setState] = useState<State | null>(initial);
  const [loading, setLoading] = useState(!preview);
  const [tab, setTab] = useState<AppTab>('overview');
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState('');

  const [scanId, setScanId] = useState('');
  const [selectedProject, setSelectedProject] = useState('all');
  const [liveEvents, setLiveEvents] = useState<Record<string, ScanEvent[]>>({});

  const [newProjectOpen, setNewProjectOpen] = useState(false);
  const [verifyTarget, setVerifyTarget] = useState<Project | null>(null);
  const [newScanConfig, setNewScanConfig] = useState<{
    projectId?: string;
    kind: 'url' | 'repository';
  } | null>(null);
  const [detailFinding, setDetailFinding] = useState<Finding | null>(null);

  const refreshFailedRef = useRef(t.errors.refreshFailed);
  refreshFailedRef.current = t.errors.refreshFailed;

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
        setError(e instanceof Error ? e.message : refreshFailedRef.current);
      }
    } finally {
      setLoading(false);
    }
  }, [preview]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const activeScan = state?.scans.find((s) => ACTIVE_STATUSES.has(s.status));
  const activeScanId = activeScan?.id;

  useEffect(() => {
    if (!activeScanId || preview) return;
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;

    const pollOnce = async () => {
      try {
        const statusPatch = await getScanStatus(activeScanId);
        if (cancelled) return;

        setLiveEvents((prev) => ({ ...prev, [activeScanId]: statusPatch.events }));

        if (ACTIVE_STATUSES.has(statusPatch.status)) {
          setState((prev) =>
            prev
              ? { ...prev, scans: patchActiveScanMeta(prev.scans, activeScanId, statusPatch) }
              : prev,
          );
          if (!cancelled) {
            timer = setTimeout(() => void pollOnce(), POLL_INTERVAL_MS);
          }
          return;
        }

        // Terminal transition: fetch full Scan atomically before updating status
        try {
          const { scan: fullScan } = await getScan(activeScanId);
          if (cancelled) return;
          setState((prev) =>
            prev ? { ...prev, scans: replaceScanRecord(prev.scans, fullScan) } : prev,
          );
        } catch {
          await refresh();
        }
      } catch {
        if (!cancelled) {
          timer = setTimeout(() => void pollOnce(), POLL_INTERVAL_MS);
        }
      }
    };

    timer = setTimeout(() => void pollOnce(), POLL_INTERVAL_MS);

    return () => {
      cancelled = true;
      if (timer !== undefined) clearTimeout(timer);
    };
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

  async function runModalAction(key: string, fn: () => Promise<void>) {
    if (preview) {
      throw new Error(t.errors.previewReadOnly);
    }
    if (busy) return;
    setBusy(key);
    try {
      await fn();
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

  const openNewProject = () => {
    setError('');
    setNewProjectOpen(true);
  };

  const openVerifyModal = (p: Project) => {
    setError('');
    setVerifyTarget(p);
  };

  const openNewScan = (p?: Project, kind: 'url' | 'repository' = 'url') => {
    setError('');
    setNewScanConfig({ projectId: p?.id ?? state.projects[0]?.id, kind });
  };

  async function applySuppressToggle(scan: Scan, finding: Finding, reason = '') {
    const isSuppressed = finding.status === 'suppressed';
    if (isSuppressed) {
      await restoreFinding(scan.id, finding.id);
      setNotice(t.errors.restoredNotice);
    } else {
      await suppressFinding(scan.id, finding.id, reason);
      setNotice(t.errors.suppressedNotice);
    }
    const nextStatus: Finding['status'] = isSuppressed ? 'open' : 'suppressed';
    setDetailFinding((prev) =>
      prev && prev.id === finding.id ? { ...prev, status: nextStatus } : prev,
    );
    await refresh();
  }

  async function handleToggleSuppressInline(finding: Finding) {
    if (!currentScan) return;
    await runAction('suppress', () => applySuppressToggle(currentScan, finding, ''));
  }

  async function handleToggleSuppressFromModal(finding: Finding, reason = '') {
    if (!currentScan) return;
    await runModalAction('suppress', () => applySuppressToggle(currentScan, finding, reason));
  }

  async function handleExportMarkdown(scan: Scan) {
    if (preview) {
      triggerFileDownload(
        markdownReport(scan, lang),
        'aegis-demo-report.md',
        'text/markdown;charset=utf-8',
      );
      return;
    }
    await runAction('export', async () => {
      const { markdown } = await exportScanMarkdown(scan.id, lang);
      triggerFileDownload(
        markdown,
        `aegis-report-${scan.id.slice(0, 8)}.md`,
        'text/markdown;charset=utf-8',
      );
    });
  }

  async function handleGenerateBundlePrompt(
    scan: Scan,
    findingIds: string[],
  ): Promise<string | null> {
    if (preview) return null;
    let output: string | null = null;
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
      onAddProject={openNewProject}
      onNewScan={() => (state.projects.length ? openNewScan() : openNewProject())}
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
          onVerify={openVerifyModal}
          onNewScan={(p) => openNewScan(p, 'url')}
          onOpenRepos={() => setTab('repositories')}
          onAddProject={openNewProject}
          onDeleteProject={(p) => {
            if (preview) {
              setError(t.errors.previewReadOnly);
              return;
            }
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
            liveEvents={monitorScan ? liveEvents[monitorScan.id] : undefined}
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
                {t.dashboard.startPanelBtn} <DirectionArrow dir={dir} kind="up" size={17} />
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
            <OverviewEmptyPrompt
              busy={busy}
              onAddProject={openNewProject}
              onLoadDemo={() => void loadDemo()}
            />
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
                onToggleSuppress={handleToggleSuppressInline}
                onRescan={() => {
                  const p = state.projects.find((item) => item.id === currentScan.project_id);
                  if (!p) return;
                  if (p.verified_until > Date.now()) openNewScan(p, currentScan.kind ?? 'url');
                  else openVerifyModal(p);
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
          onClose={() => setNewProjectOpen(false)}
          onCreate={async (name, url) => {
            await runModalAction('project', async () => {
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
          onClose={() => setVerifyTarget(null)}
          onCopy={copyText}
          onVerify={async (method) => {
            await runModalAction('verify', async () => {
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
          onClose={() => setNewScanConfig(null)}
          onGoToRepos={() => {
            setNewScanConfig(null);
            setTab('repositories');
          }}
          onSubmit={async (payload: NewScanPayload) => {
            await runModalAction('scan', async () => {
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
          onToggleSuppress={handleToggleSuppressFromModal}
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
