'use client';

// 1. Imports
import React from 'react';
import {
  Activity,
  AlertTriangle,
  Check,
  ChevronDown,
  Command,
  FileSearch,
  FolderKanban,
  GitBranch,
  Languages,
  Layers,
  LayoutDashboard,
  LoaderCircle,
  LogOut,
  Network,
  Plus,
  ScanLine,
  Settings,
  ShieldCheck,
  X,
} from 'lucide-react';
import { KestrelMark } from '@/components/shared/KestrelMark';
import { DirectionArrow } from '@/components/shared/ui-helpers';
import ThemeToggle from '@/components/theme-toggle';
import { useI18n, type AppTab } from '@/lib/i18n';

// 2. Config / Constants
const PRIMARY_NAV_ITEMS: { id: Exclude<AppTab, 'settings'>; Icon: typeof FolderKanban }[] = [
  { id: 'projects', Icon: FolderKanban },
  { id: 'activity', Icon: Activity },
  { id: 'overview', Icon: LayoutDashboard },
  { id: 'reports', Icon: FileSearch },
  { id: 'services', Icon: Network },
  { id: 'repositories', Icon: GitBranch },
];

// 3. Types
export type AppShellProps = {
  userEmail: string;
  tab: AppTab;
  onTab: (tab: AppTab) => void;
  projectsCount: number;
  scansCount: number;
  workerOnline: boolean;
  workerDetail?: string;
  preview: boolean;
  error: string;
  notice: string;
  onDismissError: () => void;
  onDismissNotice: () => void;
  onAddProject: () => void;
  onNewScan: () => void;
  onLogout: () => void;
  onOpenPalette?: () => void;
  activeScan?: { projectName: string; stage: string };
  children: React.ReactNode;
};

// 4. Helpers / Hooks
function getWorkerBadgeLabel(
  preview: boolean,
  workerOnline: boolean,
  labels: { workerPreview: string; workerOnline: string; workerOffline: string },
): string {
  if (preview) return labels.workerPreview;
  return workerOnline ? labels.workerOnline : labels.workerOffline;
}

// 5. Sub-components
export function BrandLogo() {
  const { t } = useI18n();
  return (
    <div className="brand">
      <span className="brand-icon">
        <KestrelMark size={24} />
      </span>
      <div>
        <b dir="ltr">
          {t.common.brandPrefix}
          <span>{t.common.brandSuffix}</span>
        </b>
        <small>{t.common.tagline}</small>
      </div>
      <span className="beta">{t.common.beta}</span>
    </div>
  );
}

function LanguageToggle() {
  const { lang, setLang, t } = useI18n();
  const next = lang === 'en' ? 'ar' : 'en';

  return (
    <button
      type="button"
      className="theme-toggle"
      onClick={() => setLang(next)}
      aria-label={t.lang.toggleAria}
    >
      <Languages size={16} />
      <span>{next === 'ar' ? t.lang.arLabel : t.lang.enLabel}</span>
    </button>
  );
}

function SidebarNav({
  userEmail,
  tab,
  projectsCount,
  scansCount,
  onTab,
  onLogout,
}: {
  userEmail: string;
  tab: AppTab;
  projectsCount: number;
  scansCount: number;
  onTab: (tab: AppTab) => void;
  onLogout: () => void;
}) {
  const { t, dir } = useI18n();
  const initial = (userEmail[0] ?? 'A').toUpperCase();

  return (
    <aside className="sidebar">
      <BrandLogo />
      <div className="workspace-switch">
        <span className="workspace-avatar">{initial}</span>
        <div>
          <b>{t.shell.workspaceTitle}</b>
          <small>{t.shell.workspaceSubtitle}</small>
        </div>
        <ChevronDown size={15} />
      </div>

      <span className="nav-label">{t.shell.navLabel}</span>
      <nav aria-label={t.shell.navAria}>
        {PRIMARY_NAV_ITEMS.map(({ id, Icon }) => (
          <button
            key={id}
            type="button"
            onClick={() => onTab(id)}
            className={tab === id ? 'active' : ''}
          >
            <Icon size={19} />
            {t.shell.nav[id]}
            {id === 'projects' && <span className="nav-count">{projectsCount}</span>}
            {id === 'reports' && scansCount > 0 && <span className="nav-count">{scansCount}</span>}
          </button>
        ))}
      </nav>

      <span className="nav-label second-label">{t.shell.prefsLabel}</span>
      <nav>
        <button
          type="button"
          onClick={() => onTab('settings')}
          className={tab === 'settings' ? 'active' : ''}
        >
          <Settings size={19} />
          {t.shell.nav.settings}
        </button>
      </nav>

      <div className="sidebar-bottom">
        <div className="beta-card">
          <Layers size={24} />
          <b>{t.shell.betaCardTitle}</b>
          <p>{t.shell.betaCardBody}</p>
          <button type="button" onClick={() => onTab('settings')}>
            {t.shell.betaCardCta} <DirectionArrow dir={dir} kind="up" size={15} />
          </button>
        </div>
        <button type="button" className="user-row" title={t.shell.logoutTitle} onClick={onLogout}>
          <span className="user-avatar">{initial}</span>
          <span>
            <b>{t.shell.developerAccount}</b>
            <small dir="ltr">{userEmail}</small>
          </span>
          <LogOut size={16} />
        </button>
      </div>
    </aside>
  );
}

function TopBar({
  tab,
  workerOnline,
  preview,
  onOpenPalette,
}: {
  tab: AppTab;
  workerOnline: boolean;
  preview: boolean;
  onOpenPalette?: () => void;
}) {
  const { t, dir } = useI18n();
  const workerText = getWorkerBadgeLabel(preview, workerOnline, t.shell);

  return (
    <header className="topbar">
      <div className="breadcrumb">
        {t.shell.breadcrumbRoot} <DirectionArrow dir={dir} kind="chevron" size={13} /> <b>{t.shell.nav[tab]}</b>
      </div>
      <div className="top-actions">
        <LanguageToggle />
        <ThemeToggle />
        <span className={workerOnline ? 'worker online' : 'worker'}>
          <i />
          {workerText}
        </span>
        {onOpenPalette ? (
          <button
            type="button"
            className="keycap"
            onClick={onOpenPalette}
            aria-label="Open command palette"
            title="Ctrl+K / ⌘K"
          >
            <Command size={12} /> K
          </button>
        ) : (
          <span className="keycap">
            <Command size={12} /> BETA 0.12
          </span>
        )}
        {preview && (
          <a className="text-button" href="/">
            {t.common.createAccount}
          </a>
        )}
      </div>
    </header>
  );
}

function WorkflowStepper({ tab, onTab }: { tab: AppTab; onTab: (tab: AppTab) => void }) {
  const { t, dir } = useI18n();

  return (
    <nav className="workflow-nav" aria-label={t.shell.workflowAria}>
      <button
        type="button"
        onClick={() => onTab('projects')}
        className={tab === 'projects' ? 'current' : ''}
      >
        <span>01</span> {t.shell.workflowSteps.projects}
      </button>
      <DirectionArrow dir={dir} kind="chevron" size={14} />
      <button
        type="button"
        onClick={() => onTab('activity')}
        className={tab === 'activity' ? 'current' : ''}
      >
        <span>02</span> {t.shell.workflowSteps.activity}
      </button>
      <DirectionArrow dir={dir} kind="chevron" size={14} />
      <button
        type="button"
        onClick={() => onTab('overview')}
        className={tab === 'overview' ? 'current' : ''}
      >
        <span>03</span> {t.shell.workflowSteps.overview}
      </button>
      <DirectionArrow dir={dir} kind="chevron" size={14} />
      <button
        type="button"
        onClick={() => onTab('reports')}
        className={tab === 'reports' ? 'current' : ''}
      >
        <span>04</span> {t.shell.workflowSteps.outputs}
      </button>
    </nav>
  );
}

// 6. Main Component
export default function AppShell({
  userEmail,
  tab,
  onTab,
  projectsCount,
  scansCount,
  workerOnline,
  workerDetail,
  preview,
  error,
  notice,
  onDismissError,
  onDismissNotice,
  onAddProject,
  onNewScan,
  onLogout,
  onOpenPalette,
  activeScan,
  children,
}: AppShellProps) {
  const { t, dir } = useI18n();
  const header = t.shell.pageHeaders[tab];
  const showEngineDiagnostic = !preview && (tab === 'activity' || tab === 'settings');

  return (
    <div className="app-shell">
      <SidebarNav
        userEmail={userEmail}
        tab={tab}
        projectsCount={projectsCount}
        scansCount={scansCount}
        onTab={onTab}
        onLogout={onLogout}
      />
      <div className="main-shell">
        <TopBar
          tab={tab}
          workerOnline={workerOnline}
          preview={preview}
          onOpenPalette={onOpenPalette}
        />
        <main className="content">
          <div className="page-heading">
            <div>
              <span className="eyebrow">{t.shell.eyebrow}</span>
              <h1>{header.title}</h1>
              <p>{header.subtitle}</p>
            </div>
            <div className="heading-actions">
              <button type="button" className="secondary" onClick={onAddProject}>
                <Plus size={17} /> {t.shell.addProjectBtn}
              </button>
              <button type="button" className="primary" onClick={onNewScan}>
                <ScanLine size={18} /> {t.shell.newScanBtn}
              </button>
            </div>
          </div>

          {error && (
            <div className="alert error" role="alert">
              <AlertTriangle size={18} />
              <span>{error}</span>
              <button type="button" aria-label={t.common.dismissError} onClick={onDismissError}>
                <X size={16} />
              </button>
            </div>
          )}

          {notice && (
            <div className="alert success" role="status">
              <Check size={17} />
              <span>{notice}</span>
              <button type="button" aria-label={t.common.dismissNotice} onClick={onDismissNotice}>
                <X size={16} />
              </button>
            </div>
          )}

          {showEngineDiagnostic && (
            <div className={workerOnline ? 'engine-diagnostic ready' : 'engine-diagnostic offline'}>
              <ShieldCheck size={18} />
              <div>
                <b>{workerOnline ? t.shell.engineReadyTitle : t.shell.engineOfflineTitle}</b>
                <p>{workerOnline ? workerDetail : t.shell.engineOfflineDetail}</p>
              </div>
            </div>
          )}

          <WorkflowStepper tab={tab} onTab={onTab} />

          {activeScan && tab !== 'activity' && (
            <div className="active-job">
              <LoaderCircle className="spin" size={20} />
              <div>
                <b>
                  {activeScan.projectName} — {t.shell.activeScanBanner}
                </b>
                <p>{activeScan.stage}</p>
              </div>
              <button type="button" className="secondary" onClick={() => onTab('activity')}>
                {t.shell.followScanBtn} <DirectionArrow dir={dir} kind="up" size={15} />
              </button>
            </div>
          )}

          {children}

          <footer className="page-footer">
            <span>{t.shell.footerBrand}</span>
            <span>
              <ShieldCheck size={13} /> {t.shell.footerNote}
            </span>
          </footer>
        </main>
      </div>
    </div>
  );
}
