'use client';

// 1. Imports
import { useState } from 'react';
import {
  Award,
  CalendarClock,
  Check,
  Copy,
  FileSearch,
  GitBranch,
  Globe,
  Play,
  Plus,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import TrendSparkline, { buildTrendPoints } from '@/components/shared/TrendSparkline';
import { formatDate } from '@/components/shared/ui-helpers';
import { api } from '@/lib/client-api';
import { useI18n } from '@/lib/i18n';
import type { Project, Scan } from '@/lib/types';

// 2. Config / Constants
const EMPTY_COUNT = 0;

// 3. Types
export type ProjectsViewProps = {
  projects: Project[];
  scans: Scan[];
  preview?: boolean;
  onVerify: (project: Project) => void;
  onNewScan: (project: Project) => void;
  onOpenRepos: () => void;
  onAddProject: () => void;
  onDeleteProject: (project: Project) => void;
};

// 4. Helpers / Hooks
function countProjectScans(scans: Scan[], projectId: string): number {
  return scans.filter((s) => s.project_id === projectId).length || EMPTY_COUNT;
}

// 5. Sub-components
function ProjectCard({
  project,
  scans,
  lang,
  preview,
  onVerify,
  onNewScan,
  onOpenRepos,
  onDeleteProject,
}: {
  project: Project;
  scans: Scan[];
  lang: 'en' | 'ar';
  preview?: boolean;
  onVerify: () => void;
  onNewScan: () => void;
  onOpenRepos: () => void;
  onDeleteProject: () => void;
}) {
  const { t } = useI18n();
  const isAr = lang === 'ar';
  const isVerified = project.verified_until > Date.now();
  const scansCount = countProjectScans(scans, project.id);
  const trendPoints = buildTrendPoints(scans, project.id);

  const [badgeMsg, setBadgeMsg] = useState('');
  const [badgeBusy, setBadgeBusy] = useState(false);
  const [schedMsg, setSchedMsg] = useState('');
  const [schedBusy, setSchedBusy] = useState(false);

  async function toggleBadge() {
    if (preview) return;
    setBadgeBusy(true);
    try {
      const res = await api<{ badge: { token: string; enabled: boolean } }>(
        `projects/${project.id}/badge`,
        'POST',
        { enabled: true },
      );
      const url = `${window.location.origin}/api/badge/${res.badge.token}`;
      const md = `![Kestrel Security](${url})`;
      await navigator.clipboard?.writeText(md).catch(() => {});
      setBadgeMsg(isAr ? 'تم نسخ شارة README' : 'Badge Markdown copied');
    } catch {
      setBadgeMsg(isAr ? 'تعذر إنشاء الشارة' : 'Failed to create badge');
    } finally {
      setBadgeBusy(false);
    }
  }

  async function enableSchedule() {
    if (preview) return;
    setSchedBusy(true);
    try {
      await api(`projects/${project.id}/schedule`, 'POST', {
        kind: 'url',
        cadence: 'weekly',
        enabled: true,
      });
      setSchedMsg(isAr ? 'فحص أسبوعي مفعّل' : 'Weekly scan scheduled');
    } catch {
      setSchedMsg(isAr ? 'تعذر التفعيل' : 'Schedule failed');
    } finally {
      setSchedBusy(false);
    }
  }

  return (
    <article className="project-card k-reticle">
      <div className="project-top">
        <span className="project-icon">
          <Globe size={22} />
        </span>
        <span className={isVerified ? 'status complete' : 'status pending'}>
          {isVerified ? t.projects.verified : t.projects.pendingVerification}
        </span>
      </div>
      <h2>{project.name}</h2>
      <p className="project-url" dir="ltr">
        {project.url}
      </p>

      {trendPoints.length > 0 && (
        <div className="k-project-trend">
          <TrendSparkline points={trendPoints} label={project.name} />
        </div>
      )}

      <div className="project-meta">
        <span>
          <FileSearch size={15} /> {scansCount} {t.projects.scansCount}
        </span>
        <small>{formatDate(project.created_at, lang)}</small>
      </div>

      {!preview && (
        <div className="k-project-extras">
          <button type="button" className="k-mini-btn" disabled={badgeBusy} onClick={() => void toggleBadge()}>
            {badgeMsg ? <Check size={13} /> : <Award size={13} />}
            {badgeMsg || (isAr ? 'شارة README' : 'README Badge')}
            {!badgeMsg && <Copy size={11} />}
          </button>
          <button type="button" className="k-mini-btn" disabled={schedBusy} onClick={() => void enableSchedule()}>
            <CalendarClock size={13} />
            {schedMsg || (isAr ? 'جدولة أسبوعية' : 'Weekly Cron')}
          </button>
        </div>
      )}

      <div className="project-actions">
        <button type="button" className="secondary" onClick={onOpenRepos}>
          <GitBranch size={15} /> {t.projects.linkGithub}
        </button>
        <button
          type="button"
          className="secondary"
          onClick={isVerified ? onNewScan : onVerify}
        >
          {isVerified ? <Play size={15} /> : <ShieldCheck size={15} />}
          {isVerified ? t.projects.startScan : t.projects.verifyOwnership}
        </button>
        <button
          type="button"
          className="icon-button danger-text"
          aria-label={`${t.projects.deleteAria}: ${project.name}`}
          onClick={onDeleteProject}
        >
          <Trash2 size={17} />
        </button>
      </div>
    </article>
  );
}

// 6. Main Component
export default function ProjectsView({
  projects,
  scans,
  preview,
  onVerify,
  onNewScan,
  onOpenRepos,
  onAddProject,
  onDeleteProject,
}: ProjectsViewProps) {
  const { t, lang } = useI18n();

  return (
    <section className="project-grid">
      {projects.map((p) => (
        <ProjectCard
          key={p.id}
          project={p}
          scans={scans}
          lang={lang}
          preview={preview}
          onVerify={() => onVerify(p)}
          onNewScan={() => onNewScan(p)}
          onOpenRepos={onOpenRepos}
          onDeleteProject={() => onDeleteProject(p)}
        />
      ))}
      <button type="button" className="add-project-card" onClick={onAddProject}>
        <span>
          <Plus size={26} />
        </span>
        <b>{t.projects.addCardTitle}</b>
        <small>{t.projects.addCardSubtitle}</small>
      </button>
    </section>
  );
}
