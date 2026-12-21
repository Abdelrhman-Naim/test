'use client';

// 1. Imports
import { FileSearch, GitBranch, Globe, Play, Plus, ShieldCheck, Trash2 } from 'lucide-react';
import { useI18n } from '@/lib/i18n';
import type { Project, Scan } from '@/lib/types';

// 2. Config / Constants
const DATE_OPTIONS: Intl.DateTimeFormatOptions = {
  month: 'short',
  day: 'numeric',
  hour: '2-digit',
  minute: '2-digit',
};

// 3. Types
export type ProjectsViewProps = {
  projects: Project[];
  scans: Scan[];
  onVerify: (project: Project) => void;
  onNewScan: (project: Project) => void;
  onOpenRepos: () => void;
  onAddProject: () => void;
  onDeleteProject: (project: Project) => void;
};

// 4. Helpers / Hooks
function formatDate(timestamp: number, lang: 'en' | 'ar'): string {
  return new Intl.DateTimeFormat(lang, DATE_OPTIONS).format(timestamp);
}

// 5. Sub-components
function ProjectCard({
  project,
  scansCount,
  lang,
  onVerify,
  onNewScan,
  onOpenRepos,
  onDeleteProject,
}: {
  project: Project;
  scansCount: number;
  lang: 'en' | 'ar';
  onVerify: () => void;
  onNewScan: () => void;
  onOpenRepos: () => void;
  onDeleteProject: () => void;
}) {
  const { t } = useI18n();
  const isVerified = project.verified_until > Date.now();

  return (
    <article className="project-card">
      <div className="project-top">
        <span className="project-icon">
          <Globe size={24} />
        </span>
        <span className={isVerified ? 'status complete' : 'status pending'}>
          {isVerified ? t.projects.verified : t.projects.pendingVerification}
        </span>
      </div>
      <h2>{project.name}</h2>
      <p className="project-url" dir="ltr">
        {project.url}
      </p>
      <div className="project-meta">
        <span>
          <FileSearch size={15} /> {scansCount} {t.projects.scansCount}
        </span>
        <small>{formatDate(project.created_at, lang)}</small>
      </div>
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
          scansCount={scans.filter((s) => s.project_id === p.id).length}
          lang={lang}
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
