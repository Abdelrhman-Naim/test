'use client';

import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  FileSearch,
  FolderKanban,
  GitBranch,
  Languages,
  LayoutDashboard,
  Moon,
  Network,
  Plus,
  ScanLine,
  Search,
  Settings,
  Sun,
  X,
} from 'lucide-react';
import { useI18n, type AppTab } from '@/lib/i18n';
import type { Project, Scan } from '@/lib/types';

type PaletteItem = {
  id: string;
  group: string;
  label: string;
  hint?: string;
  Icon: typeof Search;
  action: () => void;
};

export type CommandPaletteProps = {
  open: boolean;
  onClose: () => void;
  projects: Project[];
  scans: Scan[];
  onTab: (tab: AppTab) => void;
  onSelectProject: (project: Project) => void;
  onSelectScan: (scan: Scan) => void;
  onAddProject: () => void;
  onNewScan: () => void;
};

function toggleTheme(): void {
  const cur = document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light';
  const next = cur === 'dark' ? 'light' : 'dark';
  document.documentElement.dataset.theme = next;
  try {
    localStorage.setItem('aegis-theme', next);
  } catch {
    // Ignore storage errors
  }
}

export default function CommandPalette({
  open,
  onClose,
  projects,
  scans,
  onTab,
  onSelectProject,
  onSelectScan,
  onAddProject,
  onNewScan,
}: CommandPaletteProps) {
  const { t, lang, setLang } = useI18n();
  const isAr = lang === 'ar';
  const [query, setQuery] = useState('');
  const [cursor, setCursor] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (open) {
      setQuery('');
      setCursor(0);
      setTimeout(() => inputRef.current?.focus(), 20);
    }
  }, [open]);

  const items = useMemo<PaletteItem[]>(() => {
    const actionsGroup = isAr ? 'إجراءات سريعة' : 'Quick Actions';
    const navGroup = isAr ? 'التنقل' : 'Navigation';
    const projGroup = isAr ? 'المشاريع' : 'Projects';
    const scanGroup = isAr ? 'أحدث الفحوصات' : 'Recent Scans';

    const list: PaletteItem[] = [
      { id: 'act-add', group: actionsGroup, label: t.shell.addProjectBtn, Icon: Plus, action: onAddProject },
      { id: 'act-scan', group: actionsGroup, label: t.shell.newScanBtn, Icon: ScanLine, action: onNewScan },
      {
        id: 'act-theme',
        group: actionsGroup,
        label: isAr ? 'تبديل المظهر (فاتح / داكن)' : 'Toggle theme (Light / Dark)',
        Icon: Moon,
        action: toggleTheme,
      },
      {
        id: 'act-lang',
        group: actionsGroup,
        label: isAr ? 'Switch language to English' : 'التبديل إلى العربية',
        Icon: Languages,
        action: () => setLang(lang === 'en' ? 'ar' : 'en'),
      },
      { id: 'nav-projects', group: navGroup, label: t.shell.nav.projects, Icon: FolderKanban, action: () => onTab('projects') },
      { id: 'nav-activity', group: navGroup, label: t.shell.nav.activity, Icon: Activity, action: () => onTab('activity') },
      { id: 'nav-overview', group: navGroup, label: t.shell.nav.overview, Icon: LayoutDashboard, action: () => onTab('overview') },
      { id: 'nav-reports', group: navGroup, label: t.shell.nav.reports, Icon: FileSearch, action: () => onTab('reports') },
      { id: 'nav-services', group: navGroup, label: t.shell.nav.services, Icon: Network, action: () => onTab('services') },
      { id: 'nav-repos', group: navGroup, label: t.shell.nav.repositories, Icon: GitBranch, action: () => onTab('repositories') },
      { id: 'nav-settings', group: navGroup, label: t.shell.nav.settings, Icon: Settings, action: () => onTab('settings') },
    ];

    for (const p of projects.slice(0, 8)) {
      list.push({
        id: `proj-${p.id}`,
        group: projGroup,
        label: p.name,
        hint: p.url,
        Icon: Sun,
        action: () => onSelectProject(p),
      });
    }

    for (const s of scans.slice(0, 6)) {
      list.push({
        id: `scan-${s.id}`,
        group: scanGroup,
        label: `${(s.kind ?? 'url').toUpperCase()} · ${s.id.slice(0, 8)}`,
        hint: s.status,
        Icon: FileSearch,
        action: () => onSelectScan(s),
      });
    }

    const needle = query.trim().toLowerCase();
    if (!needle) return list;
    return list.filter((it) => `${it.label} ${it.hint ?? ''} ${it.group}`.toLowerCase().includes(needle));
  }, [isAr, lang, onAddProject, onNewScan, onSelectProject, onSelectScan, onTab, projects, query, scans, setLang, t]);

  useEffect(() => {
    setCursor(0);
  }, [query]);

  if (!open) return null;

  const runItem = (item: PaletteItem | undefined) => {
    if (!item) return;
    onClose();
    item.action();
  };

  return (
    <div className="modal-backdrop" role="presentation" onClick={onClose}>
      <div
        className="k-palette k-reticle k-reticle-accent"
        role="dialog"
        aria-modal="true"
        aria-label={isAr ? 'لوحة الأوامر' : 'Command palette'}
        onClick={(e) => e.stopPropagation()}
        onKeyDown={(e) => {
          if (e.key === 'Escape') {
            e.preventDefault();
            onClose();
          } else if (e.key === 'ArrowDown') {
            e.preventDefault();
            setCursor((c) => Math.min(c + 1, Math.max(items.length - 1, 0)));
          } else if (e.key === 'ArrowUp') {
            e.preventDefault();
            setCursor((c) => Math.max(c - 1, 0));
          } else if (e.key === 'Enter') {
            e.preventDefault();
            runItem(items[cursor]);
          }
        }}
      >
        <div className="k-palette-input">
          <Search size={16} />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={isAr ? 'ابحث عن مشروع أو فحص أو أمر…' : 'Jump to project, scan, or command…'}
          />
          <button type="button" onClick={onClose} aria-label={t.common.closeDialog}>
            <X size={15} />
          </button>
        </div>

        <div className="k-palette-list" role="listbox">
          {items.length === 0 ? (
            <div className="k-palette-empty">{isAr ? 'لا توجد نتائج مطابقة.' : 'No matching commands.'}</div>
          ) : (
            items.map((item, idx) => (
              <button
                key={item.id}
                type="button"
                role="option"
                aria-selected={idx === cursor}
                className={idx === cursor ? 'k-palette-item active' : 'k-palette-item'}
                onMouseEnter={() => setCursor(idx)}
                onClick={() => runItem(item)}
              >
                <item.Icon size={15} />
                <span className="k-palette-label">{item.label}</span>
                {item.hint && <small dir="ltr">{item.hint}</small>}
                <span className="k-palette-group">{item.group}</span>
              </button>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
