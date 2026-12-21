'use client';

// 1. Imports
import { useState } from 'react';
import { GitBranch, Link2, LoaderCircle, Play, Unplug } from 'lucide-react';
import { api } from '@/lib/client-api';
import { useI18n } from '@/lib/i18n';
import type { RepositoryLink } from '@/lib/types';

// 2. Config / Constants
const REPO_URL_PLACEHOLDER = 'https://github.com/owner/repository';

// 3. Types
type RepositoryPanelProps = {
  projectId: string;
  projectName: string;
  link?: RepositoryLink;
  preview?: boolean;
  onChanged: () => Promise<void>;
  onScan: () => void;
};

// 4. Helpers / Hooks
function buildRepoSummary(
  link: RepositoryLink,
  labels: { privateLabel: string; publicLabel: string; tokenSaved: string; publicRead: string },
): string {
  const visibility = link.private ? labels.privateLabel : labels.publicLabel;
  const auth = link.hasToken ? labels.tokenSaved : labels.publicRead;
  return `${visibility} · ${auth}`;
}

function resolveEditButtonLabel(
  preview: boolean,
  editing: boolean,
  labels: { previewLinkBtn: string; cancel: string; changeLinkBtn: string },
): string {
  if (preview) return labels.previewLinkBtn;
  if (editing) return labels.cancel;
  return labels.changeLinkBtn;
}

// 5. Sub-components
function ConnectedRepoCard({
  link,
  busy,
  preview,
  editing,
  onScan,
  onToggleEdit,
  onDisconnect,
}: {
  link: RepositoryLink;
  busy: string;
  preview: boolean;
  editing: boolean;
  onScan: () => void;
  onToggleEdit: () => void;
  onDisconnect: () => void;
}) {
  const { t } = useI18n();
  const metaText = buildRepoSummary(link, t.repository);
  const editLabel = resolveEditButtonLabel(preview, editing, {
    previewLinkBtn: t.repository.previewLinkBtn,
    cancel: t.common.cancel,
    changeLinkBtn: t.repository.changeLinkBtn,
  });

  return (
    <div className="repository-connected">
      <b dir="ltr">
        {link.owner}/{link.name}
      </b>
      <span>
        <GitBranch size={14} />
        <bdi>{link.branch}</bdi> · {metaText}
      </span>
      <div>
        <button type="button" className="primary" disabled={!!busy || preview} onClick={onScan}>
          <Play size={15} /> {t.repository.scanRepoBtn}
        </button>
        <button type="button" className="secondary" disabled={!!busy} onClick={onToggleEdit}>
          {editLabel}
        </button>
        <button type="button" className="secondary" disabled={!!busy || preview} onClick={onDisconnect}>
          <Unplug size={15} /> {t.repository.unlinkBtn}
        </button>
      </div>
    </div>
  );
}

function TokenGuideDetails() {
  const { t } = useI18n();
  return (
    <details>
      <summary>{t.repository.guideSummary}</summary>
      <ol>
        {t.repository.guideSteps.map((step) => (
          <li key={step}>{step}</li>
        ))}
      </ol>
      <p>{t.repository.guideNote}</p>
    </details>
  );
}

// 6. Main Component
export default function RepositoryPanel({
  projectId,
  projectName,
  link,
  preview = false,
  onChanged,
  onScan,
}: RepositoryPanelProps) {
  const { t } = useI18n();
  const [editing, setEditing] = useState(!link);
  const [url, setUrl] = useState(link ? `https://github.com/${link.owner}/${link.name}` : '');
  const [branch, setBranch] = useState(link?.branch ?? '');
  const [token, setToken] = useState('');
  const [authorized, setAuthorized] = useState(false);
  const [busy, setBusy] = useState('');
  const [error, setError] = useState('');

  async function connect() {
    setBusy('link');
    setError('');
    try {
      await api(`projects/${projectId}/repository`, 'POST', { url, branch, token, authorized });
      setToken('');
      setEditing(false);
      await onChanged();
    } catch (e) {
      setError(e instanceof Error ? e.message : t.repository.linkFailed);
    } finally {
      setBusy('');
    }
  }

  async function disconnect() {
    setBusy('unlink');
    setError('');
    try {
      await api(`projects/${projectId}/repository`, 'DELETE', {});
      setToken('');
      setEditing(true);
      await onChanged();
    } catch (e) {
      setError(e instanceof Error ? e.message : t.repository.unlinkFailed);
    } finally {
      setBusy('');
    }
  }

  return (
    <section className="repository-panel card" aria-label={`${t.repository.ariaPrefix} ${projectName}`}>
      <header>
        <span className="setting-icon">
          <GitBranch size={23} />
        </span>
        <div>
          <h2>{projectName}</h2>
          <p>{t.repository.subtitle}</p>
        </div>
      </header>

      {error && (
        <p className="alert error" role="alert">
          {error}
        </p>
      )}

      {link && (
        <ConnectedRepoCard
          link={link}
          busy={busy}
          preview={preview}
          editing={editing}
          onScan={onScan}
          onToggleEdit={() => setEditing((prev) => !prev)}
          onDisconnect={disconnect}
        />
      )}

      {editing && (
        <div className="repository-form">
          <label>
            {t.repository.repoUrlLabel}
            <input
              dir="ltr"
              type="url"
              autoComplete="off"
              placeholder={REPO_URL_PLACEHOLDER}
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              disabled={preview}
            />
          </label>

          <label>
            {t.repository.branchInputLabel}
            <input
              dir="ltr"
              autoComplete="off"
              placeholder={t.repository.branchInputPlaceholder}
              value={branch}
              onChange={(e) => setBranch(e.target.value)}
              disabled={preview}
            />
          </label>

          <label>
            {t.repository.tokenLabel}
            <input
              dir="ltr"
              type="password"
              autoComplete="new-password"
              spellCheck={false}
              placeholder={t.repository.tokenPlaceholder}
              value={token}
              onChange={(e) => setToken(e.target.value)}
              disabled={preview}
            />
          </label>

          <p className="muted">{t.repository.tokenHint}</p>
          <TokenGuideDetails />

          <label className="checkbox-label">
            <input
              type="checkbox"
              checked={authorized}
              onChange={(e) => setAuthorized(e.target.checked)}
              disabled={preview}
            />
            <span>{t.repository.authCheckbox}</span>
          </label>

          <button
            type="button"
            className="primary"
            disabled={!!busy || !authorized || !url || preview}
            onClick={connect}
          >
            {busy === 'link' ? <LoaderCircle className="spin" size={16} /> : <Link2 size={16} />}
            {t.repository.verifyAndLinkBtn}
          </button>
        </div>
      )}

      {preview && <p className="notice-box">{t.repository.previewNotice}</p>}
      <p className="repository-footnote">{t.repository.footnote}</p>
    </section>
  );
}
