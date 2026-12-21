'use client';

// 1. Imports
import { useState } from 'react';
import { Plus } from 'lucide-react';
import Modal from '@/components/modal';
import { useI18n } from '@/lib/i18n';

// 2. Config / Constants
const MIN_PROJECT_NAME = 2;
const MAX_PROJECT_NAME = 80;

// 3. Types
export type AddProjectModalProps = {
  busy: string;
  onClose: () => void;
  onCreate: (name: string, url: string) => Promise<void>;
};

// 4. Helpers / Hooks
function trimProjectInputs(name: string, url: string) {
  return { name: name.trim(), url: url.trim() };
}

// 5. Sub-components
function AddProjectHint({ text }: { text: string }) {
  return <p className="form-hint">{text}</p>;
}

// 6. Main Component
export default function AddProjectModal({ busy, onClose, onCreate }: AddProjectModalProps) {
  const { t } = useI18n();
  const [name, setName] = useState('');
  const [url, setUrl] = useState('');
  const [localError, setLocalError] = useState('');

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setLocalError('');
    try {
      const cleaned = trimProjectInputs(name, url);
      await onCreate(cleaned.name, cleaned.url);
    } catch (err) {
      setLocalError(err instanceof Error ? err.message : t.errors.actionFailed);
    }
  }

  return (
    <Modal
      error={localError}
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
            minLength={MIN_PROJECT_NAME}
            maxLength={MAX_PROJECT_NAME}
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
        <AddProjectHint text={t.projects.projectUrlHint} />
        <button type="submit" className="primary wide" disabled={!!busy}>
          <Plus size={17} /> {t.projects.createAndVerifyBtn}
        </button>
      </form>
    </Modal>
  );
}
