'use client';

// 1. Imports
import { useState } from 'react';
import { Copy, FileCode2, ShieldCheck } from 'lucide-react';
import Modal from '@/components/modal';
import { useI18n } from '@/lib/i18n';
import type { Project } from '@/lib/types';

// 2. Config / Constants
const WELL_KNOWN_PATH = '/.well-known/aegis-audit.txt';

// 3. Types
export type VerifyDomainModalProps = {
  project: Project;
  busy: string;
  onClose: () => void;
  onCopy: (text: string) => Promise<void>;
  onVerify: (method: 'file' | 'dns') => Promise<void>;
};

// 4. Helpers / Hooks
function buildVerificationUrls(rawUrl: string): { fileUrl: string; dnsHost: string } {
  try {
    const parsed = new URL(rawUrl);
    return {
      fileUrl: new URL(WELL_KNOWN_PATH, parsed.origin).href,
      dnsHost: `_aegis-audit.${parsed.hostname}`,
    };
  } catch {
    return {
      fileUrl: WELL_KNOWN_PATH,
      dnsHost: '_aegis-audit.example.com',
    };
  }
}

// 5. Sub-components
function TokenCopyBox({
  token,
  copyAria,
  onCopy,
}: {
  token: string;
  copyAria: string;
  onCopy: () => void;
}) {
  return (
    <div className="token-box">
      <code>{token}</code>
      <button type="button" aria-label={copyAria} onClick={onCopy}>
        <Copy size={16} />
      </button>
    </div>
  );
}

// 6. Main Component
export default function VerifyDomainModal({
  project,
  busy,
  onClose,
  onCopy,
  onVerify,
}: VerifyDomainModalProps) {
  const { t } = useI18n();
  const [localError, setLocalError] = useState('');
  const { fileUrl, dnsHost } = buildVerificationUrls(project.url);

  async function handleVerify(method: 'file' | 'dns') {
    setLocalError('');
    try {
      await onVerify(method);
    } catch (e) {
      setLocalError(e instanceof Error ? e.message : t.errors.actionFailed);
    }
  }

  return (
    <Modal error={localError} title={t.projects.verifyTitle} subtitle={project.name} onClose={onClose}>
      <div className="verify-options">
        <h3>
          <FileCode2 size={18} /> {t.projects.verifyFileHeading}
        </h3>
        <p>{t.projects.verifyFileDesc}</p>
        <code dir="ltr">{fileUrl}</code>
        <TokenCopyBox
          token={project.token}
          copyAria={t.projects.copyTokenAria}
          onCopy={() => void onCopy(project.token)}
        />
        <button
          type="button"
          className="primary wide"
          disabled={!!busy}
          onClick={() => void handleVerify('file')}
        >
          <ShieldCheck size={17} /> {t.projects.verifyFileBtn}
        </button>

        <div className="or-divider">{t.projects.verifyDnsDivider}</div>
        <code dir="ltr">{dnsHost}</code>
        <code dir="ltr">aegis-audit={project.token}</code>
        <button
          type="button"
          className="secondary wide"
          disabled={!!busy}
          onClick={() => void handleVerify('dns')}
        >
          {t.projects.verifyDnsBtn}
        </button>
      </div>
    </Modal>
  );
}
