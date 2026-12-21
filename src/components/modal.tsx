'use client';

// 1. Imports
import React, { useRef } from 'react';
import { X } from 'lucide-react';
import { useI18n } from '@/lib/i18n';

// 2. Config / Constants
const FOCUSABLE_SELECTOR =
  'button:not(:disabled),input:not(:disabled),select:not(:disabled),textarea:not(:disabled),a[href]';

// 3. Types
export type ModalProps = {
  title: string;
  subtitle?: string;
  children: React.ReactNode;
  onClose: () => void;
  wide?: boolean;
  error?: string;
};

// 4. Helpers / Hooks
function handleTrapTab(e: React.KeyboardEvent<HTMLElement>, container: HTMLElement | null) {
  if (e.key !== 'Tab' || !container) return;
  const els = container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR);
  if (!els.length) return;
  const first = els[0];
  const last = els[els.length - 1];
  if (e.shiftKey && document.activeElement === first) {
    e.preventDefault();
    last.focus();
  } else if (!e.shiftKey && document.activeElement === last) {
    e.preventDefault();
    first.focus();
  }
}

// 5. Sub-components
function ModalHeader({
  title,
  subtitle,
  closeLabel,
  onClose,
}: {
  title: string;
  subtitle?: string;
  closeLabel: string;
  onClose: () => void;
}) {
  return (
    <header>
      <div>
        <h2 id="dialog-title">{title}</h2>
        {subtitle && <p>{subtitle}</p>}
      </div>
      <button autoFocus type="button" className="icon-button" onClick={onClose} aria-label={closeLabel}>
        <X size={20} />
      </button>
    </header>
  );
}

// 6. Main Component
export default function Modal({ title, subtitle, children, onClose, wide = false, error }: ModalProps) {
  const ref = useRef<HTMLElement>(null);
  const { t } = useI18n();

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <section
        ref={ref}
        className={wide ? 'modal wide-modal' : 'modal'}
        role="dialog"
        aria-modal="true"
        aria-labelledby="dialog-title"
        onClick={(e) => e.stopPropagation()}
        onKeyDown={(e) => handleTrapTab(e, ref.current)}
      >
        <ModalHeader
          title={title}
          subtitle={subtitle}
          closeLabel={t.common.closeDialog}
          onClose={onClose}
        />
        <div className="modal-body">
          {error && (
            <div className="alert error" role="alert">
              {error}
            </div>
          )}
          {children}
        </div>
      </section>
    </div>
  );
}
