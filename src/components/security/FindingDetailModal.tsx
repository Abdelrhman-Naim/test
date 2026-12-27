'use client';

// 1. Imports
import { useState } from 'react';
import {
  CheckCircle2,
  Command,
  Copy,
  EyeOff,
  FileCode2,
  GitBranch,
  LoaderCircle,
  RotateCcw,
  ShieldAlert,
  Terminal,
} from 'lucide-react';
import Modal from '@/components/modal';
import { explainFinding, generatePrompt, type ExplainFindingResponse } from '@/lib/client-api';
import { useI18n, type Lang } from '@/lib/i18n';
import { remediationPrompt, buildTargetedPrompt, type PromptTarget } from '@/lib/prompts';
import { getRuleSecurityMeta } from '@/lib/security-metadata';
import type { Finding, SecurityDetail } from '@/lib/types';

// 2. Config / Constants
const DEFAULT_PROMPT_ROWS = 12;

// 3. Types
export type FindingDetailModalProps = {
  finding: Finding;
  scanId: string;
  preview: boolean;
  busy: string;
  onClose: () => void;
  onToggleSuppress: (finding: Finding, reason?: string) => Promise<void>;
  onCopy: (text: string) => Promise<void>;
};

// 4. Helpers / Hooks
function resolveProviderLabel(
  provider: ExplainFindingResponse['provider'],
  labels: { gemini: string; groq: string; ollama: string; fallback: string },
): string {
  if (provider === 'template-fallback') return labels.fallback;
  return labels[provider];
}

function resolveSecurityMeta(finding: Finding, lang: Lang) {
  const meta = getRuleSecurityMeta(finding.rule);
  const cweId = finding.cweId ?? meta.cweId;
  const owaspCategory = finding.owaspCategory ?? meta.owaspCategory;
  let attackVector = finding.attackVector ?? meta.attackVector.en;
  if (lang === 'ar') {
    attackVector =
      finding.attackVector && finding.attackVector !== meta.attackVector.en
        ? finding.attackVector
        : meta.attackVector.ar;
  }
  return { cweId, owaspCategory, attackVector };
}

function formatEpssValue(
  score: number | undefined,
  percentile: number | undefined,
  suffix: string,
): string | null {
  if (typeof score !== 'number') return null;
  const pct = `${(score * 100).toFixed(1)}%`;
  if (typeof percentile !== 'number') return pct;
  return `${pct} (${(percentile * 100).toFixed(0)}${suffix})`;
}

// 5. Sub-components
function SecurityDetailsSection({ detail }: { detail?: SecurityDetail }) {
  const { t } = useI18n();
  if (!detail) return null;

  return (
    <div className="security-detail">
      <span className={`security-basis ${detail.basis}`}>
        {t.findingModal.basisLabels[detail.basis]}
      </span>
      <p>
        <b>{t.findingModal.remediationMethod}:</b> {detail.method}
      </p>
      <p>
        <b>{t.findingModal.remediationImpact}:</b> {detail.impact}
      </p>
      <h4>{t.findingModal.fixStepsTitle}</h4>
      <ol>
        {detail.fixSteps.map((step) => (
          <li key={step}>{step}</li>
        ))}
      </ol>
      <h4>{t.findingModal.verificationTitle}</h4>
      <ul>
        {detail.verification.map((step) => (
          <li key={step}>{step}</li>
        ))}
      </ul>
      {detail.references.length > 0 && (
        <p className="security-references">
          {detail.references.map((ref) => (
            <a key={ref.url} href={ref.url} target="_blank" rel="noopener noreferrer">
              {ref.label} ↗
            </a>
          ))}
        </p>
      )}
    </div>
  );
}

function MetadataBadges({
  finding,
  cweId,
  owaspCategory,
  epssText,
}: {
  finding: Finding;
  cweId: string;
  owaspCategory: string;
  epssText: string | null;
}) {
  const { t } = useI18n();
  const suppressed = finding.status === 'suppressed';
  const confidenceText =
    finding.confidence === 'high' ? t.findingModal.confidenceHigh : t.findingModal.confidenceMedium;

  return (
    <div className="detail-meta">
      <span className={`badge ${finding.severity}`}>
        <i />
        {t.severity[finding.severity]}
      </span>
      <span className="badge info">{cweId}</span>
      <span className="badge info">{owaspCategory}</span>
      {epssText && (
        <span className="badge medium">
          {t.findingModal.epssLabel}: {epssText}
        </span>
      )}
      <span className={suppressed ? 'badge warning' : 'badge'}>
        {suppressed ? t.findingModal.suppressedLabel : t.findingModal.openLabel}
      </span>
      <span>
        <CheckCircle2 size={14} /> {t.findingModal.confidenceLabel}: {confidenceText}
      </span>
      <span>{t.findingModal.unverifiedNotice}</span>
    </div>
  );
}

function SuppressionControls({
  suppressed,
  reason,
  disabled,
  onReason,
  onToggle,
}: {
  suppressed: boolean;
  reason: string;
  disabled: boolean;
  onReason: (val: string) => void;
  onToggle: () => void;
}) {
  const { t } = useI18n();

  return (
    <div className="suppress-bar">
      {!suppressed && (
        <input
          type="text"
          value={reason}
          onChange={(e) => onReason(e.target.value)}
          placeholder={t.findingModal.suppressReasonPlaceholder}
          aria-label={t.findingModal.suppressReasonPlaceholder}
          disabled={disabled}
        />
      )}
      <button
        type="button"
        className="secondary"
        disabled={disabled}
        onClick={onToggle}
      >
        {suppressed ? <RotateCcw size={15} /> : <EyeOff size={15} />}
        {suppressed ? t.findingModal.restoreBtn : t.findingModal.suppressBtn}
      </button>
    </div>
  );
}

// 6. Main Component
export default function FindingDetailModal({
  finding,
  scanId,
  preview,
  busy,
  onClose,
  onToggleSuppress,
  onCopy,
}: FindingDetailModalProps) {
  const { t, lang } = useI18n();
  const [prompt, setPrompt] = useState('');
  const [aiResult, setAiResult] = useState<ExplainFindingResponse | null>(null);
  const [localBusy, setLocalBusy] = useState('');
  const [localError, setLocalError] = useState('');
  const [suppressReason, setSuppressReason] = useState('');
  const [promptTarget, setPromptTarget] = useState<PromptTarget>('generic');

  const meta = resolveSecurityMeta(finding, lang);
  const epssText = formatEpssValue(
    finding.epssScore,
    finding.epssPercentile,
    t.findingModal.percentileSuffix,
  );
  const suppressed = finding.status === 'suppressed';
  const categoryLabel = t.categories[finding.category]?.label ?? finding.category;
  const activeBusy = localBusy || busy;

  async function handleGeneratePrompt(overrideTarget?: PromptTarget) {
    const chosen = overrideTarget ?? promptTarget;
    setLocalError('');
    if (chosen !== 'generic') {
      setPrompt(buildTargetedPrompt([finding], { target: chosen, lang }));
      return;
    }
    if (preview) {
      const next = remediationPrompt(finding, lang);
      setPrompt(next);
      return;
    }
    setLocalBusy('prompt');
    try {
      const data = await generatePrompt(scanId, finding.id, lang);
      setPrompt(data.prompt);
    } catch (e) {
      setLocalError(e instanceof Error ? e.message : t.errors.actionFailed);
    } finally {
      setLocalBusy('');
    }
  }

  async function handleExplain() {
    if (preview) return;
    setLocalError('');
    setLocalBusy('ai');
    try {
      const data = await explainFinding(scanId, finding.id, lang);
      setAiResult(data);
      if (!prompt && data.customPrompt) {
        setPrompt(data.customPrompt);
      }
    } catch (e) {
      setLocalError(e instanceof Error ? e.message : t.errors.actionFailed);
    } finally {
      setLocalBusy('');
    }
  }

  async function handleSuppressClick() {
    setLocalError('');
    setLocalBusy('suppress');
    try {
      await onToggleSuppress(finding, suppressReason);
      setSuppressReason('');
    } catch (e) {
      setLocalError(e instanceof Error ? e.message : t.errors.actionFailed);
    } finally {
      setLocalBusy('');
    }
  }

  return (
    <Modal
      error={localError}
      wide
      title={finding.title}
      subtitle={`${categoryLabel} · ${finding.rule}`}
      onClose={onClose}
    >
      <MetadataBadges
        finding={finding}
        cweId={meta.cweId}
        owaspCategory={meta.owaspCategory}
        epssText={epssText}
      />

      <div className="attack-vector-box">
        <span>
          <ShieldAlert size={15} /> {t.findingModal.attackVectorLabel}
        </span>
        <p>{meta.attackVector}</p>
      </div>

      <h3>{t.findingModal.whatWeFound}</h3>
      <p>{finding.description}</p>

      <div className="evidence k-reticle">
        <span>
          <Terminal size={15} /> {t.findingModal.evidenceLabel}
        </span>
        <pre>{finding.evidence}</pre>
        <code dir="ltr">{finding.url}</code>
        {finding.file && (
          <p>
            <b>{t.findingModal.fileAndLine}: </b>
            <bdi>
              {finding.file}:{finding.line ?? '—'}
            </bdi>{' '}
            <a
              href={finding.url + (finding.line ? `#L${finding.line}` : '')}
              target="_blank"
              rel="noopener noreferrer"
            >
              {t.common.openSource} ↗
            </a>
          </p>
        )}
      </div>

      <h3>{t.findingModal.recommendedFix}</h3>
      <p>{finding.recommendation}</p>

      <SecurityDetailsSection detail={finding.security} />

      {!finding.security && finding.checks.length > 0 && (
        <>
          <h3>{t.findingModal.verificationTitle}</h3>
          <ul>
            {finding.checks.map((check) => (
              <li key={check}>{check}</li>
            ))}
          </ul>
        </>
      )}

      <SuppressionControls
        suppressed={suppressed}
        reason={suppressReason}
        disabled={!!activeBusy || preview}
        onReason={setSuppressReason}
        onToggle={() => void handleSuppressClick()}
      />

      <div className="k-studio-targets" role="group" aria-label={lang === 'ar' ? 'اختر أداة الذكاء الاصطناعي' : 'Prompt target IDE'}>
        {(['generic', 'cursor', 'claude-code', 'codex', 'copilot'] as PromptTarget[]).map((tgt) => (
          <button
            key={tgt}
            type="button"
            className={promptTarget === tgt ? 'k-studio-pill active' : 'k-studio-pill'}
            onClick={() => {
              setPromptTarget(tgt);
              if (prompt) void handleGeneratePrompt(tgt);
            }}
          >
            {tgt}
          </button>
        ))}
      </div>

      <div className="detail-actions">
        <button
          type="button"
          className="primary"
          disabled={!!activeBusy}
          onClick={() => void handleGeneratePrompt()}
        >
          {localBusy === 'prompt' ? (
            <LoaderCircle className="spin" size={17} />
          ) : (
            <FileCode2 size={17} />
          )}
          {prompt ? t.findingModal.regeneratePromptBtn : t.findingModal.generatePromptBtn}
        </button>

        <button
          type="button"
          className="secondary"
          disabled={!!activeBusy || preview}
          title={preview ? t.findingModal.aiPreviewHint : undefined}
          onClick={() => void handleExplain()}
        >
          {localBusy === 'ai' ? <LoaderCircle className="spin" size={17} /> : <Command size={17} />}
          {t.findingModal.aiExplainBtn}
        </button>
      </div>

      {aiResult && (
        <div className="ai-answer">
          <div className="ai-answer-header">
            <span className="tiny-badge">{t.findingModal.aiBadge}</span>
            <span className="provider-badge" dir="ltr">
              {resolveProviderLabel(aiResult.provider, t.findingModal.providers)}
            </span>
          </div>
          <pre>{aiResult.analysis}</pre>
        </div>
      )}

      {prompt && (
        <div className="prompt-output">
          <div>
            <b>{t.findingModal.fixPromptTitle}</b>
            <button type="button" onClick={() => void onCopy(prompt)}>
              <Copy size={15} /> {t.common.copy}
            </button>
          </div>
          <textarea
            aria-label={t.findingModal.fixPromptTitle}
            readOnly
            value={prompt}
            rows={DEFAULT_PROMPT_ROWS}
          />
          <small>{t.findingModal.promptTemplateNote}</small>
        </div>
      )}

      <div className="detail-later">
        <GitBranch size={17} />
        <span>{t.findingModal.patchNotImplementedNote}</span>
      </div>
    </Modal>
  );
}
