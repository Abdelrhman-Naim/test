'use client';

// 1. Imports
import { useState } from 'react';
import KestrelSelect from '@/components/shared/KestrelSelect';
import type { ApiConfigInfo } from '@/lib/api-tests';
import { api } from '@/lib/client-api';
import { useI18n } from '@/lib/i18n';
import { parseOpenApiJson, type ImportedEndpoint } from '@/lib/openapi-import';
import type { Project } from '@/lib/types';

// 2. Config / Constants
const INITIAL_FORM = {
  origin: '',
  kind: 'api',
  proofPath: '/.well-known/aegis-audit.txt',
  publicKey: '',
  tokenA: '',
  tokenB: '',
  pathA: '',
  pathB: '',
  markerA: 'aegis-test-owner-a',
  markerB: 'aegis-test-owner-b',
  staging: false,
};

// 3. Types
type ApiFormState = typeof INITIAL_FORM;

type ApiTestPanelProps = {
  project: Project;
  config?: ApiConfigInfo;
  preview: boolean;
  onChanged: () => Promise<void>;
};

// 4. Helpers / Hooks
function buildFieldConfig(t: ReturnType<typeof useI18n>['t']) {
  return {
    origin: { label: t.apiTest.originLabel, placeholder: t.apiTest.originPlaceholder, secret: false },
    proofPath: { label: t.apiTest.proofPathLabel, placeholder: '/.well-known/aegis-audit.txt', secret: false },
    publicKey: { label: t.apiTest.publicKeyLabel, placeholder: t.apiTest.publicKeyPlaceholder, secret: true },
    tokenA: { label: t.apiTest.tokenALabel, placeholder: '', secret: true },
    tokenB: { label: t.apiTest.tokenBLabel, placeholder: '', secret: true },
    pathA: { label: t.apiTest.pathALabel, placeholder: t.apiTest.pathAPlaceholder, secret: false },
    markerA: { label: t.apiTest.markerALabel, placeholder: 'aegis-test-owner-a', secret: false },
    pathB: { label: t.apiTest.pathBLabel, placeholder: t.apiTest.pathBPlaceholder, secret: false },
    markerB: { label: t.apiTest.markerBLabel, placeholder: 'aegis-test-owner-b', secret: false },
  } as const;
}

// 5. Sub-components
function TextInputField({
  label,
  value,
  placeholder,
  secret,
  required,
  disabled,
  onChange,
}: {
  label: string;
  value: string;
  placeholder: string;
  secret: boolean;
  required: boolean;
  disabled: boolean;
  onChange: (next: string) => void;
}) {
  return (
    <label>
      {label}
      <input
        dir="ltr"
        type={secret ? 'password' : 'text'}
        autoComplete="off"
        value={value}
        placeholder={placeholder}
        required={required}
        disabled={disabled}
        maxLength={secret ? 4096 : 1500}
        onChange={(e) => onChange(e.target.value)}
      />
    </label>
  );
}

function ActiveApiConfigCard({
  config,
  projectToken,
  busy,
  preview,
  onVerify,
  onDelete,
}: {
  config: ApiConfigInfo;
  projectToken: string;
  busy: boolean;
  preview: boolean;
  onVerify: () => void;
  onDelete: () => void;
}) {
  const { t } = useI18n();
  const isVerified = config.verifiedUntil > Date.now();

  return (
    <div>
      <p>
        <bdi>{config.origin}</bdi> · {isVerified ? t.apiTest.verifiedReady : t.apiTest.needsVerify}
      </p>
      <p>
        {t.apiTest.verifyHint} <bdi>{config.origin + config.proofPath}</bdi>
      </p>
      <code dir="ltr">{projectToken}</code>
      <div className="button-row">
        <button type="button" className="secondary" disabled={busy || preview} onClick={onVerify}>
          {t.apiTest.verifyOriginBtn}
        </button>
        <button type="button" className="secondary" disabled={busy || preview} onClick={onDelete}>
          {t.apiTest.deleteConfigBtn}
        </button>
      </div>
    </div>
  );
}

function OpenApiImportHelper({
  onPickPath,
}: {
  onPickPath: (field: 'pathA' | 'pathB', path: string) => void;
}) {
  const { lang } = useI18n();
  const isAr = lang === 'ar';
  const [raw, setRaw] = useState('');
  const [err, setErr] = useState('');
  const [endpoints, setEndpoints] = useState<ImportedEndpoint[]>([]);
  const [skipped, setSkipped] = useState(0);

  function parse() {
    setErr('');
    try {
      const res = parseOpenApiJson(raw);
      setEndpoints(res.endpoints);
      setSkipped(res.skippedUnsafeCount);
    } catch (e) {
      setEndpoints([]);
      setErr(e instanceof Error ? e.message : 'Invalid OpenAPI JSON');
    }
  }

  return (
    <div className="k-openapi-box">
      <b style={{ fontSize: 12 }}>
        {isAr ? 'استيراد OpenAPI / Swagger (JSON محلي)' : 'Import OpenAPI / Swagger (local JSON)'}
      </b>
      <textarea
        dir="ltr"
        rows={3}
        value={raw}
        onChange={(e) => setRaw(e.target.value)}
        placeholder='{"openapi":"3.0.0","paths":{"/api/me":{"get":{"security":[{"bearer":[]}]}}}}'
      />
      <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
        <button type="button" className="secondary" onClick={parse} disabled={!raw.trim()}>
          {isAr ? 'تحليل المسارات' : 'Parse endpoints'}
        </button>
        {skipped > 0 && (
          <small className="muted">
            {isAr ? `تم تجاهل ${skipped} مسارات غير آمنة/كتابة` : `Skipped ${skipped} unsafe/write ops`}
          </small>
        )}
      </div>
      {err && <small className="danger-text">{err}</small>}
      {endpoints.length > 0 && (
        <div className="k-openapi-list">
          {endpoints.slice(0, 12).map((ep) => (
            <div key={`${ep.method}:${ep.path}`} className="k-env-row">
              <span className="tiny-badge">{ep.method}</span>
              <code dir="ltr" style={{ flex: 1 }}>{ep.path}</code>
              <button type="button" className="k-mini-btn" onClick={() => onPickPath('pathA', ep.path)}>
                → A
              </button>
              <button type="button" className="k-mini-btn" onClick={() => onPickPath('pathB', ep.path)}>
                → B
              </button>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

// 6. Main Component
export default function ApiTestPanel({ project, config, preview, onChanged }: ApiTestPanelProps) {
  const { t } = useI18n();
  const [editing, setEditing] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [form, setForm] = useState<ApiFormState>(INITIAL_FORM);
  const fields = buildFieldConfig(t);

  async function runAction(action: 'save' | 'verify' | 'delete') {
    setBusy(true);
    setError('');
    try {
      await api(
        `projects/${project.id}/api-tests`,
        action === 'delete' ? 'DELETE' : 'POST',
        action === 'save' ? form : { action },
      );
      if (action === 'save') {
        setForm((prev) => ({ ...prev, tokenA: '', tokenB: '', publicKey: '' }));
        setEditing(false);
      }
      await onChanged();
    } catch (e) {
      setError(e instanceof Error ? e.message : t.apiTest.saveFailed);
    } finally {
      setBusy(false);
    }
  }

  function updateField<K extends keyof ApiFormState>(key: K, value: ApiFormState[K]) {
    setForm((prev) => ({ ...prev, [key]: value }));
  }

  return (
    <section className="card api-test-panel">
      <h2>{t.apiTest.title}</h2>
      <p>
        {t.apiTest.desc} {project.name}.
      </p>
      <p className="notice-box">{t.apiTest.notice}</p>

      {error && (
        <p className="alert error" role="alert">
          {error}
        </p>
      )}

      {config && (
        <ActiveApiConfigCard
          config={config}
          projectToken={project.token}
          busy={busy}
          preview={preview}
          onVerify={() => void runAction('verify')}
          onDelete={() => void runAction('delete')}
        />
      )}

      <button type="button" className="secondary" onClick={() => setEditing((prev) => !prev)}>
        {config ? t.apiTest.replaceConfigBtn : t.apiTest.setupConfigBtn}
      </button>

      {editing && (
        <OpenApiImportHelper
          onPickPath={(field, path) => updateField(field, path)}
        />
      )}

      {editing && (
        <form
          className="repository-form"
          onSubmit={(e) => {
            e.preventDefault();
            void runAction('save');
          }}
        >
          <TextInputField
            label={fields.origin.label}
            value={form.origin}
            placeholder={fields.origin.placeholder}
            secret={fields.origin.secret}
            required
            disabled={preview}
            onChange={(v) => updateField('origin', v)}
          />

          <label>
            {t.apiTest.resourceKindLabel}
            <KestrelSelect
              ariaLabel={t.apiTest.resourceKindLabel}
              value={form.kind}
              disabled={preview}
              onChange={(val) => updateField('kind', val)}
              options={[
                { value: 'api', label: t.apiTest.kinds.api },
                { value: 'supabase', label: t.apiTest.kinds.supabase },
                { value: 'storage', label: t.apiTest.kinds.storage },
              ]}
            />
          </label>

          {(['proofPath', 'publicKey', 'tokenA', 'tokenB'] as const).map((key) => (
            <TextInputField
              key={key}
              label={fields[key].label}
              value={form[key]}
              placeholder={fields[key].placeholder}
              secret={fields[key].secret}
              required={key !== 'publicKey'}
              disabled={preview}
              onChange={(v) => updateField(key, v)}
            />
          ))}

          <p>{t.apiTest.tokenHint}</p>

          {(['pathA', 'markerA', 'pathB', 'markerB'] as const).map((key) => (
            <TextInputField
              key={key}
              label={fields[key].label}
              value={form[key]}
              placeholder={fields[key].placeholder}
              secret={fields[key].secret}
              required
              disabled={preview}
              onChange={(v) => updateField(key, v)}
            />
          ))}

          <p>{t.apiTest.fixtureHint}</p>

          <label className="checkbox-label">
            <input
              type="checkbox"
              checked={form.staging}
              disabled={preview}
              onChange={(e) => updateField('staging', e.target.checked)}
            />
            <span>{t.apiTest.stagingCheckbox}</span>
          </label>

          <button type="submit" className="primary" disabled={busy || preview || !form.staging}>
            {t.apiTest.saveEncryptedBtn}
          </button>
        </form>
      )}
    </section>
  );
}
