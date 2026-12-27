'use client';

// 1. Imports
import { useEffect, useState } from 'react';
import { Bell, CheckCircle2, Code2, Copy, GitBranch, KeyRound, Plus, Trash2, XCircle } from 'lucide-react';
import KestrelSelect from '@/components/shared/KestrelSelect';
import { api } from '@/lib/client-api';
import { useI18n } from '@/lib/i18n';
import type { ApiTokenInfo, ApiTokenScope, NotificationWebhookInfo } from '@/lib/types';

// 2. Config / Constants
const SETTING_ICON_SIZE = 22;

// 3. Types
export type AiSettingsInfo = {
  provider: string;
  model: string;
  vision: boolean;
  patch: boolean;
  configured?: {
    gemini: boolean;
    groq: boolean;
    ollama: boolean;
    urlhaus: boolean;
  };
};

// 4. Helpers / Hooks
function buildRoadmapItems(roadmap: ReturnType<typeof useI18n>['t']['settings']['roadmap']) {
  return [roadmap.patchPr, roadmap.rlsMatrix, roadmap.runtimeHeader];
}

// 5. Sub-components
function AiSettingsCard({ ai }: { ai: AiSettingsInfo }) {
  const { t, lang } = useI18n();
  const isAr = lang === 'ar';
  const cfg = ai.configured;
  const envChecklist = [
    { key: 'GEMINI_API_KEY', label: 'Google Gemini Free Tier', ok: cfg?.gemini ?? ai.provider === 'Gemini' },
    { key: 'GROQ_API_KEY', label: 'Groq Free Tier (Llama 3.3)', ok: cfg?.groq ?? ai.provider === 'Groq' },
    { key: 'URLHAUS_AUTH_KEY', label: 'URLhaus Threat Intel', ok: cfg?.urlhaus ?? false },
  ];

  return (
    <section className="card settings-card k-reticle">
      <span className="setting-icon">
        <Code2 size={SETTING_ICON_SIZE} />
      </span>
      <span className="tiny-badge">{t.settings.serverSideBadge}</span>
      <h2>{t.settings.aiCardTitle}</h2>
      <p>{t.settings.aiCardDesc}</p>
      <dl>
        <div>
          <dt>{t.settings.providerLabel}</dt>
          <dd dir="ltr">{ai.provider}</dd>
        </div>
        <div>
          <dt>{t.settings.modelLabel}</dt>
          <dd dir="ltr">{ai.model}</dd>
        </div>
        <div>
          <dt>{t.settings.timeoutLabel}</dt>
          <dd>{t.settings.timeoutVal}</dd>
        </div>
      </dl>

      <div className="k-env-checklist">
        <small>{isAr ? 'حالة المفاتيح المجانية (Environment Variables)' : 'Free API Key Status (Vercel Env Vars)'}</small>
        {envChecklist.map((item) => (
          <div key={item.key} className="k-env-row">
            {item.ok ? (
              <CheckCircle2 size={14} className="k-ok" />
            ) : (
              <XCircle size={14} className="k-muted-icon" />
            )}
            <code dir="ltr">{item.key}</code>
            <span>{item.ok ? (isAr ? 'مفعّل' : 'Active') : isAr ? 'غير مضبوط' : 'Not set'}</span>
          </div>
        ))}
      </div>

      <div className="notice-box">{t.settings.aiNotice}</div>
    </section>
  );
}

function McpAccessCard({ preview }: { preview?: boolean }) {
  const { lang } = useI18n();
  const isAr = lang === 'ar';
  const [tokens, setTokens] = useState<ApiTokenInfo[]>([]);
  const [name, setName] = useState('');
  const [scopes, setScopes] = useState<ApiTokenScope[]>(['read', 'scan']);
  const [createdToken, setCreatedToken] = useState('');
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState('');

  useEffect(() => {
    if (preview) return;
    void api<{ tokens: ApiTokenInfo[] }>('tokens', 'GET')
      .then((d) => setTokens(d.tokens ?? []))
      .catch(() => {});
  }, [preview]);

  async function handleCreate() {
    if (preview || !name.trim()) return;
    setBusy(true);
    setMsg('');
    try {
      const data = await api<{ token: string; info: ApiTokenInfo }>('tokens', 'POST', {
        name: name.trim(),
        scopes,
        expiresInDays: 90,
      });
      setCreatedToken(data.token);
      setTokens((prev) => [data.info, ...prev]);
      setName('');
    } catch (e) {
      setMsg(e instanceof Error ? e.message : 'Failed to create token');
    } finally {
      setBusy(false);
    }
  }

  async function handleRevoke(id: string) {
    if (preview) return;
    await api(`tokens/${id}`, 'DELETE', {});
    setTokens((prev) => prev.map((tk) => (tk.id === id ? { ...tk, revoked_at: Date.now() } : tk)));
  }

  const toggleScope = (sc: ApiTokenScope) => {
    setScopes((prev) => (prev.includes(sc) ? prev.filter((x) => x !== sc) : [...prev, sc]));
  };

  const origin = typeof window !== 'undefined' ? window.location.origin : 'https://your-kestrel-app.vercel.app';
  const snippet = JSON.stringify(
    {
      mcpServers: {
        kestrel: {
          url: `${origin}/api/mcp`,
          headers: { Authorization: `Bearer ${createdToken || 'kst_YOUR_TOKEN'}` },
        },
      },
    },
    null,
    2,
  );

  return (
    <section className="card settings-card full k-reticle">
      <span className="setting-icon">
        <KeyRound size={SETTING_ICON_SIZE} />
      </span>
      <span className="tiny-badge">MCP / AI AGENTS</span>
      <h2>{isAr ? 'ربط وكلاء الذكاء الاصطناعي (MCP Server)' : 'AI Agent Access (MCP Server)'}</h2>
      <p>
        {isAr
          ? 'أنشئ توكن محدود الصلاحية لربط Claude Code أو Cursor أو Antigravity بخادم MCP على /api/mcp.'
          : 'Create a scoped Bearer token to connect Claude Code, Cursor, or Antigravity to POST /api/mcp.'}
      </p>

      {!preview && (
        <div className="k-inline-form">
          <input
            type="text"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder={isAr ? 'اسم التوكن (مثل: Claude Code)' : 'Token name (e.g. Claude Code)'}
          />
          <div className="k-scope-group">
            {(['read', 'scan', 'manage'] as ApiTokenScope[]).map((sc) => (
              <label key={sc} className="k-scope-check">
                <input type="checkbox" checked={scopes.includes(sc)} onChange={() => toggleScope(sc)} />
                <span>{sc}</span>
              </label>
            ))}
          </div>
          <button type="button" className="primary" disabled={busy || !name.trim() || scopes.length === 0} onClick={() => void handleCreate()}>
            <Plus size={15} /> {isAr ? 'إنشاء توكن' : 'Create token'}
          </button>
        </div>
      )}

      {msg && <p className="danger-text">{msg}</p>}

      {createdToken && (
        <div className="token-box" style={{ flexDirection: 'column', alignItems: 'stretch', gap: 8 }}>
          <small>{isAr ? 'انسخه الآن — لن يظهر مجددًا:' : 'Copy now — shown once:'}</small>
          <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
            <code dir="ltr" style={{ flex: 1 }}>{createdToken}</code>
            <button type="button" className="secondary" onClick={() => void navigator.clipboard?.writeText(createdToken)}>
              <Copy size={14} /> Copy
            </button>
          </div>
        </div>
      )}

      {tokens.length > 0 && (
        <div className="k-token-list">
          {tokens.map((tk) => (
            <div key={tk.id} className="k-env-row">
              <b style={{ fontSize: 12 }}>{tk.name}</b>
              <code dir="ltr">{tk.prefix}…</code>
              <span className="tiny-badge">{tk.scopes.join(', ')}</span>
              {tk.revoked_at ? (
                <small className="danger-text">{isAr ? 'ملغى' : 'Revoked'}</small>
              ) : (
                <button type="button" className="icon-button danger-text" onClick={() => void handleRevoke(tk.id)} aria-label={`Revoke ${tk.name}`}>
                  <Trash2 size={14} />
                </button>
              )}
            </div>
          ))}
        </div>
      )}

      <div className="prompt-output" style={{ marginTop: 14 }}>
        <div>
          <b>{isAr ? 'إعداد MCP Client (JSON)' : 'MCP Client Snippet (JSON)'}</b>
          <button type="button" onClick={() => void navigator.clipboard?.writeText(snippet)}>
            <Copy size={14} /> {isAr ? 'نسخ' : 'Copy'}
          </button>
        </div>
        <pre dir="ltr" style={{ fontSize: 11, margin: 0 }}>{snippet}</pre>
      </div>
    </section>
  );
}

function WebhooksCard({ preview }: { preview?: boolean }) {
  const { lang } = useI18n();
  const isAr = lang === 'ar';
  const [hooks, setHooks] = useState<NotificationWebhookInfo[]>([]);
  const [provider, setProvider] = useState<'discord' | 'slack' | 'telegram' | 'generic'>('discord');
  const [url, setUrl] = useState('');
  const [chatId, setChatId] = useState('');
  const [msg, setMsg] = useState('');

  useEffect(() => {
    if (preview) return;
    void api<{ webhooks: NotificationWebhookInfo[] }>('webhooks', 'GET')
      .then((d) => setHooks(d.webhooks ?? []))
      .catch(() => {});
  }, [preview]);

  async function addHook() {
    if (preview || !url.trim()) return;
    setMsg('');
    try {
      const data = await api<{ webhook: NotificationWebhookInfo }>('webhooks', 'POST', {
        provider,
        url: url.trim(),
        chatId: provider === 'telegram' ? chatId.trim() : undefined,
        minSeverity: 'high',
        onRegressionOnly: false,
      });
      setHooks((prev) => [data.webhook, ...prev]);
      setUrl('');
      setChatId('');
    } catch (e) {
      setMsg(e instanceof Error ? e.message : 'Failed to add webhook');
    }
  }

  async function removeHook(id: string) {
    if (preview) return;
    await api(`webhooks/${id}`, 'DELETE', {});
    setHooks((prev) => prev.filter((h) => h.id !== id));
  }

  return (
    <section className="card settings-card full">
      <span className="setting-icon">
        <Bell size={SETTING_ICON_SIZE} />
      </span>
      <h2>{isAr ? 'تنبيهات Webhooks الفورية' : 'Webhook Security Alerts'}</h2>
      <p>
        {isAr
          ? 'أرسل تنبيهًا مشفرًا ومنقّحًا إلى Discord أو Slack أو Telegram عند رصد ثغرات Critical/High.'
          : 'Send encrypted, redacted alerts to Discord, Slack, Telegram, or HTTPS webhooks on Critical/High findings.'}
      </p>
      {!preview && (
        <div className="k-inline-form">
          <KestrelSelect
            ariaLabel={isAr ? 'مزود Webhook' : 'Webhook provider'}
            value={provider}
            onChange={(val) => setProvider(val as typeof provider)}
            options={[
              { value: 'discord', label: 'Discord' },
              { value: 'slack', label: 'Slack' },
              { value: 'telegram', label: 'Telegram' },
              { value: 'generic', label: 'Generic HTTPS' },
            ]}
          />
          <input dir="ltr" type="url" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://discord.com/api/webhooks/..." />
          {provider === 'telegram' && (
            <input dir="ltr" type="text" value={chatId} onChange={(e) => setChatId(e.target.value)} placeholder="Chat ID" />
          )}
          <button type="button" className="secondary" disabled={!url.trim()} onClick={() => void addHook()}>
            <Plus size={14} /> {isAr ? 'إضافة' : 'Add'}
          </button>
        </div>
      )}
      {msg && <p className="danger-text">{msg}</p>}
      {hooks.length > 0 && (
        <div className="k-token-list">
          {hooks.map((h) => (
            <div key={h.id} className="k-env-row">
              <span className="tiny-badge">{h.provider}</span>
              <span>min: {h.min_severity}</span>
              <button type="button" className="icon-button danger-text" onClick={() => void removeHook(h.id)} aria-label={`Delete ${h.provider} webhook`}>
                <Trash2 size={14} />
              </button>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}

// 6. Main Component
export default function SettingsView({ ai, preview }: { ai: AiSettingsInfo; preview?: boolean }) {
  const { t } = useI18n();
  const roadmapItems = buildRoadmapItems(t.settings.roadmap);

  return (
    <div className="settings-grid">
      <AiSettingsCard ai={ai} />

      <section className="card settings-card">
        <span className="setting-icon">
          <GitBranch size={SETTING_ICON_SIZE} />
        </span>
        <h2>{t.settings.deepCardTitle}</h2>
        <p>{t.settings.deepCardDesc}</p>
        {roadmapItems.map((item) => (
          <div key={item.title} className="roadmap-item">
            <span>
              <b>{item.title}</b>
              <small>{item.sub}</small>
            </span>
            <span className="planned">{t.settings.plannedBadge}</span>
          </div>
        ))}
      </section>

      <McpAccessCard preview={preview} />
      <WebhooksCard preview={preview} />

      <section className="card settings-card full">
        <h3>{t.settings.runtimeCardTitle}</h3>
        <div className="run-grid">
          {t.settings.runtimeItems.map((item) => (
            <div key={item.title}>
              <b>{item.title}</b>
              <code dir="ltr">{item.code}</code>
            </div>
          ))}
        </div>
        <p className="muted">{t.settings.runtimeNote}</p>
      </section>
    </div>
  );
}
