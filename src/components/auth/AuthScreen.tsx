'use client';

// 1. Imports
import { useState } from 'react';
import {
  Code2,
  Globe,
  Languages,
  LoaderCircle,
  Shield,
  ShieldCheck,
} from 'lucide-react';
import { KestrelMark } from '@/components/shared/KestrelMark';
import { DirectionArrow } from '@/components/shared/ui-helpers';
import ThemeToggle from '@/components/theme-toggle';
import { useI18n } from '@/lib/i18n';

// 2. Config / Constants
const STEP_NUMBERS = ['01', '02', '03'] as const;

// 3. Types
type AuthMode = 'login' | 'register';

export type AuthScreenProps = {
  busy: string;
  error: string;
  onSubmit: (mode: AuthMode, email: string, password: string) => Promise<void>;
};

// 4. Helpers / Hooks
function buildCodeLines(steps: string[]): { prefix: string; text: string; isLast: boolean }[] {
  return steps.map((text, idx) => ({
    prefix: idx < STEP_NUMBERS.length ? STEP_NUMBERS[idx] : '✓',
    text,
    isLast: idx === steps.length - 1,
  }));
}

// 5. Sub-components
function BrandHeader() {
  const { t } = useI18n();
  return (
    <div className="brand">
      <span className="brand-icon">
        <KestrelMark size={24} />
      </span>
      <div>
        <b dir="ltr">
          {t.common.brandPrefix}
          <span>{t.common.brandSuffix}</span>
        </b>
        <small>{t.common.tagline}</small>
      </div>
      <span className="beta">{t.common.beta}</span>
    </div>
  );
}

function LanguageSwitchButton() {
  const { lang, setLang, t } = useI18n();
  const next = lang === 'en' ? 'ar' : 'en';

  return (
    <button
      type="button"
      className="theme-toggle"
      onClick={() => setLang(next)}
      aria-label={t.lang.toggleAria}
    >
      <Languages size={16} />
      <span>{next === 'ar' ? t.lang.arLabel : t.lang.enLabel}</span>
    </button>
  );
}

function AuthStoryPanel() {
  const { t } = useI18n();
  const lines = buildCodeLines(t.auth.codeSteps);
  const pillIcons = [Shield, Code2, Globe] as const;

  return (
    <section className="auth-story">
      <BrandHeader />
      <div>
        <span className="eyebrow light">{t.auth.eyebrow}</span>
        <h1>
          {t.auth.headlineLine1}
          <br />
          {t.auth.headlineLine2}
        </h1>
        <p>{t.auth.storyDesc}</p>
        <div className="code-window k-reticle k-reticle-accent">
          <div>
            <i />
            <i />
            <i />
            <span>audit.report</span>
          </div>
          <pre>
            {lines.map((line) => (
              <div key={line.text} className={line.isLast ? 'code-green' : undefined}>
                <span>{line.prefix}</span>
                {line.text}
              </div>
            ))}
          </pre>
          <ShieldCheck className="code-shield" size={70} />
        </div>
        <div className="auth-pills">
          {t.auth.pills.map((label, idx) => {
            const Icon = pillIcons[idx % pillIcons.length];
            return (
              <span key={label}>
                <Icon size={16} /> {label}
              </span>
            );
          })}
        </div>
      </div>
      <small>{t.auth.releaseFooter}</small>
    </section>
  );
}

function AuthFormPanel({
  mode,
  email,
  password,
  busy,
  error,
  onMode,
  onEmail,
  onPassword,
  onSubmit,
}: {
  mode: AuthMode;
  email: string;
  password: string;
  busy: string;
  error: string;
  onMode: (mode: AuthMode) => void;
  onEmail: (value: string) => void;
  onPassword: (value: string) => void;
  onSubmit: (e: React.FormEvent) => void;
}) {
  const { t, dir } = useI18n();

  return (
    <section className="auth-panel" aria-label={t.auth.ariaLabel}>
      <div className="auth-form">
        <span className="tiny-badge">{t.auth.badge}</span>
        <h2>{mode === 'register' ? t.auth.registerHeading : t.auth.loginHeading}</h2>
        <p>{t.auth.subtitle}</p>

        <div className="auth-switch">
          <button
            type="button"
            className={mode === 'register' ? 'selected' : ''}
            onClick={() => onMode('register')}
          >
            {t.auth.registerTab}
          </button>
          <button
            type="button"
            className={mode === 'login' ? 'selected' : ''}
            onClick={() => onMode('login')}
          >
            {t.auth.loginTab}
          </button>
        </div>

        <form onSubmit={onSubmit}>
          <label>
            {t.auth.emailLabel}
            <input
              dir="ltr"
              type="email"
              required
              autoComplete="email"
              placeholder={t.auth.emailPlaceholder}
              value={email}
              onChange={(e) => onEmail(e.target.value)}
            />
          </label>
          <label>
            {t.auth.passwordLabel}
            <input
              dir="ltr"
              type="password"
              required
              minLength={12}
              maxLength={200}
              autoComplete={mode === 'register' ? 'new-password' : 'current-password'}
              placeholder={t.auth.passwordPlaceholder}
              value={password}
              onChange={(e) => onPassword(e.target.value)}
            />
          </label>

          {error && (
            <div className="alert error" role="alert">
              {error}
            </div>
          )}

          <button disabled={!!busy} className="primary wide" type="submit">
            {busy ? <LoaderCircle className="spin" size={18} /> : <DirectionArrow dir={dir} kind="arrow" size={18} />}
            {mode === 'register' ? t.auth.registerSubmit : t.auth.loginSubmit}
          </button>
        </form>

        <a className="preview-link" href="/demo">
          {t.auth.demoLink} <DirectionArrow dir={dir} kind="up" size={15} />
        </a>

        <p className="auth-note">
          <ShieldCheck size={16} /> {t.auth.isolationNote}
        </p>
      </div>
    </section>
  );
}

// 6. Main Component
export default function AuthScreen({ busy, error, onSubmit }: AuthScreenProps) {
  const [mode, setMode] = useState<AuthMode>('register');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');

  async function handleFormSubmit(e: React.FormEvent) {
    e.preventDefault();
    await onSubmit(mode, email, password);
    setPassword('');
  }

  return (
    <main className="auth-shell">
      <div className="auth-theme">
        <LanguageSwitchButton />
        <ThemeToggle />
      </div>
      <AuthStoryPanel />
      <AuthFormPanel
        mode={mode}
        email={email}
        password={password}
        busy={busy}
        error={error}
        onMode={setMode}
        onEmail={setEmail}
        onPassword={setPassword}
        onSubmit={(e) => void handleFormSubmit(e)}
      />
    </main>
  );
}
