'use client';

// 1. Imports
import { Code2, GitBranch } from 'lucide-react';
import { useI18n } from '@/lib/i18n';

// 2. Config / Constants
const SETTING_ICON_SIZE = 23;

// 3. Types
export type AiSettingsInfo = {
  provider: string;
  model: string;
  vision: boolean;
  patch: boolean;
};

// 4. Helpers / Hooks
function buildRoadmapItems(roadmap: ReturnType<typeof useI18n>['t']['settings']['roadmap']) {
  return [roadmap.patchPr, roadmap.rlsMatrix, roadmap.runtimeHeader];
}

// 5. Sub-components
function AiSettingsCard({ ai }: { ai: AiSettingsInfo }) {
  const { t } = useI18n();
  return (
    <section className="card settings-card">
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
          <dt>{t.settings.capabilityLabel}</dt>
          <dd>{t.settings.capabilityVal}</dd>
        </div>
        <div>
          <dt>{t.settings.timeoutLabel}</dt>
          <dd>{t.settings.timeoutVal}</dd>
        </div>
        <div>
          <dt>{t.settings.inputTypeLabel}</dt>
          <dd>{t.settings.inputTypeVal}</dd>
        </div>
      </dl>
      <div className="notice-box">{t.settings.aiNotice}</div>
    </section>
  );
}

// 6. Main Component
export default function SettingsView({ ai }: { ai: AiSettingsInfo }) {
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
