'use client';

// 1. Imports
import { Info, Network, Shield } from 'lucide-react';
import { DirectionArrow, formatDate } from '@/components/shared/ui-helpers';
import { useI18n, type Dictionary } from '@/lib/i18n';
import type { Scan, Service } from '@/lib/types';

// 2. Config / Constants
const SERVICE_ICON_SIZE = 25;

// 3. Types
export type ServicesViewProps = {
  scan?: Scan;
  projectName: string;
  onPickReport: () => void;
  onDemo: () => void;
};

// 4. Helpers / Hooks
function resolveServiceStatusLabel(
  status: Service['status'],
  labels: Dictionary['services'],
): string {
  if (status === 'observed_request') return labels.statusObservedRequest;
  if (status === 'blocked_request') return labels.statusBlockedRequest;
  return labels.statusObservedRef;
}

// 5. Sub-components
function ServiceCard({ service }: { service: Service }) {
  const { t } = useI18n();
  const statusLabel = resolveServiceStatusLabel(service.status, t.services);

  return (
    <article className="service-card">
      <span className="service-icon">
        <Network size={SERVICE_ICON_SIZE} />
      </span>
      <div>
        <h3>{service.type}</h3>
        <p dir="ltr">{service.origin}</p>
      </div>
      <span className="status pending">{statusLabel}</span>
      <div className="service-details">
        <small>{t.services.sourceLabel}</small>
        <code>{service.source}</code>
        <small>{t.services.pathsLabel}</small>
        {service.paths.map((p) => (
          <code key={p}>{p}</code>
        ))}
        <p>
          <Shield size={14} /> {t.services.authNote}
        </p>
      </div>
    </article>
  );
}

// 6. Main Component
export default function ServicesView({
  scan,
  projectName,
  onPickReport,
  onDemo,
}: ServicesViewProps) {
  const { t, lang, dir } = useI18n();
  const services = scan?.result?.services ?? [];

  return (
    <>
      <section className="selected-scan">
        <div>
          <span className="section-kicker">{t.services.kicker}</span>
          <h2>{scan ? projectName : t.services.noScan}</h2>
          <p>{scan ? formatDate(scan.created_at, lang) : t.services.noScanHint}</p>
        </div>
        <button type="button" className="secondary" onClick={onPickReport}>
          {t.services.pickOtherBtn} <DirectionArrow dir={dir} kind="up" size={16} />
        </button>
      </section>

      <div className="alert info">
        <Info size={18} />
        <span>{t.services.infoBanner}</span>
      </div>

      {services.length > 0 ? (
        <div className="services-grid">
          {services.map((svc) => (
            <ServiceCard key={svc.origin} service={svc} />
          ))}
        </div>
      ) : (
        <section className="empty-state">
          <Network size={38} />
          <h2>{t.services.emptyTitle}</h2>
          <p>{t.services.emptyDesc}</p>
          <button type="button" className="secondary" onClick={onDemo}>
            {t.services.tryDemoBtn}
          </button>
        </section>
      )}
    </>
  );
}
