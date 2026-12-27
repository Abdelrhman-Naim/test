'use client';

// 1. Imports
import { useState } from 'react';
import { Code2, Database, FileCode2, Network, Shield } from 'lucide-react';
import KestrelSelect from '@/components/shared/KestrelSelect';
import { useI18n } from '@/lib/i18n';
import type { RepositoryAnalysis, ScanResult } from '@/lib/types';

// 2. Config / Constants
const MAX_ADVISORIES_SHOWN = 25;
const MAX_SUBDOMAINS_SHOWN = 30;
const MAX_FILES_SHOWN = 30;

// 3. Types
export type IntelAndDepsSectionProps = {
  result: ScanResult;
};

// 4. Helpers / Hooks
function resolveFileStatusLabel(
  status: RepositoryAnalysis['files'][number]['status'],
  labels: { analyzed: string; excluded: string; unavailable: string },
): string {
  return labels[status];
}

// 5. Sub-components
function DependencyAuditCard({ result }: { result: ScanResult }) {
  const { t } = useI18n();
  const dep = result.dependencyAudit;

  return (
    <section className="card intel-card">
      <div className="card-heading">
        <h3>
          <Database size={17} /> {t.dashboard.depSummaryTitle}
        </h3>
      </div>
      {dep ? (
        <>
          <div className="intel-metrics">
            <div>
              <small>{t.dashboard.depStatusLabel}</small>
              <b>{dep.status}</b>
            </div>
            <div>
              <small>{t.dashboard.depQueriedLabel}</small>
              <b>
                {dep.queried} / {dep.total}
              </b>
            </div>
            <div>
              <small>{t.dashboard.depAdvisoriesLabel}</small>
              <b>{dep.advisories.length}</b>
            </div>
          </div>
          {dep.advisories.length > 0 ? (
            <div className="advisory-list">
              {dep.advisories.slice(0, MAX_ADVISORIES_SHOWN).map((adv, idx) => (
                <details key={`${adv.id}-${adv.name}-${idx}`}>
                  <summary>
                    <span>
                      <bdi>
                        {adv.name}@{adv.version}
                      </bdi>{' '}
                      <b>{adv.id}</b>
                    </span>
                    <span>
                      {typeof adv.epssScore === 'number' && (
                        <span className="badge medium" dir="ltr">
                          {t.dashboard.depEpssLabel} {(adv.epssScore * 100).toFixed(1)}%
                        </span>
                      )}{' '}
                      <span className={`badge ${adv.severity}`}>{t.severity[adv.severity]}</span>
                    </span>
                  </summary>
                  <p>{adv.summary}</p>
                  {adv.fixedVersions.length > 0 && (
                    <p>
                      {t.dashboard.depFixedIn}: <code dir="ltr">{adv.fixedVersions.join(', ')}</code>
                    </p>
                  )}
                  <a href={adv.url} target="_blank" rel="noopener noreferrer">
                    {adv.url} ↗
                  </a>
                </details>
              ))}
            </div>
          ) : (
            <p className="muted">{t.dashboard.depNoAdvisories}</p>
          )}
        </>
      ) : (
        <p className="muted">{t.dashboard.depNotEnabled}</p>
      )}
    </section>
  );
}

function AttackSurfaceCard({ result }: { result: ScanResult }) {
  const { t } = useI18n();
  const intel = result.threatIntel;
  const subdomains = result.subdomains ?? [];

  return (
    <section className="card intel-card">
      <div className="card-heading">
        <h3>
          <Network size={17} /> {t.dashboard.attackSurfaceTitle}
        </h3>
      </div>
      <div className="intel-metrics">
        <div>
          <small>{t.dashboard.crtshLabel}</small>
          <b>{intel?.crtsh ? `${intel.crtsh.status} (${intel.crtsh.count})` : t.common.na}</b>
        </div>
        <div>
          <small>{t.dashboard.urlhausLabel}</small>
          <b>
            {intel?.urlhaus
              ? `${intel.urlhaus.status} · ${intel.urlhaus.matches} ${t.dashboard.matchesFound}`
              : t.common.na}
          </b>
        </div>
        {intel?.urlhaus && (
          <div>
            <small>{t.dashboard.hostsChecked}</small>
            <b>{intel.urlhaus.checkedHosts}</b>
          </div>
        )}
      </div>
      <h4>{t.dashboard.subdomainsLabel}</h4>
      {subdomains.length > 0 ? (
        <div className="subdomain-list">
          {subdomains.slice(0, MAX_SUBDOMAINS_SHOWN).map((sub) => (
            <div key={sub.hostname} className="subdomain-item">
              <code dir="ltr">{sub.hostname}</code>
              <small dir="ltr">{sub.firstSeen ?? sub.source}</small>
            </div>
          ))}
        </div>
      ) : (
        <p className="muted">{t.dashboard.noSubdomains}</p>
      )}
    </section>
  );
}

function RepositoryFilesCard({ repo }: { repo: RepositoryAnalysis }) {
  const { t } = useI18n();
  const [fileFilter, setFileFilter] = useState<'all' | 'analyzed' | 'excluded' | 'unavailable'>('all');
  const filteredFiles = repo.files.filter((f) => fileFilter === 'all' || f.status === fileFilter);

  return (
    <section className="card intel-card full">
      <div className="card-heading">
        <h3>
          <Code2 size={17} /> {t.dashboard.repoFindingsTitle}
        </h3>
        <code dir="ltr">
          {repo.owner}/{repo.name} · {repo.branch}
        </code>
      </div>
      <p className="repository-commit">
        {t.dashboard.repoCommit}: <code dir="ltr">{repo.commit}</code>
      </p>
      <div className="repository-counts">
        <div>
          <b>{repo.analyzed}</b>
          <small>{t.dashboard.filesAnalyzed}</small>
        </div>
        <div>
          <b>{repo.discovered}</b>
          <small>{t.dashboard.filesEligible}</small>
        </div>
        <div>
          <b>{repo.excluded}</b>
          <small>{t.dashboard.repoFileStatuses.excluded}</small>
        </div>
      </div>
      <div className="repo-filter-row">
        <label>
          {t.dashboard.repoFilesHeader}
          <KestrelSelect
            ariaLabel={t.dashboard.repoFilesHeader}
            value={fileFilter}
            onChange={(val) =>
              setFileFilter(val as 'all' | 'analyzed' | 'excluded' | 'unavailable')
            }
            options={[
              { value: 'all', label: t.dashboard.allCategories },
              { value: 'analyzed', label: t.dashboard.repoFileStatuses.analyzed },
              { value: 'excluded', label: t.dashboard.repoFileStatuses.excluded },
              { value: 'unavailable', label: t.dashboard.repoFileStatuses.unavailable },
            ]}
          />
        </label>
      </div>
      <div className="repository-file-list">
        {filteredFiles.slice(0, MAX_FILES_SHOWN).map((f, idx) => (
          <div key={`${f.file}-${idx}`}>
            <FileCode2 size={16} />
            <span>
              <bdi>{f.file}</bdi>
              <small>{f.reason ?? t.dashboard.repoFileStaticDefault}</small>
            </span>
            {f.status === 'analyzed' ? (
              <a href={f.url} target="_blank" rel="noopener noreferrer">
                {t.common.openSource} ↗
              </a>
            ) : (
              <small>{resolveFileStatusLabel(f.status, t.dashboard.repoFileStatuses)}</small>
            )}
          </div>
        ))}
      </div>
    </section>
  );
}

// 6. Main Component
export default function IntelAndDepsSection({ result }: IntelAndDepsSectionProps) {
  const { t } = useI18n();
  const secretTools = result.secretTools ?? [];

  return (
    <div className="intel-grid">
      <DependencyAuditCard result={result} />
      <AttackSurfaceCard result={result} />
      {result.repository && <RepositoryFilesCard repo={result.repository} />}
      {secretTools.length > 0 && (
        <section className="card intel-card full">
          <div className="card-heading">
            <h3>
              <Shield size={17} /> {t.dashboard.secretToolsTitle}
            </h3>
          </div>
          <div className="secret-tools-list">
            {secretTools.map((tool) => (
              <div key={tool.tool} className="secret-tool-row">
                <b dir="ltr">{tool.tool}</b>
                <span className={`badge ${tool.state === 'ok' ? 'low' : 'medium'}`}>{tool.state}</span>
                <small>
                  {tool.findings.length} {t.dashboard.secretFindingsCount}
                </small>
              </div>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}
