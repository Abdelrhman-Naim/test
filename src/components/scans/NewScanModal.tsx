'use client';

// 1. Imports
import { useState } from 'react';
import { GitBranch, Globe, Layers, ScanLine } from 'lucide-react';
import Modal from '@/components/modal';
import KestrelSelect from '@/components/shared/KestrelSelect';
import { useI18n } from '@/lib/i18n';
import type { ApiConfigInfo } from '@/lib/api-tests';
import type { Project, RepositoryLink } from '@/lib/types';

// 2. Config / Constants
const MAX_PAGES_LIMIT = 50;

// 3. Types
export type NewScanPayload = {
  projectId: string;
  authorized: boolean;
  kind: 'url' | 'repository' | 'combined';
  mode?: 'full' | 'quick';
  maxPages?: number;
  dependencyAudit?: boolean;
  runtimeSecurity?: boolean;
  apiTests?: boolean;
};

export type NewScanModalProps = {
  projects: Project[];
  repositories: RepositoryLink[];
  apiConfigs: ApiConfigInfo[];
  initialProjectId?: string;
  initialKind?: 'url' | 'repository' | 'combined';
  preview: boolean;
  busy: string;
  onClose: () => void;
  onGoToRepos: () => void;
  onSubmit: (payload: NewScanPayload) => Promise<void>;
};

// 4. Helpers / Hooks
function buildPayload(state: {
  scanProject: string;
  authorized: boolean;
  scanKind: 'url' | 'repository' | 'combined';
  crawlMode: 'full' | 'quick';
  crawlLimit: string;
  dependencyAudit: boolean;
  runtimeSecurity: boolean;
  apiTests: boolean;
}): NewScanPayload {
  if (state.scanKind === 'url') {
    return {
      projectId: state.scanProject,
      authorized: state.authorized,
      kind: 'url',
      mode: state.crawlMode,
      ...(state.crawlMode === 'full' && state.crawlLimit
        ? { maxPages: Number(state.crawlLimit) }
        : {}),
    };
  }
  if (state.scanKind === 'combined') {
    return {
      projectId: state.scanProject,
      authorized: state.authorized,
      kind: 'combined',
      mode: state.crawlMode,
      ...(state.crawlMode === 'full' && state.crawlLimit
        ? { maxPages: Number(state.crawlLimit) }
        : {}),
      dependencyAudit: state.dependencyAudit,
      runtimeSecurity: false,
      apiTests: state.apiTests,
    };
  }
  return {
    projectId: state.scanProject,
    authorized: state.authorized,
    kind: 'repository',
    dependencyAudit: state.dependencyAudit,
    runtimeSecurity: state.runtimeSecurity,
    apiTests: state.apiTests,
  };
}

// 5. Sub-components
function ScanKindPicker({
  scanKind,
  onSelect,
}: {
  scanKind: 'url' | 'repository' | 'combined';
  onSelect: (kind: 'url' | 'repository' | 'combined') => void;
}) {
  const { t } = useI18n();
  return (
    <div className="scan-type-picker">
      <button
        type="button"
        className={scanKind === 'url' ? 'mode-card selected' : 'mode-card'}
        aria-pressed={scanKind === 'url'}
        onClick={() => onSelect('url')}
      >
        <Globe size={22} />
        <span>
          <b>{t.scans.kindUrlTitle}</b>
          <small>{t.scans.kindUrlDesc}</small>
        </span>
      </button>
      <button
        type="button"
        className={scanKind === 'repository' ? 'mode-card selected' : 'mode-card'}
        aria-pressed={scanKind === 'repository'}
        onClick={() => onSelect('repository')}
      >
        <GitBranch size={22} />
        <span>
          <b>{t.scans.kindRepoTitle}</b>
          <small>{t.scans.kindRepoDesc}</small>
        </span>
      </button>
      <button
        type="button"
        className={scanKind === 'combined' ? 'mode-card selected' : 'mode-card'}
        aria-pressed={scanKind === 'combined'}
        onClick={() => onSelect('combined')}
      >
        <Layers size={22} />
        <span>
          <b>{t.scans.kindCombinedTitle}</b>
          <small>{t.scans.kindCombinedDesc}</small>
        </span>
      </button>
    </div>
  );
}

function UrlCrawlOptions({
  crawlMode,
  crawlLimit,
  domainVerified,
  onMode,
  onLimit,
}: {
  crawlMode: 'full' | 'quick';
  crawlLimit: string;
  domainVerified: boolean;
  onMode: (mode: 'full' | 'quick') => void;
  onLimit: (limit: string) => void;
}) {
  const { t } = useI18n();
  return (
    <>
      <fieldset className="crawl-mode-picker">
        <legend>{t.scans.crawlLegend}</legend>
        <label>
          <input
            type="radio"
            name="crawl-mode"
            checked={crawlMode === 'full'}
            onChange={() => onMode('full')}
          />
          <span>
            <b>{t.scans.crawlFullTitle}</b>
            <small>{t.scans.crawlFullDesc}</small>
          </span>
        </label>
        <label>
          <input
            type="radio"
            name="crawl-mode"
            checked={crawlMode === 'quick'}
            onChange={() => onMode('quick')}
          />
          <span>
            <b>{t.scans.crawlQuickTitle}</b>
            <small>{t.scans.crawlQuickDesc}</small>
          </span>
        </label>
        {crawlMode === 'full' && (
          <label>
            {t.scans.maxPagesLabel}
            <input
              type="number"
              min={1}
              max={MAX_PAGES_LIMIT}
              step={1}
              value={crawlLimit}
              onChange={(e) => onLimit(e.target.value)}
              placeholder={t.scans.maxPagesPlaceholder}
            />
          </label>
        )}
      </fieldset>
      {!domainVerified && <div className="notice-box">{t.scans.verifyBeforeUrlNotice}</div>}
    </>
  );
}

function RepositoryEngineOptions({
  repo,
  domainVerified,
  hasVerifiedApiConfig,
  dependencyAudit,
  runtimeSecurity,
  apiTests,
  onDependencyAudit,
  onRuntimeSecurity,
  onApiTests,
  onGoToRepos,
}: {
  repo?: RepositoryLink;
  domainVerified: boolean;
  hasVerifiedApiConfig: boolean;
  dependencyAudit: boolean;
  runtimeSecurity: boolean;
  apiTests: boolean;
  onDependencyAudit: (v: boolean) => void;
  onRuntimeSecurity: (v: boolean) => void;
  onApiTests: (v: boolean) => void;
  onGoToRepos: () => void;
}) {
  const { t } = useI18n();
  return (
    <>
      <div className="notice-box">
        {repo ? (
          <>
            <bdi>
              {repo.owner}/{repo.name}
            </bdi>
            <p>
              {t.scans.repoBranchLabel}: <bdi>{repo.branch}</bdi>. {t.scans.repoReadOnlyNote}
            </p>
          </>
        ) : (
          <>
            <p>{t.scans.repoNotLinkedNotice}</p>
            <button type="button" className="secondary" onClick={onGoToRepos}>
              {t.scans.goToReposBtn}
            </button>
          </>
        )}
      </div>

      <fieldset className="deep-security-options">
        <legend>{t.scans.securityEnginesLegend}</legend>
        <div className="notice-box">
          <b>{t.scans.apiAutoTitle}</b>
          <p>{t.scans.apiAutoDesc}</p>
        </div>
        <label className="checkbox-label">
          <input
            type="checkbox"
            checked={dependencyAudit}
            onChange={(e) => onDependencyAudit(e.target.checked)}
          />
          <span>
            <b>{t.scans.depAuditTitle}</b>
            <small>{t.scans.depAuditDesc}</small>
          </span>
        </label>
        <label className="checkbox-label">
          <input
            type="checkbox"
            checked={runtimeSecurity}
            disabled={!domainVerified}
            onChange={(e) => onRuntimeSecurity(e.target.checked)}
          />
          <span>
            <b>{t.scans.runtimeSecTitle}</b>
            <small>{t.scans.runtimeSecDesc}</small>
          </span>
        </label>
        {hasVerifiedApiConfig && (
          <label className="checkbox-label">
            <input
              type="checkbox"
              checked={apiTests}
              onChange={(e) => onApiTests(e.target.checked)}
            />
            <span>
              <b>{t.scans.apiTestsTitle}</b>
              <small>{t.scans.apiTestsDesc}</small>
            </span>
          </label>
        )}
        {!hasVerifiedApiConfig && <p>{t.scans.apiTestsHint}</p>}
        {!domainVerified && <p>{t.scans.runtimeVerifyHint}</p>}
      </fieldset>
    </>
  );
}

// 6. Main Component
export default function NewScanModal({
  projects,
  repositories,
  apiConfigs,
  initialProjectId,
  initialKind = 'url',
  preview,
  busy,
  onClose,
  onGoToRepos,
  onSubmit,
}: NewScanModalProps) {
  const { t } = useI18n();
  const [scanProject, setScanProject] = useState(initialProjectId ?? projects[0]?.id ?? '');
  const [scanKind, setScanKind] = useState<'url' | 'repository' | 'combined'>(initialKind);
  const [crawlMode, setCrawlMode] = useState<'full' | 'quick'>('full');
  const [crawlLimit, setCrawlLimit] = useState('');
  const [dependencyAudit, setDependencyAudit] = useState(true);
  const [runtimeSecurity, setRuntimeSecurity] = useState(false);
  const [apiTests, setApiTests] = useState(false);
  const [authorized, setAuthorized] = useState(false);
  const [localError, setLocalError] = useState('');

  const selectedProject = projects.find((p) => p.id === scanProject);
  const domainVerified = (selectedProject?.verified_until ?? 0) > Date.now();
  const linkedRepo = repositories.find((r) => r.project_id === scanProject);
  const hasVerifiedApiConfig = apiConfigs.some(
    (c) => c.projectId === scanProject && c.verifiedUntil > Date.now(),
  );
  const missingRepo = (scanKind === 'repository' || scanKind === 'combined') && !linkedRepo;
  const missingVerification = (scanKind === 'url' || scanKind === 'combined') && !domainVerified;

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setLocalError('');
    try {
      await onSubmit(
        buildPayload({
          scanProject,
          authorized,
          scanKind,
          crawlMode,
          crawlLimit,
          dependencyAudit,
          runtimeSecurity,
          apiTests,
        }),
      );
    } catch (err) {
      setLocalError(err instanceof Error ? err.message : t.errors.actionFailed);
    }
  }

  return (
    <Modal error={localError} title={t.scans.modalTitle} subtitle={t.scans.modalSubtitle} onClose={onClose}>
      <form onSubmit={(e) => void handleSubmit(e)}>
        <label>
          {t.scans.projectLabel}
          <KestrelSelect
            ariaLabel={t.scans.projectLabel}
            value={scanProject}
            onChange={(val) => {
              setScanProject(val);
              setAuthorized(false);
              setRuntimeSecurity(false);
              setApiTests(false);
            }}
            options={projects.map((p) => ({
              value: p.id,
              label: p.name,
              hint: p.url,
            }))}
          />
        </label>

        <ScanKindPicker
          scanKind={scanKind}
          onSelect={(kind) => {
            setScanKind(kind);
            setAuthorized(false);
          }}
        />

        {(scanKind === 'url' || scanKind === 'combined') && (
          <UrlCrawlOptions
            crawlMode={crawlMode}
            crawlLimit={crawlLimit}
            domainVerified={domainVerified}
            onMode={setCrawlMode}
            onLimit={setCrawlLimit}
          />
        )}
        {(scanKind === 'repository' || scanKind === 'combined') && (
          <RepositoryEngineOptions
            repo={linkedRepo}
            domainVerified={domainVerified}
            hasVerifiedApiConfig={hasVerifiedApiConfig}
            dependencyAudit={dependencyAudit}
            runtimeSecurity={runtimeSecurity}
            apiTests={apiTests}
            onDependencyAudit={setDependencyAudit}
            onRuntimeSecurity={setRuntimeSecurity}
            onApiTests={setApiTests}
            onGoToRepos={onGoToRepos}
          />
        )}

        <label className="checkbox-label">
          <input
            type="checkbox"
            required
            checked={authorized}
            onChange={(e) => setAuthorized(e.target.checked)}
          />
          <span>
            {scanKind === 'combined'
              ? t.scans.authorizeCombined
              : scanKind === 'repository'
                ? t.scans.authorizeRepo
                : t.scans.authorizeUrl}
          </span>
        </label>

        <button
          type="submit"
          className="primary wide"
          disabled={!!busy || !authorized || preview || missingRepo || missingVerification}
        >
          <ScanLine size={17} />
          {scanKind === 'combined'
            ? t.scans.startCombinedScan
            : scanKind === 'repository'
              ? t.scans.startRepoScan
              : t.scans.startUrlScan}
        </button>

        {preview && <p className="form-hint">{t.scans.previewScanNote}</p>}
      </form>
    </Modal>
  );
}
