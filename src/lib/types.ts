export type RepositoryLink = {
  id: string;
  project_id: string;
  owner: string;
  name: string;
  branch: string;
  private: boolean;
  hasToken: boolean;
  updated_at: number;
};

export type ApiTokenScope = 'read' | 'scan' | 'manage';

export type ApiTokenInfo = {
  id: string;
  name: string;
  prefix: string;
  scopes: ApiTokenScope[];
  last_used_at: number | null;
  expires_at: number | null;
  revoked_at: number | null;
  created_at: number;
};

export type ScanScheduleInfo = {
  id: string;
  project_id: string;
  kind: 'url' | 'repository' | 'combined';
  cadence: 'daily' | 'weekly';
  enabled: boolean;
  next_run_at: number;
  last_run_at: number | null;
  last_scan_id: string | null;
  created_at: number;
};

export type SharedReportInfo = {
  id: string;
  scan_id: string;
  include_evidence: boolean;
  expires_at: number;
  revoked_at: number | null;
  created_at: number;
};

export type NotificationWebhookInfo = {
  id: string;
  project_id: string | null;
  provider: 'discord' | 'slack' | 'telegram' | 'generic';
  chat_id: string | null;
  min_severity: 'critical' | 'high' | 'medium';
  on_regression_only: boolean;
  enabled: boolean;
  last_triggered_at: number | null;
  created_at: number;
};

export type RepositoryAnalysis = {
  owner: string;
  name: string;
  branch: string;
  commit: string;
  discovered: number;
  eligible: number;
  analyzed: number;
  excluded: number;
  failed: number;
  pending: number;
  bytes: number;
  truncated: boolean;
  maxFiles: number;
  maxBytes: number;
  files: {
    file: string;
    url: string;
    status: 'analyzed' | 'excluded' | 'unavailable';
    reason?: string;
    bytes?: number;
  }[];
};

export type SecurityDetail = {
  group: 'headers' | 'cookies' | 'transport' | 'frontend' | 'secrets' | 'api' | 'exposure' | 'dependencies';
  basis: 'configuration' | 'indicator' | 'not_tested';
  method: string;
  impact: string;
  fixSteps: string[];
  verification: string[];
  references: { label: string; url: string }[];
};

export type SecurityCategory =
  | 'web_transport'
  | 'attack_surface'
  | 'secrets'
  | 'code_auth_db'
  | 'dependencies';

export type Category = SecurityCategory;

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type SubdomainEntry = {
  hostname: string;
  source: 'crtsh';
  firstSeen?: string;
};

export type ThreatIntelSummary = {
  crtsh?: {
    status: 'completed' | 'unavailable';
    count: number;
    checkedAt: number;
    detail?: string;
  };
  urlhaus?: {
    status: 'completed' | 'unavailable' | 'not_configured';
    checkedHosts: number;
    matches: number;
    checkedAt: number;
    detail?: string;
  };
};

export type Finding = {
  id: string;
  rule: string;
  category: Category;
  severity: Severity;
  confidence: 'high' | 'medium';
  title: string;
  description: string;
  url: string;
  evidence: string;
  recommendation: string;
  checks: string[];
  file?: string;
  line?: number;
  security?: SecurityDetail;
  cweId?: string;
  owaspCategory?: string;
  attackVector?: string;
  epssScore?: number;
  epssPercentile?: number;
  status?: 'open' | 'suppressed';
  fingerprint?: string;
};

export type Coverage = {
  id: Category;
  label: string;
  status: 'partial' | 'not_run';
  detail: string;
};

export type Service = {
  origin: string;
  type: string;
  source: string;
  status: 'observed_reference' | 'observed_request' | 'blocked_request';
  paths: string[];
};

export type HttpPage = {
  url: string;
  status: number;
  headers: Record<string, string>;
  body: string;
  elapsedMs: number;
  bytes: number;
  rawBody?: Uint8Array;
  sourceBody?: string;
  collectorWarning?: string;
};

export type CheckStatus = 'pass' | 'fail' | 'not_applicable' | 'unavailable';

export type AuditCheck = {
  execution?: {
    state?: 'planned' | 'completed' | 'cancelled';
    engine: string;
    method: string;
    identity: string;
    resource: string;
    expected: string;
    observed: string;
    attempted: boolean;
    at: number;
    httpStatus?: number;
    elapsedMs?: number;
    bytes?: number;
  };
  id: string;
  rule: string;
  category: Category;
  status: CheckStatus;
  unavailableReason?: 'configuration_required' | 'unsupported' | 'collection_error';
  weight: number;
  title: string;
  url: string;
  evidence: string;
  recommendation: string;
  severity?: Severity;
  file?: string;
  line?: number;
  security?: SecurityDetail;
};

export type AuditOutput = {
  apiDiscovery?: NonNullable<ScanResult['apiDiscovery']>;
  findings: Finding[];
  services: Service[];
  links: string[];
  scripts: string[];
  coverage: Coverage[];
  checks: AuditCheck[];
  scoreVersion: string;
};

export type Project = {
  id: string;
  owner_id: string;
  name: string;
  url: string;
  token: string;
  verified_until: number;
  created_at: number;
};

export type CrawlOptions = {
  mode: 'full' | 'quick';
  maxPages: number;
  maxDurationMs: number;
};

export type CrawlState = {
  mode: 'full' | 'quick';
  maxPages: number;
  maxDurationMs: number;
  remaining: number;
  skipped: number;
  failed: number;
  sitemaps: number;
  discoveryLimited: boolean;
  stopReason?: 'exhausted' | 'page_limit' | 'time_limit' | 'scope_expired' | 'discovery_limit';
  skippedSamples: { url: string; reason: string }[];
  discoveryWarnings: string[];
};

export type Scan = {
  apiTests?: boolean;
  apiConfigId?: string;
  kind?: 'url' | 'repository' | 'combined';
  dependencyAudit?: boolean;
  runtimeSecurity?: boolean;
  repository?: RepositoryLink;
  crawlOptions?: CrawlOptions;
  id: string;
  project_id: string;
  owner_id: string;
  status: 'queued' | 'running' | 'completed' | 'partial' | 'failed' | 'cancelled';
  stage: string;
  created_at: number;
  updated_at: number;
  lease_until: number;
  result: ScanResult | null;
  error: string | null;
  is_demo: number;
};

export type ScanEvent = {
  id: string;
  at: number;
  phase: 'discovery' | 'fetch' | 'analyze' | 'asset' | 'complete';
  status: 'running' | 'done' | 'warning';
  message: string;
  url?: string;
};

export type ScanResult = {
  secretTools?: import('../../packages/findings/schema').RawToolResult[];
  normalizedFindings?: import('../../packages/findings/schema').Finding[];
  findingNormalization?: { version: 1; toolStatus: Record<string, 'ok' | 'incomplete' | 'failed'> };
  apiHttp?: import('./auto-api-http').ApiHttpSummary;
  capabilities?: { id: string; label: string; state: 'not_requested' | 'requested'; detail: string }[];
  apiDiscovery?: { files: number; origins: number; excluded: number; limited: boolean };
  dependencyAudit?: import('./repository/osv').DependencyAudit;
  runtimeSecurity?: { status: 'completed' | 'not_enabled' | 'unavailable'; url?: string; checkedAt?: number; detail: string };
  repository?: RepositoryAnalysis;
  crawl?: CrawlState;
  events?: ScanEvent[];
  findings: Finding[];
  services: Service[];
  coverage: Coverage[];
  pages: { url: string; status: number; elapsedMs: number; bytes: number }[];
  errors: string[];
  scope: string;
  engine: string;
  checks?: AuditCheck[];
  scoreVersion?: string;
  collection?: { attempted: number; discovered: number; scriptAttempts: number; scriptSuccesses: number };
  subdomains?: SubdomainEntry[];
  threatIntel?: ThreatIntelSummary;
};
