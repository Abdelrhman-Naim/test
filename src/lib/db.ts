import { createClient, type Client, type InStatement, type Row, type Transaction } from '@libsql/client';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { fingerprint, normalizeLocation } from '../../packages/findings/dedupe';
import { redactText } from '../../packages/findings/redact';
import type { Finding as NormalizedFinding } from '../../packages/findings/schema';
import { parseApiConfig, type ApiConfigInfo, type ApiConfigInput } from './api-tests';
import { resolveCrawlOptions } from './crawler';
import { HttpError } from './errors';
import { legacyLocation } from './findings-adapter';
import { validateTarget } from './network';
import { redact } from './redaction';
import { parseRepository, validBranch } from './repository/github';
import { decryptToken, encryptToken, resolveEncryptionKey } from './repository/vault';
import { getRuleSecurityMeta } from './security-metadata';
import type {
  Finding,
  Project,
  RepositoryLink,
  Scan,
  ScanEvent,
  ScanResult,
  SecurityDetail,
} from './types';

export type User = { id: string; email: string; password_hash: string };

export type SuppressionRecord = {
  id: string;
  project_id: string;
  owner_id: string;
  fingerprint: string;
  reason: string;
  created_at: number;
};

export type ScanStatusSummary = {
  id: string;
  status: Scan['status'];
  stage: string;
  updated_at: number;
  error: string | null;
  events: ScanEvent[];
};

type DbTarget = {
  url: string;
  localPath: string | null;
  isInMemory: boolean;
  isRemote: boolean;
};

type ScanOptionsPayload = {
  kind?: 'url' | 'repository' | 'combined';
  repository?: RepositoryLink;
  dependencyAudit?: boolean;
  runtimeSecurity?: boolean;
  apiTests?: boolean;
  apiConfigId?: string;
  mode?: 'full' | 'quick';
  maxPages?: number;
  maxDurationMs?: number;
};

const SCHEMA_VERSION = 2;
const SCAN_LEASE_MS = 300_000;

const digest = (value: string) => createHash('sha256').update(value).digest('hex');

function normalizeDbUrl(rawUrl: string): DbTarget {
  const trimmed = rawUrl.trim();
  if (trimmed === ':memory:' || trimmed === 'file::memory:') {
    return { url: ':memory:', localPath: null, isInMemory: true, isRemote: false };
  }
  if (/^(?:libsql|https?|wss?):/i.test(trimmed)) {
    return { url: trimmed, localPath: null, isInMemory: false, isRemote: true };
  }
  if (trimmed.startsWith('file://')) {
    const localPath = fileURLToPath(trimmed);
    return { url: trimmed, localPath, isInMemory: false, isRemote: false };
  }
  const filePart = trimmed.startsWith('file:') ? trimmed.slice(5) : trimmed;
  const localPath = resolve(filePart);
  return {
    url: pathToFileURL(localPath).href,
    localPath,
    isInMemory: false,
    isRemote: false,
  };
}

function rowStr(row: Row, key: string): string {
  const v = row[key];
  return v === null || v === undefined ? '' : String(v);
}

function rowOptStr(row: Row, key: string): string | undefined {
  const v = row[key];
  return v === null || v === undefined ? undefined : String(v);
}

function rowNum(row: Row, key: string): number {
  const v = row[key];
  return v === null || v === undefined ? 0 : Number(v);
}

function rowOptNum(row: Row, key: string): number | undefined {
  const v = row[key];
  return v === null || v === undefined ? undefined : Number(v);
}

function safeJsonParse<T>(raw: string | undefined): T | undefined {
  if (!raw) return undefined;
  return JSON.parse(raw) as T;
}

function redactValue<T>(value: T): T {
  if (typeof value === 'string') return redact(redactText(value)) as T;
  if (Array.isArray(value)) return value.map(redactValue) as T;
  if (value && typeof value === 'object') {
    return Object.fromEntries(
      Object.entries(value).map(([k, v]) => [k, redactValue(v)])
    ) as T;
  }
  return value;
}

function serializeSummary(result: ScanResult): string {
  const { findings: _f, events: _e, ...summary } = result;
  return JSON.stringify(redactValue(summary));
}

function computeFindingFingerprint(
  f: Finding,
  normalizedByKey: Map<string, NormalizedFinding>
): string {
  if (f.fingerprint && /^[a-f0-9]{64}$/i.test(f.fingerprint)) {
    return f.fingerprint.toLowerCase();
  }
  const redactedEvidence = redactText(f.evidence);
  const location = normalizeLocation(legacyLocation(f));
  const lookupKey = JSON.stringify([f.rule, f.category, location, redactedEvidence]);
  const matched = normalizedByKey.get(lookupKey);
  if (matched) return matched.fingerprint;
  return fingerprint({
    category: f.category,
    rule: f.rule,
    location,
    redactedEvidence,
  });
}

function mapFindingRow(row: Row): Finding {
  const file = rowOptStr(row, 'file_path');
  const line = rowOptNum(row, 'line_number');
  const cweId = rowOptStr(row, 'cwe_id');
  const owaspCategory = rowOptStr(row, 'owasp_category');
  const attackVector = rowOptStr(row, 'attack_vector');
  const epssScore = rowOptNum(row, 'epss_score');
  const epssPercentile = rowOptNum(row, 'epss_percentile');
  const security = safeJsonParse<SecurityDetail>(rowOptStr(row, 'security_json'));
  const checks = safeJsonParse<string[]>(rowOptStr(row, 'checks_json')) ?? [];
  const status = rowStr(row, 'status') === 'suppressed' ? 'suppressed' : 'open';

  return {
    id: rowStr(row, 'id'),
    rule: rowStr(row, 'rule'),
    category: rowStr(row, 'category') as Finding['category'],
    severity: rowStr(row, 'severity') as Finding['severity'],
    confidence: (rowStr(row, 'confidence') === 'medium' ? 'medium' : 'high') as Finding['confidence'],
    title: rowStr(row, 'title'),
    description: rowStr(row, 'description'),
    url: rowStr(row, 'url'),
    evidence: rowStr(row, 'evidence'),
    recommendation: rowStr(row, 'recommendation'),
    checks,
    fingerprint: rowStr(row, 'fingerprint'),
    status,
    ...(file !== undefined ? { file } : {}),
    ...(line !== undefined ? { line } : {}),
    ...(security ? { security } : {}),
    ...(cweId !== undefined ? { cweId } : {}),
    ...(owaspCategory !== undefined ? { owaspCategory } : {}),
    ...(attackVector !== undefined ? { attackVector } : {}),
    ...(epssScore !== undefined ? { epssScore } : {}),
    ...(epssPercentile !== undefined ? { epssPercentile } : {}),
  };
}

function mapEventRow(row: Row): ScanEvent {
  const url = rowOptStr(row, 'url');
  return {
    id: rowStr(row, 'id'),
    at: rowNum(row, 'at'),
    phase: rowStr(row, 'phase') as ScanEvent['phase'],
    status: rowStr(row, 'status') as ScanEvent['status'],
    message: rowStr(row, 'message'),
    ...(url !== undefined ? { url } : {}),
  };
}

function mapProjectRow(row: Row): Project {
  return {
    id: rowStr(row, 'id'),
    owner_id: rowStr(row, 'owner_id'),
    name: rowStr(row, 'name'),
    url: rowStr(row, 'url'),
    token: rowStr(row, 'token'),
    verified_until: rowNum(row, 'verified_until'),
    created_at: rowNum(row, 'created_at'),
  };
}

const SCHEMA_STATEMENTS = [
  `CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS projects (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    url TEXT NOT NULL,
    token TEXT NOT NULL,
    verified_until INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS repository_links (
    project_id TEXT PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
    id TEXT NOT NULL,
    owner_id TEXT NOT NULL,
    repo_owner TEXT NOT NULL,
    repo_name TEXT NOT NULL,
    branch TEXT NOT NULL,
    private INTEGER NOT NULL,
    credential TEXT NOT NULL,
    updated_at INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS api_test_configs (
    project_id TEXT PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
    owner_id TEXT NOT NULL,
    id TEXT NOT NULL,
    origin TEXT NOT NULL,
    kind TEXT NOT NULL,
    proof_path TEXT NOT NULL,
    verified_until INTEGER NOT NULL,
    credential TEXT NOT NULL,
    updated_at INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS limits (
    key TEXT PRIMARY KEY,
    count INTEGER NOT NULL,
    reset INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS locks (
    name TEXT PRIMARY KEY,
    holder TEXT NOT NULL,
    expires INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    owner_id TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'url',
    status TEXT NOT NULL,
    stage TEXT NOT NULL,
    schema_version INTEGER NOT NULL DEFAULT 2,
    options_json TEXT,
    summary_json TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    lease_until INTEGER NOT NULL DEFAULT 0,
    error TEXT,
    is_demo INTEGER NOT NULL DEFAULT 0
  )`,
  `CREATE INDEX IF NOT EXISTS scans_owner ON scans(owner_id, created_at)`,
  `CREATE INDEX IF NOT EXISTS scans_project ON scans(project_id, status)`,
  `CREATE TABLE IF NOT EXISTS scan_findings (
    id TEXT NOT NULL,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    project_id TEXT NOT NULL,
    owner_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    rule TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL,
    cwe_id TEXT,
    owasp_category TEXT,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    attack_vector TEXT,
    url TEXT NOT NULL,
    file_path TEXT,
    line_number INTEGER,
    evidence TEXT NOT NULL,
    recommendation TEXT NOT NULL,
    checks_json TEXT NOT NULL,
    security_json TEXT,
    epss_score REAL,
    epss_percentile REAL,
    status TEXT NOT NULL DEFAULT 'open',
    PRIMARY KEY (scan_id, id)
  )`,
  `CREATE INDEX IF NOT EXISTS scan_findings_scan ON scan_findings(scan_id)`,
  `CREATE INDEX IF NOT EXISTS scan_findings_fp ON scan_findings(project_id, fingerprint)`,
  `CREATE TABLE IF NOT EXISTS suppressions (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    owner_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    UNIQUE (project_id, fingerprint)
  )`,
  `CREATE INDEX IF NOT EXISTS suppressions_project ON suppressions(owner_id, project_id)`,
  `CREATE TABLE IF NOT EXISTS scan_events (
    id TEXT NOT NULL,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    at INTEGER NOT NULL,
    phase TEXT NOT NULL,
    status TEXT NOT NULL,
    message TEXT NOT NULL,
    url TEXT,
    PRIMARY KEY (scan_id, id)
  )`,
  `CREATE INDEX IF NOT EXISTS scan_events_scan ON scan_events(scan_id, seq)`,
  `CREATE TABLE IF NOT EXISTS project_badges (
    project_id TEXT PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
    owner_id TEXT NOT NULL,
    token TEXT NOT NULL UNIQUE,
    enabled INTEGER NOT NULL DEFAULT 1,
    updated_at INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS scan_schedules (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    kind TEXT NOT NULL DEFAULT 'url',
    cadence TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    next_run_at INTEGER NOT NULL,
    last_run_at INTEGER,
    last_scan_id TEXT,
    created_at INTEGER NOT NULL,
    UNIQUE (project_id)
  )`,
  `CREATE INDEX IF NOT EXISTS scan_schedules_due ON scan_schedules(enabled, next_run_at)`,
  `CREATE TABLE IF NOT EXISTS notification_webhooks (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    project_id TEXT,
    provider TEXT NOT NULL,
    url_encrypted TEXT NOT NULL,
    chat_id TEXT,
    min_severity TEXT NOT NULL DEFAULT 'high',
    on_regression_only INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_triggered_at INTEGER,
    created_at INTEGER NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS webhooks_owner ON notification_webhooks(owner_id)`,
  `CREATE TABLE IF NOT EXISTS shared_reports (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    include_evidence INTEGER NOT NULL DEFAULT 0,
    expires_at INTEGER NOT NULL,
    revoked_at INTEGER,
    created_at INTEGER NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS shared_reports_scan ON shared_reports(owner_id, scan_id)`,
  `CREATE TABLE IF NOT EXISTS api_tokens (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    prefix TEXT NOT NULL,
    scopes_json TEXT NOT NULL,
    last_used_at INTEGER,
    expires_at INTEGER,
    revoked_at INTEGER,
    created_at INTEGER NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS api_tokens_owner ON api_tokens(owner_id)`,
];

export class Store {
  readonly db: Client;
  private readonly isInMemory: boolean;
  private readonly isRemote: boolean;
  private ephemeralKey: Buffer | undefined;

  private constructor(client: Client, target: DbTarget) {
    this.db = client;
    this.isInMemory = target.isInMemory;
    this.isRemote = target.isRemote;
  }

  static async create(url?: string): Promise<Store> {
    const rawUrl = url ?? (process.env.TURSO_DATABASE_URL || 'file:./data/aegis.sqlite');
    const target = normalizeDbUrl(rawUrl);
    if (target.localPath) {
      mkdirSync(dirname(target.localPath), { recursive: true });
    }
    const authToken =
      !target.isInMemory && process.env.TURSO_AUTH_TOKEN
        ? process.env.TURSO_AUTH_TOKEN
        : undefined;
    const client = createClient({
      url: target.url,
      ...(authToken ? { authToken } : {}),
      ...(!target.isRemote ? { timeout: 5000 } : {}),
      intMode: 'number',
    });
    const store = new Store(client, target);
    await store.init();
    return store;
  }

  private async init(): Promise<void> {
    if (!this.isRemote) {
      if (!this.isInMemory) {
        await this.db.execute('PRAGMA journal_mode = WAL');
      }
      await this.db.execute('PRAGMA foreign_keys = ON');
      await this.db.execute(`PRAGMA user_version = ${SCHEMA_VERSION}`);
    }
    await this.db.batch(SCHEMA_STATEMENTS, 'write');
  }

  async close(): Promise<void> {
    this.db.close();
  }

  private encryptionKey(): Buffer {
    if (this.isInMemory && !process.env.REPOSITORY_ENCRYPTION_KEY?.trim()) {
      return (this.ephemeralKey ??= resolveEncryptionKey(true));
    }
    return resolveEncryptionKey(this.isInMemory);
  }

  encryptSecret(value: string, aad: string): string {
    return encryptToken(value, this.encryptionKey(), aad);
  }

  decryptSecret(value: string, aad: string): string {
    return decryptToken(value, this.encryptionKey(), aad);
  }

  async createUser(email: string, hash: string): Promise<User> {
    const user: User = {
      id: randomUUID(),
      email: email.toLowerCase(),
      password_hash: hash,
    };
    await this.db.execute({
      sql: 'INSERT INTO users (id, email, password_hash) VALUES (?, ?, ?)',
      args: [user.id, user.email, user.password_hash],
    });
    return user;
  }

  async userByEmail(email: string): Promise<User | undefined> {
    const res = await this.db.execute({
      sql: 'SELECT id, email, password_hash FROM users WHERE email = ?',
      args: [email.toLowerCase()],
    });
    const row = res.rows[0];
    if (!row) return undefined;
    return {
      id: rowStr(row, 'id'),
      email: rowStr(row, 'email'),
      password_hash: rowStr(row, 'password_hash'),
    };
  }

  async createSession(userId: string, expires = Date.now() + 7 * 86400000): Promise<string> {
    const token = randomBytes(32).toString('hex');
    await this.db.execute({
      sql: 'INSERT INTO sessions (token, user_id, expires) VALUES (?, ?, ?)',
      args: [digest(token), userId, expires],
    });
    return token;
  }

  async sessionUser(token: string): Promise<Pick<User, 'id' | 'email'> | null> {
    const res = await this.db.execute({
      sql: 'SELECT u.id, u.email FROM users u JOIN sessions s ON s.user_id = u.id WHERE s.token = ? AND s.expires > ?',
      args: [digest(token), Date.now()],
    });
    const row = res.rows[0];
    return row ? { id: rowStr(row, 'id'), email: rowStr(row, 'email') } : null;
  }

  async deleteSession(token: string): Promise<void> {
    await this.db.execute({
      sql: 'DELETE FROM sessions WHERE token = ?',
      args: [digest(token)],
    });
  }

  async projects(owner: string): Promise<Project[]> {
    const res = await this.db.execute({
      sql: 'SELECT id, owner_id, name, url, token, verified_until, created_at FROM projects WHERE owner_id = ? ORDER BY created_at DESC',
      args: [owner],
    });
    return res.rows.map(mapProjectRow);
  }

  async createProject(owner: string, name: string, url: string): Promise<Project> {
    const configuredMax = Number(process.env.MAX_PROJECTS_PER_USER);
    const maxProjects =
      Number.isFinite(configuredMax) && configuredMax >= 1 ? Math.floor(configuredMax) : 10;
    const target = validateTarget(url);
    if (target.search) {
      throw new HttpError(400, 'استخدم رابطًا بلا query parameters');
    }

    const project: Project = {
      id: randomUUID(),
      owner_id: owner,
      name: name.trim(),
      url: target.href,
      token: randomBytes(24).toString('hex'),
      verified_until: 0,
      created_at: Date.now(),
    };

    const tx = await this.db.transaction('write');
    try {
      const countRes = await tx.execute({
        sql: 'SELECT count(*) AS n FROM projects WHERE owner_id = ?',
        args: [owner],
      });
      if (rowNum(countRes.rows[0], 'n') >= maxProjects) {
        throw new HttpError(400, `الحد الأقصى ${maxProjects} مشاريع. احذف مشروعًا للمتابعة.`);
      }
      await tx.execute({
        sql: 'INSERT INTO projects (id, owner_id, name, url, token, verified_until, created_at) VALUES (?, ?, ?, ?, ?, 0, ?)',
        args: [
          project.id,
          project.owner_id,
          project.name,
          project.url,
          project.token,
          project.created_at,
        ],
      });
      await tx.commit();
      return project;
    } catch (error) {
      await tx.rollback();
      throw error;
    } finally {
      tx.close();
    }
  }

  async ownedProject(owner: string, id: string): Promise<Project | null> {
    const res = await this.db.execute({
      sql: 'SELECT id, owner_id, name, url, token, verified_until, created_at FROM projects WHERE id = ? AND owner_id = ?',
      args: [id, owner],
    });
    const row = res.rows[0];
    return row ? mapProjectRow(row) : null;
  }

  async verifyProject(owner: string, id: string): Promise<void> {
    await this.db.execute({
      sql: 'UPDATE projects SET verified_until = ? WHERE id = ? AND owner_id = ?',
      args: [Date.now() + 7 * 86400000, id, owner],
    });
  }

  async deleteProject(owner: string, id: string): Promise<void> {
    await this.cancelProject(owner, id);
    await this.db.execute({
      sql: 'DELETE FROM projects WHERE id = ? AND owner_id = ?',
      args: [id, owner],
    });
  }

  private async cancelProject(owner: string, projectId: string): Promise<void> {
    const active = await this.activeProjectScans(owner, projectId);
    for (const scan of active) {
      await this.cancelScan(owner, scan.id);
    }
  }

  private async recoverStaleScans(
    executor: Pick<Client, 'execute'> | Transaction,
    owner: string,
    now: number,
    projectId?: string
  ): Promise<void> {
    const staleBefore = now - SCAN_LEASE_MS;
    const scopeClause = projectId ? ' AND project_id = ?' : '';
    const args = projectId
      ? [owner, projectId, now, staleBefore]
      : [owner, now, staleBefore];
    const staleRes = await executor.execute({
      sql: `SELECT id, status, summary_json FROM scans
            WHERE owner_id = ?${scopeClause}
              AND ((status = 'running' AND lease_until < ?)
                OR (status = 'queued' AND updated_at < ?))`,
      args,
    });
    for (const row of staleRes.rows) {
      const scanId = rowStr(row, 'id');
      const status = rowStr(row, 'status');
      const rawErr =
        status === 'running'
          ? 'انتهت مهلة تنفيذ الفحص أو توقف العامل بشكل مفاجئ (انتهت صلاحية الحجز).'
          : 'انتهت مهلة انتظار بدء الفحص في الطابور قبل استلامه.';
      const safeErr = redact(redactText(rawErr));
      const existingSummary = safeJsonParse<Omit<ScanResult, 'findings' | 'events'>>(
        rowOptStr(row, 'summary_json')
      );
      let nextSummaryJson: string | null = null;
      if (existingSummary) {
        const checks = (existingSummary.checks ?? []).map((check) => {
          if (check.execution?.state === 'planned') {
            return {
              ...check,
              execution: {
                ...check.execution,
                state: 'cancelled' as const,
                observed: check.execution.attempted
                  ? 'توقف الفحص قبل اكتمال الاستجابة'
                  : 'توقف الفحص قبل التنفيذ',
              },
              evidence: 'توقف الفحص قبل حسم هذه الحالة؛ لا نجاح محتسب.',
              unavailableReason: 'collection_error' as const,
            };
          }
          return check;
        });
        nextSummaryJson = JSON.stringify(
          redactValue({
            ...existingSummary,
            checks,
            errors: [...(existingSummary.errors ?? []), safeErr],
          })
        );
      }
      await executor.execute({
        sql: `UPDATE scans
              SET status = 'failed',
                  stage = 'تعذر جمع الأدلة',
                  summary_json = COALESCE(?, summary_json),
                  error = ?,
                  updated_at = ?,
                  lease_until = 0
              WHERE id = ? AND status IN ('queued', 'running')`,
        args: [nextSummaryJson, safeErr, now, scanId],
      });
    }
  }

  private async activeProjectScans(owner: string, projectId: string): Promise<Scan[]> {
    const tx = await this.db.transaction('write');
    let rows: Row[];
    try {
      await this.recoverStaleScans(tx, owner, Date.now(), projectId);
      const res = await tx.execute({
        sql: "SELECT * FROM scans WHERE owner_id = ? AND project_id = ? AND status IN ('queued', 'running')",
        args: [owner, projectId],
      });
      rows = res.rows;
      await tx.commit();
    } catch (error) {
      await tx.rollback();
      throw error;
    } finally {
      tx.close();
    }
    return this.hydrateScans(rows);
  }

  async scans(owner: string): Promise<Scan[]> {
    const res = await this.db.execute({
      sql: 'SELECT * FROM scans WHERE owner_id = ? ORDER BY created_at DESC LIMIT 100',
      args: [owner],
    });
    return this.hydrateScans(res.rows);
  }

  async ownedScan(owner: string, id: string): Promise<Scan | null> {
    const res = await this.db.execute({
      sql: 'SELECT * FROM scans WHERE id = ? AND owner_id = ?',
      args: [id, owner],
    });
    const row = res.rows[0];
    if (!row) return null;
    const [hydrated] = await this.hydrateScans([row]);
    return hydrated ?? null;
  }

  private async hydrateScans(rows: Row[]): Promise<Scan[]> {
    if (!rows.length) return [];
    const scanIds = rows.map((r) => rowStr(r, 'id'));
    const placeholders = scanIds.map(() => '?').join(', ');

    const [findingsRes, eventsRes] = await Promise.all([
      this.db.execute({
        sql: `SELECT * FROM scan_findings WHERE scan_id IN (${placeholders})`,
        args: scanIds,
      }),
      this.db.execute({
        sql: `SELECT * FROM scan_events WHERE scan_id IN (${placeholders}) ORDER BY seq ASC, at ASC`,
        args: scanIds,
      }),
    ]);

    const findingsByScan = new Map<string, Finding[]>();
    for (const row of findingsRes.rows) {
      const scanId = rowStr(row, 'scan_id');
      const list = findingsByScan.get(scanId) ?? [];
      list.push(mapFindingRow(row));
      findingsByScan.set(scanId, list);
    }

    const eventsByScan = new Map<string, ScanEvent[]>();
    for (const row of eventsRes.rows) {
      const scanId = rowStr(row, 'scan_id');
      const list = eventsByScan.get(scanId) ?? [];
      list.push(mapEventRow(row));
      eventsByScan.set(scanId, list);
    }

    return rows.map((row) => this.decodeScanRow(row, findingsByScan, eventsByScan));
  }

  private decodeScanRow(
    row: Row,
    findingsByScan: Map<string, Finding[]>,
    eventsByScan: Map<string, ScanEvent[]>
  ): Scan {
    const id = rowStr(row, 'id');
    const rawKind = rowStr(row, 'kind');
    const kind: 'url' | 'repository' | 'combined' =
      rawKind === 'combined'
        ? 'combined'
        : rawKind === 'repository'
          ? 'repository'
          : 'url';
    const options = safeJsonParse<ScanOptionsPayload>(rowOptStr(row, 'options_json'));
    const summary = safeJsonParse<Omit<ScanResult, 'findings' | 'events'>>(
      rowOptStr(row, 'summary_json')
    );

    let result: ScanResult | null = null;
    if (summary) {
      const findings = findingsByScan.get(id) ?? [];
      const events = eventsByScan.get(id) ?? [];
      const statusByFp = new Map(
        findings
          .filter((f) => f.fingerprint)
          .map((f) => [f.fingerprint!, f.status ?? 'open'] as const)
      );
      const normalizedFindings = summary.normalizedFindings?.map((nf) => ({
        ...nf,
        status: statusByFp.get(nf.fingerprint) ?? nf.status,
      }));
      result = {
        ...summary,
        ...(normalizedFindings ? { normalizedFindings } : {}),
        findings,
        events,
      };
    }

    const isCombined = kind === 'combined' || options?.kind === 'combined';
    const isRepo = !isCombined && (kind === 'repository' || options?.kind === 'repository');
    return {
      id,
      project_id: rowStr(row, 'project_id'),
      owner_id: rowStr(row, 'owner_id'),
      status: rowStr(row, 'status') as Scan['status'],
      stage: rowStr(row, 'stage'),
      created_at: rowNum(row, 'created_at'),
      updated_at: rowNum(row, 'updated_at'),
      lease_until: rowNum(row, 'lease_until'),
      error: rowOptStr(row, 'error') ?? null,
      is_demo: rowNum(row, 'is_demo'),
      ...(isCombined
        ? {
            kind: 'combined' as const,
            repository: options?.repository,
            dependencyAudit: options?.dependencyAudit !== false,
            runtimeSecurity: options?.runtimeSecurity === true,
            apiTests: options?.apiTests === true,
            apiConfigId: options?.apiConfigId,
            ...(options?.mode && options.maxPages && options.maxDurationMs
              ? {
                  crawlOptions: {
                    mode: options.mode,
                    maxPages: options.maxPages,
                    maxDurationMs: options.maxDurationMs,
                  },
                }
              : {}),
          }
        : isRepo
          ? {
              kind: 'repository' as const,
              repository: options?.repository,
              dependencyAudit: options?.dependencyAudit === true,
              runtimeSecurity: options?.runtimeSecurity === true,
              apiTests: options?.apiTests === true,
              apiConfigId: options?.apiConfigId,
            }
          : {
              kind: 'url' as const,
              ...(options?.mode && options.maxPages && options.maxDurationMs
                ? {
                    crawlOptions: {
                      mode: options.mode,
                      maxPages: options.maxPages,
                      maxDurationMs: options.maxDurationMs,
                    },
                  }
                : {}),
            }),
      result,
    };
  }

  async repository(owner: string, projectId: string): Promise<RepositoryLink | null> {
    if (!(await this.ownedProject(owner, projectId))) return null;
    const res = await this.db.execute({
      sql: 'SELECT id, project_id, repo_owner, repo_name, branch, private, length(credential) > 0 AS hasToken, updated_at FROM repository_links WHERE project_id = ? AND owner_id = ?',
      args: [projectId, owner],
    });
    const row = res.rows[0];
    if (!row) return null;
    return {
      id: rowStr(row, 'id'),
      project_id: rowStr(row, 'project_id'),
      owner: rowStr(row, 'repo_owner'),
      name: rowStr(row, 'repo_name'),
      branch: rowStr(row, 'branch'),
      private: Boolean(rowNum(row, 'private')),
      hasToken: Boolean(rowNum(row, 'hasToken')),
      updated_at: rowNum(row, 'updated_at'),
    };
  }

  async repositories(owner: string): Promise<RepositoryLink[]> {
    const ownedProjects = await this.projects(owner);
    const links: RepositoryLink[] = [];
    for (const p of ownedProjects) {
      const link = await this.repository(owner, p.id);
      if (link) links.push(link);
    }
    return links;
  }

  async linkRepository(
    owner: string,
    projectId: string,
    input: { owner: string; name: string; branch: string; private: boolean },
    token: string
  ): Promise<RepositoryLink> {
    if (!(await this.ownedProject(owner, projectId))) {
      throw new HttpError(404, 'المشروع غير موجود');
    }
    const target = parseRepository(`https://github.com/${input.owner}/${input.name}`);
    validBranch(input.branch);
    if ((await this.activeProjectScans(owner, projectId)).length) {
      throw new HttpError(400, 'ألغ الفحص النشط لهذا المشروع قبل تغيير المستودع');
    }
    if (token && !/^github_pat_[A-Za-z0-9_]{20,240}$/.test(token)) {
      throw new HttpError(400, 'استخدم Fine-grained GitHub Token للقراءة فقط');
    }
    if (input.private && !token) {
      throw new HttpError(400, 'المستودع الخاص يحتاج توكن قراءة');
    }

    const id = randomUUID();
    const credential = token
      ? encryptToken(token, this.encryptionKey(), `${owner}|${projectId}|${id}`)
      : '';

    await this.db.execute({
      sql: `INSERT INTO repository_links (project_id, id, owner_id, repo_owner, repo_name, branch, private, credential, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(project_id) DO UPDATE SET
              id = excluded.id,
              owner_id = excluded.owner_id,
              repo_owner = excluded.repo_owner,
              repo_name = excluded.repo_name,
              branch = excluded.branch,
              private = excluded.private,
              credential = excluded.credential,
              updated_at = excluded.updated_at`,
      args: [
        projectId,
        id,
        owner,
        target.owner,
        target.name,
        input.branch,
        input.private ? 1 : 0,
        credential,
        Date.now(),
      ],
    });
    return (await this.repository(owner, projectId))!;
  }

  async repositoryCredential(owner: string, projectId: string, linkId: string): Promise<string> {
    if (!(await this.ownedProject(owner, projectId))) {
      throw new Error('المستودع غير موجود');
    }
    const res = await this.db.execute({
      sql: 'SELECT credential FROM repository_links WHERE project_id = ? AND owner_id = ? AND id = ?',
      args: [projectId, owner, linkId],
    });
    const row = res.rows[0];
    if (!row) throw new Error('تغير ربط المستودع؛ أعد الفحص');
    const credential = rowStr(row, 'credential');
    return credential
      ? decryptToken(credential, this.encryptionKey(), `${owner}|${projectId}|${linkId}`)
      : '';
  }

  async unlinkRepository(owner: string, projectId: string): Promise<void> {
    if (!(await this.ownedProject(owner, projectId))) {
      throw new Error('المشروع غير موجود');
    }
    for (const scan of await this.activeProjectScans(owner, projectId)) {
      if (scan.project_id === projectId && scan.kind === 'repository') {
        await this.cancelScan(owner, scan.id);
      }
    }
    await this.db.execute({
      sql: 'DELETE FROM repository_links WHERE project_id = ? AND owner_id = ?',
      args: [projectId, owner],
    });
  }

  async apiConfig(owner: string, projectId: string): Promise<ApiConfigInfo | null> {
    if (!(await this.ownedProject(owner, projectId))) return null;
    const res = await this.db.execute({
      sql: `SELECT id, project_id AS projectId, origin, kind, proof_path AS proofPath, verified_until AS verifiedUntil, updated_at AS updatedAt
            FROM api_test_configs WHERE owner_id = ? AND project_id = ?`,
      args: [owner, projectId],
    });
    const row = res.rows[0];
    if (!row) return null;
    return {
      id: rowStr(row, 'id'),
      projectId: rowStr(row, 'projectId'),
      origin: rowStr(row, 'origin'),
      kind: rowStr(row, 'kind') as ApiConfigInfo['kind'],
      proofPath: rowStr(row, 'proofPath'),
      verifiedUntil: rowNum(row, 'verifiedUntil'),
      updatedAt: rowNum(row, 'updatedAt'),
    };
  }

  async saveApiConfig(
    owner: string,
    projectId: string,
    input: ApiConfigInput
  ): Promise<ApiConfigInfo> {
    if (!(await this.ownedProject(owner, projectId))) {
      throw new HttpError(404, 'المشروع غير موجود');
    }
    if ((await this.activeProjectScans(owner, projectId)).length) {
      throw new HttpError(400, 'ألغ الفحص النشط قبل تغيير إعداد API');
    }
    const config = parseApiConfig(input);
    const id = randomUUID();
    const credential = encryptToken(
      JSON.stringify(config),
      this.encryptionKey(),
      `${owner}|${projectId}|api|${id}`
    );

    await this.db.execute({
      sql: `INSERT INTO api_test_configs (project_id, owner_id, id, origin, kind, proof_path, verified_until, credential, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)
            ON CONFLICT(project_id) DO UPDATE SET
              id = excluded.id,
              origin = excluded.origin,
              kind = excluded.kind,
              proof_path = excluded.proof_path,
              verified_until = 0,
              credential = excluded.credential,
              updated_at = excluded.updated_at`,
      args: [
        projectId,
        owner,
        id,
        config.origin,
        config.kind,
        config.proofPath,
        credential,
        Date.now(),
      ],
    });
    return (await this.apiConfig(owner, projectId))!;
  }

  async apiConfigSecret(
    owner: string,
    projectId: string,
    id: string
  ): Promise<ApiConfigInput> {
    if (!(await this.ownedProject(owner, projectId))) {
      throw new Error('المشروع غير موجود');
    }
    const res = await this.db.execute({
      sql: 'SELECT credential FROM api_test_configs WHERE owner_id = ? AND project_id = ? AND id = ?',
      args: [owner, projectId, id],
    });
    const row = res.rows[0];
    if (!row) throw new Error('تغير إعداد API');
    const decrypted = decryptToken(
      rowStr(row, 'credential'),
      this.encryptionKey(),
      `${owner}|${projectId}|api|${id}`
    );
    return parseApiConfig(JSON.parse(decrypted));
  }

  async verifyApiConfig(owner: string, projectId: string, id: string): Promise<void> {
    if (!(await this.ownedProject(owner, projectId))) {
      throw new Error('المشروع غير موجود');
    }
    const res = await this.db.execute({
      sql: 'UPDATE api_test_configs SET verified_until = ? WHERE owner_id = ? AND project_id = ? AND id = ?',
      args: [Date.now() + 7 * 86400000, owner, projectId, id],
    });
    if (!res.rowsAffected) {
      throw new Error('تغير إعداد API أثناء التحقق');
    }
  }

  async deleteApiConfig(owner: string, projectId: string): Promise<void> {
    if (!(await this.ownedProject(owner, projectId))) {
      throw new Error('المشروع غير موجود');
    }
    for (const job of await this.activeProjectScans(owner, projectId)) {
      if (job.apiTests) {
        await this.cancelScan(owner, job.id);
      }
    }
    await this.db.execute({
      sql: 'DELETE FROM api_test_configs WHERE owner_id = ? AND project_id = ?',
      args: [owner, projectId],
    });
  }

  async queueScan(
    owner: string,
    projectId: string,
    input: {
      kind?: 'url' | 'repository' | 'combined';
      mode?: 'full' | 'quick';
      maxPages?: number;
      dependencyAudit?: boolean;
      runtimeSecurity?: boolean;
      apiTests?: boolean;
    } = {}
  ): Promise<Scan> {
    const project = await this.ownedProject(owner, projectId);
    if (!project) throw new HttpError(404, 'المشروع غير موجود');

    const wantsRepo = input.kind === 'repository' || input.kind === 'combined';
    const wantsUrl = input.kind !== 'repository';
    const repo = wantsRepo ? await this.repository(owner, projectId) : null;
    if (wantsRepo && !repo) {
      throw new HttpError(400, 'اربط مستودع GitHub أولًا');
    }
    if ((wantsUrl || input.runtimeSecurity === true) && project.verified_until < Date.now()) {
      throw new HttpError(400, 'يجب إثبات ملكية الموقع قبل الفحص');
    }
    const api = input.apiTests ? await this.apiConfig(owner, projectId) : null;
    if (input.apiTests && (!wantsRepo || !api || api.verifiedUntil <= Date.now())) {
      throw new HttpError(400, 'جهّز ووثّق API قبل تفعيل مصفوفة القراءة');
    }

    const id = randomUUID();
    const now = Date.now();
    const kind: 'url' | 'repository' | 'combined' =
      input.kind === 'combined' ? 'combined' : repo ? 'repository' : 'url';
    const optionsPayload: ScanOptionsPayload =
      kind === 'combined' && repo
        ? {
            kind: 'combined',
            ...resolveCrawlOptions(input),
            repository: repo,
            dependencyAudit: input.dependencyAudit !== false,
            runtimeSecurity: input.runtimeSecurity === true,
            apiTests: input.apiTests === true,
            apiConfigId: api?.id,
          }
        : repo
          ? {
              kind: 'repository',
              repository: repo,
              dependencyAudit: input.dependencyAudit === true,
              runtimeSecurity: input.runtimeSecurity === true,
              apiTests: input.apiTests === true,
              apiConfigId: api?.id,
            }
          : { kind: 'url', ...resolveCrawlOptions(input) };

    const tx = await this.db.transaction('write');
    try {
      await this.recoverStaleScans(tx, owner, now);
      const activeRes = await tx.execute({
        sql: "SELECT id FROM scans WHERE owner_id = ? AND status IN ('queued', 'running')",
        args: [owner],
      });
      if (activeRes.rows.length) {
        throw new HttpError(400, 'يوجد فحص نشط بالفعل؛ انتظر اكتماله أو ألغِه');
      }

      const countRes = await tx.execute({
        sql: "SELECT count(*) AS n FROM scans WHERE owner_id = ? AND created_at > ? AND is_demo = 0 AND status NOT IN ('failed', 'cancelled')",
        args: [owner, now - 86400000],
      });
      const dailyLimit = Math.min(100, Math.max(1, Number(process.env.MAX_SCANS_PER_DAY) || 20));
      if (rowNum(countRes.rows[0], 'n') >= dailyLimit) {
        throw new HttpError(400, `وصلت إلى حد الفحوص اليومي (${dailyLimit})`);
      }

      await tx.execute({
        sql: `INSERT INTO scans (id, project_id, owner_id, kind, status, stage, schema_version, options_json, summary_json, created_at, updated_at, lease_until, error, is_demo)
              VALUES (?, ?, ?, ?, 'queued', ?, ?, ?, NULL, ?, ?, 0, NULL, 0)`,
        args: [
          id,
          projectId,
          owner,
          kind,
          'بانتظار بدء الفحص',
          SCHEMA_VERSION,
          JSON.stringify(optionsPayload),
          now,
          now,
        ],
      });
      await tx.commit();
    } catch (error) {
      await tx.rollback();
      throw error;
    } finally {
      tx.close();
    }

    return (await this.ownedScan(owner, id))!;
  }

  async addDemo(owner: string, project: Project, result: ScanResult): Promise<Scan> {
    const id = randomUUID();
    const now = Date.now();
    const summaryJson = serializeSummary(result);

    const tx = await this.db.transaction('write');
    try {
      await tx.execute({
        sql: `INSERT INTO scans (id, project_id, owner_id, kind, status, stage, schema_version, options_json, summary_json, created_at, updated_at, lease_until, error, is_demo)
              VALUES (?, ?, ?, 'url', 'completed', 'تقرير توضيحي', ?, NULL, ?, ?, ?, 0, NULL, 1)`,
        args: [id, project.id, owner, SCHEMA_VERSION, summaryJson, now, now],
      });
      await this.syncScanOutputs(tx, id, project.id, owner, result);
      await tx.commit();
    } catch (error) {
      await tx.rollback();
      throw error;
    } finally {
      tx.close();
    }

    return (await this.ownedScan(owner, id))!;
  }

  async startScan(id: string): Promise<Scan | null> {
    const now = Date.now();
    const res = await this.db.execute({
      sql: "UPDATE scans SET status = 'running', stage = 'بدء الفحص', lease_until = ?, updated_at = ? WHERE id = ? AND status = 'queued'",
      args: [now + SCAN_LEASE_MS, now, id],
    });
    if (!res.rowsAffected) return null;
    const scanRes = await this.db.execute({
      sql: 'SELECT * FROM scans WHERE id = ?',
      args: [id],
    });
    if (!scanRes.rows.length) return null;
    const [hydrated] = await this.hydrateScans(scanRes.rows);
    return hydrated ?? null;
  }

  async isRunning(id: string): Promise<boolean> {
    const res = await this.db.execute({
      sql: "SELECT id FROM scans WHERE id = ? AND status = 'running' AND lease_until > ?",
      args: [id, Date.now()],
    });
    return res.rows.length > 0;
  }

  async progress(id: string, stage: string, result: ScanResult): Promise<void> {
    const now = Date.now();
    const summaryJson = serializeSummary(result);
    const tx = await this.db.transaction('write');
    try {
      const updateRes = await tx.execute({
        sql: "UPDATE scans SET stage = ?, summary_json = ?, updated_at = ?, lease_until = ? WHERE id = ? AND status IN ('queued', 'running')",
        args: [redactText(stage), summaryJson, now, now + SCAN_LEASE_MS, id],
      });
      if (!updateRes.rowsAffected) {
        await tx.rollback();
        return;
      }
      const metaRes = await tx.execute({
        sql: 'SELECT project_id, owner_id FROM scans WHERE id = ?',
        args: [id],
      });
      const meta = metaRes.rows[0];
      if (meta) {
        await this.syncScanOutputs(
          tx,
          id,
          rowStr(meta, 'project_id'),
          rowStr(meta, 'owner_id'),
          result
        );
      }
      await tx.commit();
    } catch (error) {
      await tx.rollback();
      throw error;
    } finally {
      tx.close();
    }
  }

  async finishScan(
    id: string,
    status: Scan['status'],
    result: ScanResult,
    error: string | null = null
  ): Promise<void> {
    if (['completed', 'partial'].includes(status) && result.pages.length > 0 && !result.checks?.length) {
      status = 'failed';
      error = 'خطأ تكامل: جُمعت صفحات دون سجل فحوص؛ أعد تشغيل العامل الحديث وأعد الفحص.';
    }
    const stage =
      status === 'completed'
        ? 'اكتملت القواعد المدعومة'
        : status === 'partial'
          ? 'نتيجة جزئية'
          : 'تعذر جمع الأدلة';
    const now = Date.now();
    const summaryJson = serializeSummary(result);

    const tx = await this.db.transaction('write');
    try {
      const updateRes = await tx.execute({
        sql: "UPDATE scans SET status = ?, stage = ?, summary_json = ?, error = ?, updated_at = ?, lease_until = 0 WHERE id = ? AND status IN ('queued', 'running')",
        args: [
          status,
          stage,
          summaryJson,
          error ? redactText(error) : null,
          now,
          id,
        ],
      });
      if (!updateRes.rowsAffected) {
        await tx.rollback();
        return;
      }
      const metaRes = await tx.execute({
        sql: 'SELECT project_id, owner_id FROM scans WHERE id = ?',
        args: [id],
      });
      const meta = metaRes.rows[0];
      if (meta) {
        await this.syncScanOutputs(
          tx,
          id,
          rowStr(meta, 'project_id'),
          rowStr(meta, 'owner_id'),
          result
        );
      }
      await tx.commit();
    } catch (err) {
      await tx.rollback();
      throw err;
    } finally {
      tx.close();
    }
  }

  private async syncScanOutputs(
    tx: Transaction,
    scanId: string,
    projectId: string,
    ownerId: string,
    result: ScanResult
  ): Promise<void> {
    const supRes = await tx.execute({
      sql: 'SELECT fingerprint FROM suppressions WHERE project_id = ? AND owner_id = ?',
      args: [projectId, ownerId],
    });
    const suppressed = new Set(supRes.rows.map((r) => rowStr(r, 'fingerprint')));

    const normalizedByKey = new Map<string, NormalizedFinding>();
    for (const nf of result.normalizedFindings ?? []) {
      const k = JSON.stringify([nf.rule, nf.category, normalizeLocation(nf.location), nf.redactedEvidence]);
      normalizedByKey.set(k, nf);
    }

    const dedupedFindings = new Map<string, Finding>();
    for (const f of result.findings ?? []) {
      dedupedFindings.set(f.id, f);
    }

    const dedupedEvents = new Map<string, { event: ScanEvent; seq: number }>();
    (result.events ?? []).forEach((ev, idx) => {
      dedupedEvents.set(ev.id, { event: ev, seq: idx });
    });

    const stmts: InStatement[] = [
      { sql: 'DELETE FROM scan_findings WHERE scan_id = ?', args: [scanId] },
    ];

    for (const f of dedupedFindings.values()) {
      const fp = computeFindingFingerprint(f, normalizedByKey);
      const meta = getRuleSecurityMeta(f.rule);
      const findingStatus = suppressed.has(fp)
        ? 'suppressed'
        : f.status === 'suppressed'
          ? 'suppressed'
          : 'open';
      stmts.push({
        sql: `INSERT INTO scan_findings (
                id, scan_id, project_id, owner_id, fingerprint, rule, category, severity,
                confidence, cwe_id, owasp_category, title, description, attack_vector,
                url, file_path, line_number, evidence, recommendation, checks_json,
                security_json, epss_score, epss_percentile, status
              ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        args: [
          f.id,
          scanId,
          projectId,
          ownerId,
          fp,
          f.rule,
          f.category,
          f.severity,
          f.confidence,
          f.cweId ?? meta.cweId,
          f.owaspCategory ?? meta.owaspCategory,
          f.title,
          f.description,
          f.attackVector ?? meta.attackVector.en,
          redactText(f.url),
          f.file ?? null,
          f.line ?? null,
          redactText(f.evidence),
          f.recommendation,
          JSON.stringify(f.checks ?? []),
          f.security ? JSON.stringify(redactValue(f.security)) : null,
          f.epssScore ?? null,
          f.epssPercentile ?? null,
          findingStatus,
        ],
      });
    }

    stmts.push({ sql: 'DELETE FROM scan_events WHERE scan_id = ?', args: [scanId] });
    for (const { event: ev, seq } of dedupedEvents.values()) {
      stmts.push({
        sql: `INSERT INTO scan_events (id, scan_id, seq, at, phase, status, message, url)
              VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        args: [
          ev.id,
          scanId,
          seq,
          ev.at,
          ev.phase,
          ev.status,
          redactText(ev.message),
          ev.url ? redactText(ev.url) : null,
        ],
      });
    }

    await tx.batch(stmts);
  }

  async cancelScan(owner: string, id: string): Promise<boolean> {
    const scan = await this.ownedScan(owner, id);
    if (!scan) return false;

    const tx = await this.db.transaction('write');
    try {
      if (['queued', 'running'].includes(scan.status) && scan.result) {
        const { findings: _f, events: _e, ...summary } = scan.result;
        for (const check of summary.checks ?? []) {
          if (check.execution?.state === 'planned') {
            check.execution.state = 'cancelled';
            check.execution.observed = check.execution.attempted
              ? 'أُلغي طلب جارٍ قبل استجابة مكتملة'
              : 'أُلغي قبل التنفيذ';
            check.evidence = 'أُلغي الفحص قبل حسم هذه الحالة؛ لا نجاح محتسب.';
            check.unavailableReason = 'collection_error';
          }
        }
        await tx.execute({
          sql: "UPDATE scans SET summary_json = ? WHERE id = ? AND owner_id = ? AND status IN ('queued', 'running')",
          args: [JSON.stringify(summary), id, owner],
        });
      }
      await tx.execute({
        sql: "UPDATE scans SET status = 'cancelled', stage = 'أُلغي الفحص', updated_at = ?, lease_until = 0 WHERE id = ? AND owner_id = ? AND status IN ('queued', 'running')",
        args: [Date.now(), id, owner],
      });
      await tx.commit();
      return true;
    } catch (error) {
      await tx.rollback();
      throw error;
    } finally {
      tx.close();
    }
  }

  async getScanStatus(owner: string, id: string): Promise<ScanStatusSummary | null> {
    const scanRes = await this.db.execute({
      sql: 'SELECT id, status, stage, updated_at, error FROM scans WHERE id = ? AND owner_id = ?',
      args: [id, owner],
    });
    const row = scanRes.rows[0];
    if (!row) return null;

    const eventsRes = await this.db.execute({
      sql: 'SELECT id, at, phase, status, message, url FROM scan_events WHERE scan_id = ? ORDER BY seq DESC, at DESC LIMIT 15',
      args: [id],
    });
    const events = eventsRes.rows.map(mapEventRow).reverse();

    return {
      id: rowStr(row, 'id'),
      status: rowStr(row, 'status') as Scan['status'],
      stage: rowStr(row, 'stage'),
      updated_at: rowNum(row, 'updated_at'),
      error: rowOptStr(row, 'error') ?? null,
      events,
    };
  }

  async suppressFinding(
    owner: string,
    scanId: string,
    findingId: string,
    reason = ''
  ): Promise<boolean> {
    const tx = await this.db.transaction('write');
    try {
      const findRes = await tx.execute({
        sql: 'SELECT project_id, fingerprint FROM scan_findings WHERE scan_id = ? AND id = ? AND owner_id = ?',
        args: [scanId, findingId, owner],
      });
      const row = findRes.rows[0];
      if (!row) {
        await tx.rollback();
        return false;
      }
      const projectId = rowStr(row, 'project_id');
      const fp = rowStr(row, 'fingerprint');

      await tx.execute({
        sql: "UPDATE scan_findings SET status = 'suppressed' WHERE scan_id = ? AND owner_id = ? AND (id = ? OR fingerprint = ?)",
        args: [scanId, owner, findingId, fp],
      });
      await tx.execute({
        sql: `INSERT INTO suppressions (id, project_id, owner_id, fingerprint, reason, created_at)
              VALUES (?, ?, ?, ?, ?, ?)
              ON CONFLICT(project_id, fingerprint) DO UPDATE SET
                reason = excluded.reason,
                created_at = excluded.created_at`,
        args: [randomUUID(), projectId, owner, fp, reason.trim().slice(0, 500), Date.now()],
      });
      await tx.commit();
      return true;
    } catch (error) {
      await tx.rollback();
      throw error;
    } finally {
      tx.close();
    }
  }

  async restoreFinding(owner: string, scanId: string, findingId: string): Promise<boolean> {
    const tx = await this.db.transaction('write');
    try {
      const findRes = await tx.execute({
        sql: 'SELECT project_id, fingerprint FROM scan_findings WHERE scan_id = ? AND id = ? AND owner_id = ?',
        args: [scanId, findingId, owner],
      });
      const row = findRes.rows[0];
      if (!row) {
        await tx.rollback();
        return false;
      }
      const projectId = rowStr(row, 'project_id');
      const fp = rowStr(row, 'fingerprint');

      await tx.execute({
        sql: "UPDATE scan_findings SET status = 'open' WHERE scan_id = ? AND owner_id = ? AND (id = ? OR fingerprint = ?)",
        args: [scanId, owner, findingId, fp],
      });
      await tx.execute({
        sql: 'DELETE FROM suppressions WHERE project_id = ? AND owner_id = ? AND fingerprint = ?',
        args: [projectId, owner, fp],
      });
      await tx.commit();
      return true;
    } catch (error) {
      await tx.rollback();
      throw error;
    } finally {
      tx.close();
    }
  }

  async listSuppressions(owner: string, projectId: string): Promise<SuppressionRecord[]> {
    if (!(await this.ownedProject(owner, projectId))) return [];
    const res = await this.db.execute({
      sql: 'SELECT id, project_id, owner_id, fingerprint, reason, created_at FROM suppressions WHERE owner_id = ? AND project_id = ? ORDER BY created_at DESC',
      args: [owner, projectId],
    });
    return res.rows.map((row) => ({
      id: rowStr(row, 'id'),
      project_id: rowStr(row, 'project_id'),
      owner_id: rowStr(row, 'owner_id'),
      fingerprint: rowStr(row, 'fingerprint'),
      reason: rowStr(row, 'reason'),
      created_at: rowNum(row, 'created_at'),
    }));
  }

  async acquireLock(name: string, holder: string, expires: number): Promise<boolean> {
    const res = await this.db.execute({
      sql: `INSERT INTO locks (name, holder, expires) VALUES (?, ?, ?)
            ON CONFLICT(name) DO UPDATE SET
              holder = excluded.holder,
              expires = excluded.expires
            WHERE locks.expires < ?`,
      args: [name, holder, expires, Date.now()],
    });
    return res.rowsAffected > 0;
  }

  async releaseLock(name: string, holder: string): Promise<void> {
    await this.db.execute({
      sql: 'DELETE FROM locks WHERE name = ? AND holder = ?',
      args: [name, holder],
    });
  }

  async renewLock(name: string, holder: string, expires: number): Promise<boolean> {
    const res = await this.db.execute({
      sql: 'UPDATE locks SET expires = ? WHERE name = ? AND holder = ?',
      args: [expires, name, holder],
    });
    return res.rowsAffected > 0;
  }

  async allow(key: string, max: number, ms: number): Promise<boolean> {
    const now = Date.now();
    const res = await this.db.execute({
      sql: `INSERT INTO limits (key, count, reset) VALUES (?, 1, ?)
            ON CONFLICT(key) DO UPDATE SET
              count = CASE WHEN limits.reset < ? THEN 1 ELSE limits.count + 1 END,
              reset = CASE WHEN limits.reset < ? THEN excluded.reset ELSE limits.reset END
            RETURNING count`,
      args: [key, now + ms, now, now],
    });
    const count = res.rows[0] ? rowNum(res.rows[0], 'count') : max + 1;
    return count <= max;
  }
}

let singletonPromise: Promise<Store> | undefined;

export function getStore(): Promise<Store> {
  if (!singletonPromise) {
    const tursoUrl = process.env.TURSO_DATABASE_URL?.trim();
    const dataDir = process.env.DATA_DIR?.trim();
    if ((process.env.VERCEL || process.env.NODE_ENV === 'production') && !tursoUrl && !dataDir) {
      return Promise.reject(
        new Error(
          'TURSO_DATABASE_URL or DATA_DIR must be configured in production or Vercel environments'
        )
      );
    }
    const url =
      tursoUrl || (dataDir ? resolve(dataDir, 'aegis.sqlite') : 'file:./data/aegis.sqlite');
    singletonPromise = Store.create(url).catch((error) => {
      singletonPromise = undefined;
      throw error;
    });
  }
  return singletonPromise;
}
