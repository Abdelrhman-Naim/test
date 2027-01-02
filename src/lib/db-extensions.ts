import { createHash, randomBytes, randomUUID } from 'node:crypto';
import type { Row } from '@libsql/client';
import type { Store } from './db';
import { scoreReport } from './scoring';
import type {
  ApiTokenInfo,
  ApiTokenScope,
  NotificationWebhookInfo,
  Scan,
  ScanScheduleInfo,
  SharedReportInfo,
} from './types';
import type { WebhookMinSeverity, WebhookProvider } from './webhooks';

const sha256 = (value: string) => createHash('sha256').update(value).digest('hex');

const s = (row: Row, key: string) => (row[key] === null || row[key] === undefined ? '' : String(row[key]));
const optS = (row: Row, key: string) =>
  row[key] === null || row[key] === undefined ? null : String(row[key]);
const n = (row: Row, key: string) => (row[key] === null || row[key] === undefined ? 0 : Number(row[key]));
const optN = (row: Row, key: string) =>
  row[key] === null || row[key] === undefined ? null : Number(row[key]);

/* -------------------------------------------------------------------------- */
/*                               Project Badges                               */
/* -------------------------------------------------------------------------- */

export async function getProjectBadge(store: Store, owner: string, projectId: string) {
  const res = await store.db.execute({
    sql: 'SELECT project_id, token, enabled, updated_at FROM project_badges WHERE owner_id = ? AND project_id = ?',
    args: [owner, projectId],
  });
  const row = res.rows[0];
  if (!row) return null;
  return {
    project_id: s(row, 'project_id'),
    token: s(row, 'token'),
    enabled: n(row, 'enabled') === 1,
    updated_at: n(row, 'updated_at'),
  };
}

export async function upsertProjectBadge(
  store: Store,
  owner: string,
  projectId: string,
  opts: { enabled: boolean; rotate?: boolean },
) {
  const existing = await getProjectBadge(store, owner, projectId);
  const token =
    !existing || opts.rotate ? randomBytes(18).toString('base64url') : existing.token;
  const now = Date.now();
  await store.db.execute({
    sql: `INSERT INTO project_badges (project_id, owner_id, token, enabled, updated_at)
          VALUES (?, ?, ?, ?, ?)
          ON CONFLICT(project_id) DO UPDATE SET
            token = excluded.token,
            enabled = excluded.enabled,
            updated_at = excluded.updated_at`,
    args: [projectId, owner, token, opts.enabled ? 1 : 0, now],
  });
  return { project_id: projectId, token, enabled: opts.enabled, updated_at: now };
}

export async function lookupBadgeScoreByToken(
  store: Store,
  token: string,
): Promise<{ found: true; score: number | null } | { found: false }> {
  const res = await store.db.execute({
    sql: `SELECT pb.owner_id, pb.project_id
          FROM project_badges pb
          WHERE pb.token = ? AND pb.enabled = 1`,
    args: [token],
  });
  const row = res.rows[0];
  if (!row) return { found: false };
  const ownerId = s(row, 'owner_id');
  const projectId = s(row, 'project_id');
  const scans = await store.scans(ownerId);
  const latest = scans
    .filter(
      (scan) =>
        scan.project_id === projectId &&
        scan.is_demo === 0 &&
        scan.result &&
        ['completed', 'partial'].includes(scan.status),
    )
    .sort((a, b) => b.created_at - a.created_at)[0];
  if (!latest?.result) return { found: true, score: null };
  return { found: true, score: scoreReport(latest.result, { excludeSuppressed: true }).overall.score };
}

/* -------------------------------------------------------------------------- */
/*                               Scan Schedules                               */
/* -------------------------------------------------------------------------- */

const DAY_MS = 86_400_000;

function mapSchedule(row: Row): ScanScheduleInfo {
  const rawKind = s(row, 'kind');
  return {
    id: s(row, 'id'),
    project_id: s(row, 'project_id'),
    kind: rawKind === 'combined' ? 'combined' : rawKind === 'repository' ? 'repository' : 'url',
    cadence: s(row, 'cadence') === 'weekly' ? 'weekly' : 'daily',
    enabled: n(row, 'enabled') === 1,
    next_run_at: n(row, 'next_run_at'),
    last_run_at: optN(row, 'last_run_at'),
    last_scan_id: optS(row, 'last_scan_id'),
    created_at: n(row, 'created_at'),
  };
}

export async function getProjectSchedule(
  store: Store,
  owner: string,
  projectId: string,
): Promise<ScanScheduleInfo | null> {
  const res = await store.db.execute({
    sql: 'SELECT * FROM scan_schedules WHERE owner_id = ? AND project_id = ?',
    args: [owner, projectId],
  });
  return res.rows[0] ? mapSchedule(res.rows[0]) : null;
}

export async function upsertProjectSchedule(
  store: Store,
  owner: string,
  projectId: string,
  input: { kind: 'url' | 'repository' | 'combined'; cadence: 'daily' | 'weekly'; enabled: boolean },
): Promise<ScanScheduleInfo> {
  const now = Date.now();
  const nextRun = now + (input.cadence === 'weekly' ? 7 * DAY_MS : DAY_MS);
  const id = randomUUID();
  await store.db.execute({
    sql: `INSERT INTO scan_schedules (id, owner_id, project_id, kind, cadence, enabled, next_run_at, created_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT(project_id) DO UPDATE SET
            kind = excluded.kind,
            cadence = excluded.cadence,
            enabled = excluded.enabled,
            next_run_at = excluded.next_run_at`,
    args: [id, owner, projectId, input.kind, input.cadence, input.enabled ? 1 : 0, nextRun, now],
  });
  return (await getProjectSchedule(store, owner, projectId))!;
}

export async function deleteProjectSchedule(store: Store, owner: string, projectId: string) {
  await store.db.execute({
    sql: 'DELETE FROM scan_schedules WHERE owner_id = ? AND project_id = ?',
    args: [owner, projectId],
  });
}

export async function listDueSchedules(
  store: Store,
  now = Date.now(),
  limit = 3,
): Promise<(ScanScheduleInfo & { owner_id: string })[]> {
  const res = await store.db.execute({
    sql: `SELECT * FROM scan_schedules WHERE enabled = 1 AND next_run_at <= ? ORDER BY next_run_at ASC LIMIT ?`,
    args: [now, limit],
  });
  return res.rows.map((row) => ({
    ...mapSchedule(row),
    owner_id: s(row, 'owner_id'),
  }));
}

export async function markScheduleExecuted(
  store: Store,
  id: string,
  cadence: 'daily' | 'weekly',
  scanId: string | null,
  now = Date.now(),
) {
  const nextRun = now + (cadence === 'weekly' ? 7 * DAY_MS : DAY_MS);
  await store.db.execute({
    sql: 'UPDATE scan_schedules SET last_run_at = ?, last_scan_id = ?, next_run_at = ? WHERE id = ?',
    args: [now, scanId, nextRun, id],
  });
}

/* -------------------------------------------------------------------------- */
/*                           Notification Webhooks                            */
/* -------------------------------------------------------------------------- */

function mapWebhook(row: Row): NotificationWebhookInfo {
  const provider = s(row, 'provider');
  const minSeverity = s(row, 'min_severity');
  return {
    id: s(row, 'id'),
    project_id: optS(row, 'project_id'),
    provider:
      provider === 'discord' || provider === 'slack' || provider === 'telegram'
        ? provider
        : 'generic',
    chat_id: optS(row, 'chat_id'),
    min_severity:
      minSeverity === 'critical' || minSeverity === 'medium' ? minSeverity : 'high',
    on_regression_only: n(row, 'on_regression_only') === 1,
    enabled: n(row, 'enabled') === 1,
    last_triggered_at: optN(row, 'last_triggered_at'),
    created_at: n(row, 'created_at'),
  };
}

export async function listWebhooks(
  store: Store,
  owner: string,
): Promise<NotificationWebhookInfo[]> {
  const res = await store.db.execute({
    sql: 'SELECT * FROM notification_webhooks WHERE owner_id = ? ORDER BY created_at DESC',
    args: [owner],
  });
  return res.rows.map(mapWebhook);
}

export async function createWebhook(
  store: Store,
  owner: string,
  input: {
    projectId?: string | null;
    provider: WebhookProvider;
    url: string;
    chatId?: string | null;
    minSeverity: WebhookMinSeverity;
    onRegressionOnly: boolean;
  },
): Promise<NotificationWebhookInfo> {
  const id = randomUUID();
  const now = Date.now();
  const encrypted = store.encryptSecret(input.url, `webhook:${owner}:${id}`);
  await store.db.execute({
    sql: `INSERT INTO notification_webhooks
          (id, owner_id, project_id, provider, url_encrypted, chat_id, min_severity, on_regression_only, enabled, created_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)`,
    args: [
      id,
      owner,
      input.projectId ?? null,
      input.provider,
      encrypted,
      input.chatId ?? null,
      input.minSeverity,
      input.onRegressionOnly ? 1 : 0,
      now,
    ],
  });
  return {
    id,
    project_id: input.projectId ?? null,
    provider: input.provider,
    chat_id: input.chatId ?? null,
    min_severity: input.minSeverity,
    on_regression_only: input.onRegressionOnly,
    enabled: true,
    last_triggered_at: null,
    created_at: now,
  };
}

export async function getWebhookWithUrl(
  store: Store,
  owner: string,
  id: string,
): Promise<(NotificationWebhookInfo & { url: string }) | null> {
  const res = await store.db.execute({
    sql: 'SELECT * FROM notification_webhooks WHERE owner_id = ? AND id = ?',
    args: [owner, id],
  });
  const row = res.rows[0];
  if (!row) return null;
  const url = store.decryptSecret(s(row, 'url_encrypted'), `webhook:${owner}:${id}`);
  return { ...mapWebhook(row), url };
}

export async function deleteWebhook(store: Store, owner: string, id: string): Promise<void> {
  await store.db.execute({
    sql: 'DELETE FROM notification_webhooks WHERE owner_id = ? AND id = ?',
    args: [owner, id],
  });
}

export async function touchWebhookTriggered(store: Store, id: string, now = Date.now()) {
  await store.db.execute({
    sql: 'UPDATE notification_webhooks SET last_triggered_at = ? WHERE id = ?',
    args: [now, id],
  });
}

/* -------------------------------------------------------------------------- */
/*                           Shareable Read-Only Links                        */
/* -------------------------------------------------------------------------- */

function mapShare(row: Row): SharedReportInfo {
  return {
    id: s(row, 'id'),
    scan_id: s(row, 'scan_id'),
    include_evidence: n(row, 'include_evidence') === 1,
    expires_at: n(row, 'expires_at'),
    revoked_at: optN(row, 'revoked_at'),
    created_at: n(row, 'created_at'),
  };
}

export async function createSharedReport(
  store: Store,
  owner: string,
  scanId: string,
  opts: { expiresInHours?: number; includeEvidence?: boolean } = {},
): Promise<{ token: string; share: SharedReportInfo }> {
  const id = randomUUID();
  const token = `shr_${randomBytes(24).toString('base64url')}`;
  const now = Date.now();
  const hours = Math.min(Math.max(opts.expiresInHours ?? 168, 1), 24 * 30);
  const expiresAt = now + hours * 3_600_000;
  const includeEvidence = Boolean(opts.includeEvidence);

  await store.db.execute({
    sql: `INSERT INTO shared_reports (id, owner_id, scan_id, token_hash, include_evidence, expires_at, created_at)
          VALUES (?, ?, ?, ?, ?, ?, ?)`,
    args: [id, owner, scanId, sha256(token), includeEvidence ? 1 : 0, expiresAt, now],
  });

  return {
    token,
    share: {
      id,
      scan_id: scanId,
      include_evidence: includeEvidence,
      expires_at: expiresAt,
      revoked_at: null,
      created_at: now,
    },
  };
}

export async function listSharedReports(
  store: Store,
  owner: string,
  scanId: string,
): Promise<SharedReportInfo[]> {
  const res = await store.db.execute({
    sql: 'SELECT * FROM shared_reports WHERE owner_id = ? AND scan_id = ? ORDER BY created_at DESC',
    args: [owner, scanId],
  });
  return res.rows.map(mapShare);
}

export async function revokeSharedReport(store: Store, owner: string, scanId: string, shareId?: string) {
  const now = Date.now();
  if (shareId) {
    await store.db.execute({
      sql: 'UPDATE shared_reports SET revoked_at = ? WHERE owner_id = ? AND scan_id = ? AND id = ?',
      args: [now, owner, scanId, shareId],
    });
    return;
  }
  await store.db.execute({
    sql: 'UPDATE shared_reports SET revoked_at = ? WHERE owner_id = ? AND scan_id = ? AND revoked_at IS NULL',
    args: [now, owner, scanId],
  });
}

export async function resolveSharedReportByToken(
  store: Store,
  token: string,
  now = Date.now(),
): Promise<{ scan: Scan; projectName: string; includeEvidence: boolean; expiresAt: number } | null> {
  const res = await store.db.execute({
    sql: `SELECT owner_id, scan_id, include_evidence, expires_at
          FROM shared_reports
          WHERE token_hash = ? AND revoked_at IS NULL AND expires_at > ?`,
    args: [sha256(token), now],
  });
  const row = res.rows[0];
  if (!row) return null;
  const ownerId = s(row, 'owner_id');
  const scanId = s(row, 'scan_id');
  const scan = await store.ownedScan(ownerId, scanId);
  if (!scan) return null;
  const project = await store.ownedProject(ownerId, scan.project_id);
  return {
    scan,
    projectName: project?.name ?? 'Project',
    includeEvidence: n(row, 'include_evidence') === 1,
    expiresAt: n(row, 'expires_at'),
  };
}

/* -------------------------------------------------------------------------- */
/*                             API / MCP Tokens                               */
/* -------------------------------------------------------------------------- */

function parseScopes(raw: string): ApiTokenScope[] {
  try {
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return ['read'];
    return parsed.filter((x): x is ApiTokenScope => x === 'read' || x === 'scan' || x === 'manage');
  } catch {
    return ['read'];
  }
}

function mapApiToken(row: Row): ApiTokenInfo {
  return {
    id: s(row, 'id'),
    name: s(row, 'name'),
    prefix: s(row, 'prefix'),
    scopes: parseScopes(s(row, 'scopes_json')),
    last_used_at: optN(row, 'last_used_at'),
    expires_at: optN(row, 'expires_at'),
    revoked_at: optN(row, 'revoked_at'),
    created_at: n(row, 'created_at'),
  };
}

export async function createApiToken(
  store: Store,
  owner: string,
  input: { name: string; scopes: ApiTokenScope[]; expiresInDays?: number | null },
): Promise<{ token: string; info: ApiTokenInfo }> {
  const id = randomUUID();
  const secret = `kst_${randomBytes(24).toString('hex')}`;
  const prefix = secret.slice(0, 10);
  const now = Date.now();
  const expiresAt =
    input.expiresInDays && input.expiresInDays > 0
      ? now + Math.min(input.expiresInDays, 365) * DAY_MS
      : null;
  const scopes: ApiTokenScope[] = input.scopes.length > 0 ? [...new Set(input.scopes)] : ['read'];

  await store.db.execute({
    sql: `INSERT INTO api_tokens (id, owner_id, name, token_hash, prefix, scopes_json, expires_at, created_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    args: [id, owner, input.name.trim().slice(0, 80), sha256(secret), prefix, JSON.stringify(scopes), expiresAt, now],
  });

  return {
    token: secret,
    info: {
      id,
      name: input.name.trim().slice(0, 80),
      prefix,
      scopes,
      last_used_at: null,
      expires_at: expiresAt,
      revoked_at: null,
      created_at: now,
    },
  };
}

export async function listApiTokens(store: Store, owner: string): Promise<ApiTokenInfo[]> {
  const res = await store.db.execute({
    sql: 'SELECT * FROM api_tokens WHERE owner_id = ? ORDER BY created_at DESC',
    args: [owner],
  });
  return res.rows.map(mapApiToken);
}

export async function revokeApiToken(store: Store, owner: string, id: string): Promise<void> {
  await store.db.execute({
    sql: 'UPDATE api_tokens SET revoked_at = ? WHERE owner_id = ? AND id = ?',
    args: [Date.now(), owner, id],
  });
}

export async function verifyApiToken(
  store: Store,
  bearerToken: string,
  now = Date.now(),
): Promise<{ id: string; ownerId: string; scopes: ApiTokenScope[] } | null> {
  if (!bearerToken.startsWith('kst_') || bearerToken.length < 20) return null;
  const res = await store.db.execute({
    sql: `SELECT id, owner_id, scopes_json, expires_at, revoked_at
          FROM api_tokens
          WHERE token_hash = ?`,
    args: [sha256(bearerToken)],
  });
  const row = res.rows[0];
  if (!row) return null;
  if (optN(row, 'revoked_at') !== null) return null;
  const expiresAt = optN(row, 'expires_at');
  if (expiresAt !== null && expiresAt <= now) return null;

  const id = s(row, 'id');
  const ownerId = s(row, 'owner_id');
  const scopes = parseScopes(s(row, 'scopes_json'));
  void store.db
    .execute({ sql: 'UPDATE api_tokens SET last_used_at = ? WHERE id = ?', args: [now, id] })
    .catch(() => {});
  return { id, ownerId, scopes };
}
