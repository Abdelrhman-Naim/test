# Serverless Security-Only Platform Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Refactor Aegis Audit into a serverless-ready, public multi-user security-only platform deployed on Vercel + Turso (`libSQL`) with free threat-intelligence APIs (`OSV.dev`, `FIRST EPSS`, `crt.sh`, optional `URLhaus`), CWE/OWASP-mapped fix prompts with free cloud AI (`Gemini` / `Groq`), and a clean bilingual (`en` default + `ar`) React UI.

**Architecture:** Replace local `node:sqlite`, the persistent `src/worker.ts` daemon, Playwright/Chromium, and Docker-based `services/scan-service` with an asynchronous `@libsql/client` `Store` (`scan_findings` + `suppressions` + `scan_events`, `schema_version = 2`), bounded serverless scan runners triggered via Next.js `after()` inside a `maxDuration = 300` route handler, and modular App Router endpoints. Keep all SSRF pinning, secret redaction, AST/SQL/RLS analyzers, and fail-closed `unavailable` semantics intact while restricting active HTTP/API probes strictly to verified same-origin or explicitly verified API origins.

**Tech Stack:** Next.js 16.4.5 (App Router, `after()`), React 19, TypeScript 5.9, Node.js 24 (`node:test`), `@libsql/client`, `zod`, `cheerio`, `ipaddr.js`, `lucide-react`.

**Spec:** [2026-12-21-serverless-security-platform-design.md](file:///C:/Users/Abood/Desktop/testing%20wepsite/docs/superpowers/specs/2026-12-21-serverless-security-platform-design.md)

## Global Constraints

- Application runs on Vercel Hobby / Fluid Compute (`maxDuration = 300`, stateless compute, no persistent local disk, no Docker daemon, no Playwright/Chromium).
- All outbound HTTP/API transports validate targets via `src/lib/network.ts` (`resolveAndValidate` / `safeFetchPage`) or use fixed `https:` endpoints with `redirect: 'error'`, timeouts of `4000-6000ms` (`15000ms` for AI providers), and bounded byte limits.
- Fail-closed semantics: timed-out, malformed, rate-limited (`429`), or unconfigured external API checks record `status: 'unavailable'` (`configuration_required` or `collection_error`), never `pass`.
- Secret redaction (`packages/findings/redact.ts`) runs before persisting any `evidence`, `scan_findings`, `scan_events`, or sending metadata to AI providers (`Gemini` / `Groq` / `Ollama`).
- `REPOSITORY_ENCRYPTION_KEY` (64 hex chars env var) is required in `NODE_ENV === 'production'` when encrypting GitHub PATs or API test credentials; `:memory:` tests use an ephemeral key.
- Configurable `MAX_PROJECTS_PER_USER` env var (default `10`).
- Bilingual UI: English (`en`, `dir="ltr"`) is the default; Arabic (`ar`, `dir="rtl"`) toggle is available globally.
- `npm test`, `npm run typecheck`, and `npm run build` must pass 100% on both Windows and Linux.

## Review Focus

- **Unverified third-party API origin probing (`runAutomaticApiHttp`)**: Scanning code/HTML that references `https://api.thirdparty.example.com` MUST record it as `observed_reference` only and NEVER send `HEAD`/`OPTIONS` probes unless it is same-origin with the verified project URL or an explicitly verified `apiConfig` origin.
- **Missing or invalid `REPOSITORY_ENCRYPTION_KEY` in production**: Calling `linkRepository` or `saveApiConfig` when `NODE_ENV === 'production'` and `REPOSITORY_ENCRYPTION_KEY` is missing or not 64 hex chars MUST throw and fail closed rather than creating disk files or using an ephemeral key.
- **Malformed/rate-limited external API responses (`OSV`, `EPSS`, `crt.sh`, `URLhaus`, `Gemini`, `Groq`)**: Receiving HTTP `429`, HTML error pages, non-object JSON, or timeouts MUST yield `unavailable` (or deterministic template fallback for AI) without throwing unhandled errors or corrupting scan completion.
- **Exposed sensitive paths containing live credentials (`/.env`, `/.git/HEAD`)**: A verified site returning `sk_live_...` or DB URIs on `/.env` MUST be detected as `fail` in `attack_surface` while redacting the actual secret value from persisted `evidence` and `scan_findings`.
- **Cross-account suppression & mid-flight cancellation races**: User A attempting to suppress/restore findings or cancel scans owned by User B MUST receive HTTP `404`; cancelling an active scan mid-flight MUST abort in-flight requests and prevent `finishScan` from overwriting `cancelled` with `completed`.

---

## File Structure

- **Decommission & Config:**
  - Modify: `package.json`, `.env.example`, `next.config.ts`, `tsconfig.json`
  - Delete: `services/scan-service/**`, `src/worker.ts`, `src/lib/browser.ts`, `src/lib/browser-routing.ts`, `src/lib/browser-selfcheck.ts`, `src/lib/deep-scan-service.ts`, `scripts/dev.mjs`, `scripts/start.mjs`, `scripts/restart-worker.ts`, `tests/browser.integration.ts`, `tests/deep-scan-service.test.ts`, `worker/browser-routing.test.ts`
  - Update for typecheck/test alignment: `benchmark/run.ts`, `tests/real-secret-boundary.test.ts`, `worker/secret-worker.test.ts`
- **Security Domain, Metadata & Checks:**
  - Modify: `src/lib/types.ts`, `src/lib/scoring.ts`, `src/lib/security.ts`, `src/lib/checks.ts`, `src/lib/audit.ts`, `src/lib/findings-adapter.ts`
  - Create: `src/lib/security-metadata.ts`, `src/lib/exposure.ts`
- **Cloud Database & Vault:**
  - Modify: `src/lib/db.ts`, `src/lib/repository/vault.ts`
- **Free Threat Intel & Dependencies:**
  - Modify: `src/lib/repository/dependencies.ts`, `src/lib/repository/osv.ts`, `src/lib/repository/engine-results.ts`, `src/lib/auto-api-http.ts`
  - Create: `src/lib/intel/epss.ts`, `src/lib/intel/crtsh.ts`, `src/lib/intel/urlhaus.ts`
- **Serverless Jobs, Prompts & AI:**
  - Modify: `src/lib/jobs.ts`, `src/lib/repository/job.ts`, `src/lib/prompts.ts`, `src/lib/ai.ts`, `src/lib/demo.ts`, `src/lib/api-tests.ts`, `src/lib/repository/runtime-security.ts`
- **Modular API Route Handlers:**
  - Delete: `src/app/api/[...path]/route.ts`
  - Create: `src/app/api/_shared.ts`, `src/app/api/health/route.ts`, `src/app/api/auth/login/route.ts`, `src/app/api/auth/register/route.ts`, `src/app/api/auth/logout/route.ts`, `src/app/api/state/route.ts`, `src/app/api/demo/route.ts`, `src/app/api/projects/route.ts`, `src/app/api/projects/[id]/route.ts`, `src/app/api/projects/[id]/verify/route.ts`, `src/app/api/projects/[id]/repository/route.ts`, `src/app/api/projects/[id]/api-tests/route.ts`, `src/app/api/projects/[id]/scan/route.ts`, `src/app/api/scans/[id]/route.ts`, `src/app/api/scans/[id]/status/route.ts`, `src/app/api/scans/[id]/cancel/route.ts`, `src/app/api/scans/[id]/export/route.ts`, `src/app/api/scans/[id]/prompt/route.ts`, `src/app/api/scans/[id]/findings/[findingId]/suppress/route.ts`, `src/app/api/scans/[id]/findings/[findingId]/prompt/route.ts`, `src/app/api/scans/[id]/findings/[findingId]/explain/route.ts`
- **Bilingual Clean Frontend:**
  - Create: `src/lib/i18n/types.ts`, `src/lib/i18n/en.ts`, `src/lib/i18n/ar.ts`, `src/lib/i18n/index.ts`, `src/components/auth/AuthScreen.tsx`, `src/components/layout/AppShell.tsx`, `src/components/projects/ProjectsView.tsx`, `src/components/projects/VerifyDomainModal.tsx`, `src/components/scans/NewScanModal.tsx`, `src/components/scans/ScanProgressView.tsx`, `src/components/security/SecurityDashboard.tsx`, `src/components/security/FindingDetailModal.tsx`
  - Modify: `src/app/layout.tsx`, `src/app/page.tsx`, `src/app/demo/page.tsx`, `src/app/workspace.css`, `src/components/workspace.tsx`, `src/lib/client-api.ts`, `src/components/modal.tsx`, `src/components/theme-toggle.tsx`, `src/components/repository-panel.tsx`, `src/components/api-test-panel.tsx`
  - Delete obsolete legacy widgets: `src/components/crawl-summary.tsx`, `src/components/deep-tool-status.tsx`, `src/components/score-dashboard.tsx`, `src/components/check-ledger.tsx`, `src/components/security-center.tsx`, `src/components/security-details.tsx`, `src/components/security-engines.tsx`, `src/components/repository-report.tsx`, `src/components/scan-activity.tsx`, `src/components/scan-outputs.tsx`

---

### Task 1: Decommission Non-Serverless Runtime & Update Dependencies

**Files:**
- Modify: `package.json`
- Modify: `.env.example`
- Modify: `next.config.ts`
- Delete: `services/scan-service/**`, `src/worker.ts`, `src/lib/browser.ts`, `src/lib/browser-routing.ts`, `src/lib/browser-selfcheck.ts`, `src/lib/deep-scan-service.ts`, `scripts/dev.mjs`, `scripts/start.mjs`, `scripts/restart-worker.ts`, `tests/browser.integration.ts`, `tests/deep-scan-service.test.ts`, `worker/browser-routing.test.ts`
- Modify: `benchmark/run.ts` (remove `services/scan-service` and `deep-scan-service` imports so TypeScript compiles cleanly)

**Interfaces:**
- Produces: Clean `package.json` with `@libsql/client` installed, `dev: "next dev"`, `start: "next start"`, and `test` targeting remaining test suites without Docker/Chromium dependencies.

- [ ] **Step 1: Update `package.json` dependencies and scripts**
  Remove `playwright`, `axe-core`, and legacy `scan-service`/`browser`/`worker`/`secrets` scripts; add `@libsql/client`. Set `dev` to `"next dev"` and `start` to `"next start"`. Run `npm install @libsql/client` to update `package-lock.json`.
- [ ] **Step 2: Delete decommissioned runtime, browser, and scan-service files**
  Remove `services/scan-service/`, `src/worker.ts`, `src/lib/browser.ts`, `src/lib/browser-routing.ts`, `src/lib/browser-selfcheck.ts`, `src/lib/deep-scan-service.ts`, `scripts/dev.mjs`, `scripts/start.mjs`, `scripts/restart-worker.ts`, `tests/browser.integration.ts`, `tests/deep-scan-service.test.ts`, and `worker/browser-routing.test.ts`. Update `benchmark/run.ts` and `tests/real-secret-boundary.test.ts` / `worker/secret-worker.test.ts` to drop removed `scan-service` imports.
- [ ] **Step 3: Update `.env.example` and `next.config.ts`**
  Add `TURSO_DATABASE_URL`, `TURSO_AUTH_TOKEN`, `REPOSITORY_ENCRYPTION_KEY`, `MAX_PROJECTS_PER_USER=10`, `GEMINI_API_KEY`, `GEMINI_MODEL=gemini-2.5-flash`, `GROQ_API_KEY`, `GROQ_MODEL=llama-3.3-70b-versatile`, `URLHAUS_AUTH_KEY` to `.env.example`; remove `SCAN_BROWSER`, `CHROMIUM_EXECUTABLE_PATH`, `DATA_DIR` notes for local disk-only deployment. Ensure `next.config.ts` keeps security headers and `serverExternalPackages: ['ipaddr.js', '@libsql/client']`.
- [ ] **Step 4: Verify clean compilation of remaining baseline**
  Run: `npm run typecheck` (ignoring modules slated for migration in Tasks 2–9 only if expected, or verifying zero references to deleted files remain).
  Expected: No broken imports to deleted `browser` or `scan-service` files.
- [ ] **Step 5: Commit**
  ```bash
  git add -A
  git commit -m "chore: remove Playwright, worker daemon, and scan-service for serverless architecture"
  ```

---

### Task 2: Security-Only Types, CWE/OWASP Metadata & Scoring

**Files:**
- Modify: `src/lib/types.ts`
- Create: `src/lib/security-metadata.ts`
- Modify: `src/lib/scoring.ts`
- Test: `tests/scoring.test.ts`

**Interfaces:**
- Consumes: `src/lib/types.ts`
- Produces:
  - `export type SecurityCategory = 'web_transport' | 'attack_surface' | 'secrets' | 'code_auth_db' | 'dependencies';`
  - `export type Category = SecurityCategory;` (alias preserved for internal compatibility)
  - `export interface RuleSecurityMeta { cweId: string; owaspCategory: string; attackVector: { en: string; ar: string }; }`
  - `export function getRuleSecurityMeta(rule: string): RuleSecurityMeta`
  - `export function scoreReport(result?: ScanResult | null): ScoreSummary` (scoring over the 5 `SecurityCategory` axes, `SCORE_VERSION = 'aegis-security-v1'`, supporting `status: 'open' | 'suppressed'` on `Finding`, plus optional `epssScore?: number`, `epssPercentile?: number`, `cweId?: string`, `owaspCategory?: string`, `attackVector?: string`, `subdomains?: SubdomainEntry[]`, `threatIntel?: ThreatIntelSummary`)

- [ ] **Step 1: Write failing tests in `tests/scoring.test.ts` and `tests/security-metadata.test.ts`**
  Assert:
  1. `categoryInfo.map(c => c.id)` strictly equals `['web_transport', 'attack_surface', 'secrets', 'code_auth_db', 'dependencies']`.
  2. `scoreReport` computes weighted pass/fail scores and coverage across the 5 security categories and ignores suppressed findings when requested, while `unavailable` lowers coverage without lowering score.
  3. `getRuleSecurityMeta('repo.sql-concat')` returns `cweId: 'CWE-89'`, `owaspCategory: 'A03:2021'`, and non-empty bilingual `attackVector.en` / `attackVector.ar`; unknown rules return safe `CWE-693` / `A05:2021` defaults without throwing.
- [ ] **Step 2: Run tests to verify failure**
  Run: `node --import tsx --test tests/scoring.test.ts tests/security-metadata.test.ts`
  Expected: FAIL with old 7-category list and missing `getRuleSecurityMeta`.
- [ ] **Step 3: Update `src/lib/types.ts`, create `src/lib/security-metadata.ts`, and update `src/lib/scoring.ts`**
  Remove `browser` / `seo` / `geo` / `ux` / `accessibility` / `performance` types from `types.ts`; add `cweId`, `owaspCategory`, `attackVector`, `epssScore`, `epssPercentile`, `status?: 'open' | 'suppressed'`, `fingerprint?: string`, `SubdomainEntry`, and `ThreatIntelSummary`. Implement `RULE_METADATA` mapping all security/exposure/repo/dependency rules in `src/lib/security-metadata.ts`. Update `src/lib/scoring.ts` to the 5 security axes and `SCORE_VERSION = 'aegis-security-v1'`.
- [ ] **Step 4: Run tests to verify pass**
  Run: `node --import tsx --test tests/scoring.test.ts tests/security-metadata.test.ts`
  Expected: PASS.
- [ ] **Step 5: Commit**
  ```bash
  git add src/lib/types.ts src/lib/security-metadata.ts src/lib/scoring.ts tests/scoring.test.ts tests/security-metadata.test.ts
  git commit -m "feat: switch to 5 security-only axes with CWE/OWASP metadata"
  ```

---

### Task 3: Security-Only Web Checks & Passive Sensitive-Path Exposure

**Files:**
- Modify: `src/lib/security.ts`
- Modify: `src/lib/checks.ts`
- Create: `src/lib/exposure.ts`
- Modify: `src/lib/audit.ts`
- Test: `tests/checks.test.ts`, `tests/security.test.ts`, `tests/exposure.test.ts`

**Interfaces:**
- Consumes: `src/lib/network.ts` (`safeFetchPage`, `redact`), `src/lib/security-metadata.ts`
- Produces:
  - `export function securityChecks(page: HttpPage): AuditCheck[]` (mapped to `web_transport` & `secrets`, adding `security.permissions-policy`)
  - `export function evaluateChecks(page: HttpPage): AuditCheck[]` (security-only: `technical.mixed` -> `web_transport`, `securityChecks`, no SEO/GEO/A11y/UX/Performance)
  - `export async function probeSensitivePaths(origin: string, options?: { transport?: typeof safeFetchPage; signal?: AbortSignal }): Promise<{ checks: AuditCheck[]; findings: Finding[] }>` (probes strictly same-origin `/.env` and `/.git/HEAD` with `maxResponseBytes: 16384`, detects real leaked markers like `DB_PASSWORD=` / `ref: refs/heads/`, and strictly redacts secret values before creating `Finding` / `AuditCheck`)

- [ ] **Step 1: Write failing tests in `tests/checks.test.ts`, `tests/security.test.ts`, and `tests/exposure.test.ts`**
  Assert:
  1. `evaluateChecks` emits zero `seo.*`, `geo.*`, `a11y.*`, `ux.*`, or `performance.*` checks.
  2. `securityChecks` includes `security.permissions-policy` and classifies headers/cookies/CSP/HSTS/CORS under `web_transport` and secret patterns under `secrets`.
  3. `probeSensitivePaths` flags `/.env` exposing `STRIPE_SECRET=sk_live_FAKEKEY999999999` as `fail` under `attack_surface` and ensures `sk_live_FAKEKEY999999999` does NOT appear anywhere in returned `checks` or `findings`.
  4. `probeSensitivePaths` treats HTTP `404`/`403` as `pass`, network/timeout errors as `unavailable`, and refuses non-origin paths.
- [ ] **Step 2: Run tests to verify failure**
  Run: `node --import tsx --test tests/checks.test.ts tests/security.test.ts tests/exposure.test.ts`
  Expected: FAIL.
- [ ] **Step 3: Implement updates in `src/lib/security.ts`, `src/lib/checks.ts`, `src/lib/audit.ts`, and `src/lib/exposure.ts`**
  Refactor `checks.ts` and `audit.ts` to drop non-security rules and enrich `Finding` objects with `cweId`, `owaspCategory`, `attackVector`, and deterministic `fingerprint`. Implement `probeSensitivePaths` in `src/lib/exposure.ts`.
- [ ] **Step 4: Run tests to verify pass**
  Run: `node --import tsx --test tests/checks.test.ts tests/security.test.ts tests/exposure.test.ts`
  Expected: PASS.
- [ ] **Step 5: Commit**
  ```bash
  git add src/lib/security.ts src/lib/checks.ts src/lib/audit.ts src/lib/exposure.ts tests/checks.test.ts tests/security.test.ts tests/exposure.test.ts
  git commit -m "feat: strip non-security checks and add redacted sensitive-path exposure probes"
  ```

---

### Task 4: Cloud Database (`@libsql/client` Turso Store) & Env-Only Vault

**Files:**
- Modify: `src/lib/repository/vault.ts`
- Modify: `src/lib/db.ts`
- Test: `tests/store.test.ts`, `tests/repository-store.test.ts`

**Interfaces:**
- Consumes: `@libsql/client`, `src/lib/repository/vault.ts`
- Produces:
  - `export function resolveEncryptionKey(isInMemory: boolean): Buffer` (reads 64-hex `REPOSITORY_ENCRYPTION_KEY`; fails closed in `NODE_ENV === 'production'` if missing/invalid; uses ephemeral key in `:memory:` tests; dev fallback only when `NODE_ENV !== 'production'` and non-memory)
  - `export class Store`: factory `static async create(url?: string): Promise<Store>` (initializes tables automatically) and async methods (`createUser`, `userByEmail`, `createSession`, `sessionUser`, `deleteSession`, `projects`, `createProject`, `ownedProject`, `verifyProject`, `deleteProject`, `scans`, `ownedScan`, `queueScan`, `startScan`, `isRunning`, `progress`, `finishScan`, `cancelScan`, `getScanStatus`, `suppressFinding`, `restoreFinding`, `listSuppressions`, `linkRepository`, `repository`, `repositories`, `repositoryCredential`, `unlinkRepository`, `saveApiConfig`, `apiConfig`, `apiConfigSecret`, `verifyApiConfig`, `deleteApiConfig`, `allow`, `acquireLock`, `releaseLock`, `close`)
  - `export async function getStore(): Promise<Store>` (singleton using `TURSO_DATABASE_URL` + `TURSO_AUTH_TOKEN`, or `file:./data/aegis.sqlite` locally)

- [ ] **Step 1: Write failing tests in `tests/store.test.ts` and `tests/repository-store.test.ts`**
  Assert:
  1. `Store` initializes schema (`schema_version = 2`, normalized `scan_findings`, `suppressions`, `scan_events`) on `:memory:` via `@libsql/client`.
  2. `createProject` respects `MAX_PROJECTS_PER_USER` env var (default 10) and enforces cross-account ownership (`ownedProject` returns `null` for another user).
  3. `suppressFinding(owner, scanId, findingId, reason)` marks finding `'suppressed'` and inserts into `suppressions` so subsequent scans on the same project with the same `fingerprint` automatically mark matching findings `'suppressed'`; cross-account calls return `false`/throw 404.
  4. `cancelScan` prevents `finishScan` from overwriting `'cancelled'` with `'completed'`.
  5. `resolveEncryptionKey(false)` throws in `NODE_ENV === 'production'` when `REPOSITORY_ENCRYPTION_KEY` is missing or malformed; `repository-store.test.ts` uses `:memory:` or clean Windows-safe temp paths with zero `EPERM` cleanup errors.
- [ ] **Step 2: Run tests to verify failure**
  Run: `node --import tsx --test tests/store.test.ts tests/repository-store.test.ts`
  Expected: FAIL (`node:sqlite` sync API vs async `@libsql/client` + missing `suppressFinding`).
- [ ] **Step 3: Implement `vault.ts` env-only key resolution and async `Store` in `src/lib/db.ts`**
  Implement `Store` with `@libsql/client` (`createClient`), parameterized queries (`?`), normalized tables (`scans`, `scan_findings`, `suppressions`, `scan_events`), and atomic conditional `UPDATE scans ... WHERE status IN ('queued','running')` to protect cancellation races.
- [ ] **Step 4: Run tests to verify pass**
  Run: `node --import tsx --test tests/store.test.ts tests/repository-store.test.ts`
  Expected: PASS (100% pass on Windows without `EPERM`).
- [ ] **Step 5: Commit**
  ```bash
  git add src/lib/db.ts src/lib/repository/vault.ts tests/store.test.ts tests/repository-store.test.ts
  git commit -m "feat: migrate Store to async Turso/libSQL with normalized findings and suppressions"
  ```

---

### Task 5: Multi-Ecosystem OSV + FIRST EPSS Enrichment

**Files:**
- Modify: `src/lib/repository/dependencies.ts`
- Modify: `src/lib/repository/osv.ts`
- Create: `src/lib/intel/epss.ts`
- Modify: `src/lib/repository/engine-results.ts`
- Test: `tests/osv.test.ts`, `tests/epss.test.ts`

**Interfaces:**
- Consumes: `src/lib/network.ts` (`safeFetchPage`)
- Produces:
  - `InstalledPackage`: adds `ecosystem: 'npm' | 'PyPI' | 'Go'`
  - `export function isSupportedManifest(file: string): boolean` and `export function parseManifest(file: string, body: string): { packages: InstalledPackage[]; incomplete: boolean }` (supports `package-lock.json` v1/2/3, `npm-shrinkwrap.json`, exact `==` lines in `requirements.txt`, `poetry.lock`, and pinned `require` entries in `go.mod`)
  - `export async function fetchEpssScores(cves: string[], transport?: EpssTransport, signal?: AbortSignal): Promise<{ status: 'completed' | 'partial' | 'unavailable'; scores: Map<string, { epss: number; percentile: number }> }>` (calls `https://api.first.org/data/v1/epss?cve=...`)
  - `Advisory`: adds `ecosystem`, `epssScore?: number`, `epssPercentile?: number`

- [ ] **Step 1: Write failing tests in `tests/osv.test.ts` and `tests/epss.test.ts`**
  Assert:
  1. `parseManifest('requirements.txt', 'django==4.2.1\nrequests>=2.0\n')` extracts `django@4.2.1` (`ecosystem: 'PyPI'`) and marks `incomplete: true` for unpinned `requests>=2.0`.
  2. `parseManifest('go.mod', 'require (\n\tgolang.org/x/crypto v0.17.0\n)')` extracts `golang.org/x/crypto@v0.17.0` (`ecosystem: 'Go'`).
  3. `fetchEpssScores(['CVE-2023-1234'])` parses `{ data: [{ cve: 'CVE-2023-1234', epss: '0.8421', percentile: '0.9912' }] }` and maps scores onto matching `Advisory` entries in `auditDependencies` / `dependencyResults`.
  4. `fetchEpssScores` on HTTP 429, HTML body, or timeout returns `{ status: 'unavailable', scores: new Map() }` without failing the OSV dependency audit.
- [ ] **Step 2: Run tests to verify failure**
  Run: `node --import tsx --test tests/osv.test.ts tests/epss.test.ts`
  Expected: FAIL.
- [ ] **Step 3: Implement multi-ecosystem parsing, OSV ecosystem mapping, `src/lib/intel/epss.ts`, and `engine-results.ts` updates**
  Update `dependencies.ts`, `osv.ts` (send `ecosystem: p.ecosystem` per package), create `epss.ts`, and attach `epssScore`/`epssPercentile` to generated findings under category `'dependencies'`.
- [ ] **Step 4: Run tests to verify pass**
  Run: `node --import tsx --test tests/osv.test.ts tests/epss.test.ts`
  Expected: PASS.
- [ ] **Step 5: Commit**
  ```bash
  git add src/lib/repository/dependencies.ts src/lib/repository/osv.ts src/lib/intel/epss.ts src/lib/repository/engine-results.ts tests/osv.test.ts tests/epss.test.ts
  git commit -m "feat: expand OSV to PyPI/Go and enrich CVEs with FIRST EPSS scores"
  ```

---

### Task 6: Free Threat Intel (`crt.sh` & `URLhaus`) + Closed Third-Party API Probe Guard

**Files:**
- Create: `src/lib/intel/crtsh.ts`
- Create: `src/lib/intel/urlhaus.ts`
- Modify: `src/lib/auto-api-http.ts`
- Test: `tests/threat-intel.test.ts`, `tests/auto-api-http.test.ts`

**Interfaces:**
- Consumes: `src/lib/network.ts` (`safeFetchPage`, `validateTarget`, `redact`)
- Produces:
  - `export async function discoverSubdomainsCrtSh(verifiedProjectUrl: string, options?: { transport?: TextTransport; signal?: AbortSignal }): Promise<{ status: 'completed' | 'unavailable'; subdomains: SubdomainEntry[]; check: AuditCheck }>` (queries `https://crt.sh/?q=%.<hostname>&output=json` passively; deduplicates & caps at 100 entries)
  - `export async function checkHostsUrlhaus(hosts: string[], options?: { authKey?: string; transport?: JsonTransport; signal?: AbortSignal }): Promise<{ status: 'completed' | 'unavailable' | 'not_configured'; matches: ThreatMatch[]; checks: AuditCheck[]; findings: Finding[] }>` (requires `URLHAUS_AUTH_KEY` via `Auth-Key` header; returns `not_configured` if absent; flags malicious hosts under `attack_surface`)
  - `runAutomaticApiHttp(services, options & { allowedOrigins: Set<string> })`: skips any service origin not in `allowedOrigins`, incrementing `summary.excluded` and recording passive `observed_reference` only.

- [ ] **Step 1: Write failing tests in `tests/threat-intel.test.ts` and `tests/auto-api-http.test.ts`**
  Assert:
  1. `runAutomaticApiHttp` with `allowedOrigins = new Set(['https://app.example.com'])` refuses to send `HEAD`/`OPTIONS` to `https://api.thirdparty.example.com` (0 transport calls to third-party), while still probing `https://app.example.com` or an explicitly verified `apiConfig` origin.
  2. `discoverSubdomainsCrtSh('https://app.example.com')` parses deduplicated `name_value` hostnames cleanly without probing them; returns `unavailable` on 429/timeout/invalid JSON.
  3. `checkHostsUrlhaus(['evil.example.net'])` returns `not_configured` when `authKey` is empty; when `authKey` is provided and API reports `query_status: 'ok'` with `urls_count > 0`, emits a `high` `attack_surface` finding.
- [ ] **Step 2: Run tests to verify failure**
  Run: `node --import tsx --test tests/threat-intel.test.ts tests/auto-api-http.test.ts`
  Expected: FAIL.
- [ ] **Step 3: Implement `crtsh.ts`, `urlhaus.ts`, and `allowedOrigins` enforcement in `src/lib/auto-api-http.ts`**
  Implement bounded fetches with `redirect: 'error'` and `AbortSignal.timeout(5000)`. Enforce `allowedOrigins` in `auto-api-http.ts`.
- [ ] **Step 4: Run tests to verify pass**
  Run: `node --import tsx --test tests/threat-intel.test.ts tests/auto-api-http.test.ts`
  Expected: PASS.
- [ ] **Step 5: Commit**
  ```bash
  git add src/lib/intel/crtsh.ts src/lib/intel/urlhaus.ts src/lib/auto-api-http.ts tests/threat-intel.test.ts tests/auto-api-http.test.ts
  git commit -m "feat: add crt.sh and URLhaus intel and enforce verified-origin API probing"
  ```

---

### Task 7: Serverless Scan Runners & Async Caller Updates

**Files:**
- Modify: `src/lib/jobs.ts`
- Modify: `src/lib/repository/job.ts`
- Modify: `src/lib/api-tests.ts`
- Modify: `src/lib/repository/runtime-security.ts`
- Modify: `src/lib/findings-adapter.ts`
- Modify: `src/lib/demo.ts`
- Test: `tests/repository-job.test.ts`, `tests/security-engine-job.test.ts`, `tests/auto-api-http.test.ts`, `tests/findings-adapter.test.ts`

**Interfaces:**
- Consumes: `Store` (async), `probeSensitivePaths`, `discoverSubdomainsCrtSh`, `checkHostsUrlhaus`, `fetchEpssScores`, `runAutomaticApiHttp` (with `allowedOrigins`)
- Produces:
  - `export async function runJob(store: Store, job: Scan, fetchPage?: FetchPage, delay?: number, options?: JobOptions): Promise<void>` (awaits `store.*` calls, runs `probeSensitivePaths`, `discoverSubdomainsCrtSh`, `checkHostsUrlhaus`, bounded default `maxPages = 25`, `budgetMs = 90000`, skips Chromium/deep-scan-service)
  - `export async function runRepositoryJob(store: Store, job: Scan, options?: RepoJobOptions): Promise<void>` (awaits `store.*` calls, passes `allowedOrigins` to `runAutomaticApiHttp`, runs `fetchEpssScores` on OSV CVEs, bounded default `maxFiles = 400`, `budgetMs = 120000`)
  - Updated `demoReport()` & `demoRepositoryReport()` reflecting the 5 security-only axes, CWE/OWASP fields, EPSS scores, and subdomains.

- [ ] **Step 1: Write/update tests in `tests/repository-job.test.ts`, `tests/security-engine-job.test.ts`, and `tests/findings-adapter.test.ts`**
  Update `Store` instantiation to `await Store.create(':memory:')`, verify `runJob` executes exposure + `crt.sh` + `URLhaus` checks and respects cancellation, and verify `runRepositoryJob` passes `allowedOrigins` and attaches EPSS scores without calling `scan-service`.
- [ ] **Step 2: Run tests to verify failure**
  Run: `node --import tsx --test tests/repository-job.test.ts tests/security-engine-job.test.ts tests/findings-adapter.test.ts`
  Expected: FAIL due to async `Store` and new pipeline wiring.
- [ ] **Step 3: Update `jobs.ts`, `repository/job.ts`, `api-tests.ts`, `runtime-security.ts`, `findings-adapter.ts`, and `demo.ts`**
  Wire `await` on all `Store` calls, plug in Tasks 3/5/6 engines, update `normalizeLegacyResult` (removing `deepTools` scan-service branch and preserving `secretTools` bundle/`NEXT_PUBLIC` sources), and refresh demo fixtures.
- [ ] **Step 4: Run tests to verify pass**
  Run: `node --import tsx --test tests/repository-job.test.ts tests/security-engine-job.test.ts tests/findings-adapter.test.ts`
  Expected: PASS.
- [ ] **Step 5: Commit**
  ```bash
  git add src/lib/jobs.ts src/lib/repository/job.ts src/lib/api-tests.ts src/lib/repository/runtime-security.ts src/lib/findings-adapter.ts src/lib/demo.ts tests/repository-job.test.ts tests/security-engine-job.test.ts tests/findings-adapter.test.ts
  git commit -m "feat: adapt URL and repository scan runners for serverless security execution"
  ```

---

### Task 8: CWE/OWASP Remediation Prompts & Free Cloud AI Chain

**Files:**
- Modify: `src/lib/prompts.ts`
- Modify: `src/lib/ai.ts`
- Test: `tests/ai.test.ts`

**Interfaces:**
- Consumes: `src/lib/security-metadata.ts`, `src/lib/redaction.ts`, `Store` (rate limits only, no disk lock needed on serverless)
- Produces:
  - `export function remediationPrompt(f: Finding, lang?: 'en' | 'ar'): string`
  - `export function scanRemediationPrompt(scan: Scan, findingIds?: string[], lang?: 'en' | 'ar'): string`
  - `export function markdownReport(scan: Scan, lang?: 'en' | 'ar'): string`
  - `export async function enrichFinding(f: Finding, lang?: 'en' | 'ar', fetchFn?: typeof fetch): Promise<{ analysis: string; customPrompt: string; provider: 'gemini' | 'groq' | 'ollama' | 'template-fallback'; verified: false }>`

- [ ] **Step 1: Write failing tests in `tests/ai.test.ts`**
  Assert:
  1. `remediationPrompt(finding, 'en')` and `remediationPrompt(finding, 'ar')` include `CWE`, `OWASP`, `attackVector`, redacted `evidence`, and verification checks.
  2. `enrichFinding` selects `Gemini` when `GEMINI_API_KEY` is set, `Groq` when only `GROQ_API_KEY` is set, and `Ollama` when configured; verifies redacted-only payload (no raw `sk_live_...` secrets sent in HTTP request body).
  3. On HTTP `429` or timeout or missing API key, `enrichFinding` returns `provider: 'template-fallback'` with deterministic `customPrompt = remediationPrompt(f, lang)` instead of throwing a 500 error.
- [ ] **Step 2: Run test to verify failure**
  Run: `node --import tsx --test tests/ai.test.ts`
  Expected: FAIL.
- [ ] **Step 3: Implement bilingual `prompts.ts` and multi-provider `ai.ts`**
  Implement `Gemini` (`generativelanguage.googleapis.com`), `Groq` (`api.groq.com/openai/v1/chat/completions`), and `Ollama` adapters with `15000ms` timeout, `32768` byte cap, `redirect: 'error'`, and automatic fallback to `template-fallback`.
- [ ] **Step 4: Run test to verify pass**
  Run: `node --import tsx --test tests/ai.test.ts`
  Expected: PASS.
- [ ] **Step 5: Commit**
  ```bash
  git add src/lib/prompts.ts src/lib/ai.ts tests/ai.test.ts
  git commit -m "feat: add bilingual CWE/OWASP prompts and Gemini/Groq free AI provider chain"
  ```

---

### Task 9: Modular App Router API Routes & Fluid Compute `after()` Execution

**Files:**
- Delete: `src/app/api/[...path]/route.ts`
- Create: `src/app/api/_shared.ts` and the modular route files under `src/app/api/` (`health`, `auth/*`, `state`, `demo`, `projects/**`, `scans/**`)
- Test: `tests/api.test.ts`, `tests/api-access.test.ts`

**Interfaces:**
- Consumes: `getStore`, `runJob`, `runRepositoryJob`, `enrichFinding`, `remediationPrompt`, `scanRemediationPrompt`, `markdownReport`, `after` from `next/server`
- Produces:
  - `POST /api/projects/[id]/scan` (`export const maxDuration = 300;`): validates `authorized === true`, queues scan, schedules `after(async () => ...)` executing `runJob` or `runRepositoryJob`, returns HTTP `202` with `{ scan }`.
  - `GET /api/scans/[id]/status`: lightweight status + latest 15 events.
  - `POST /api/scans/[id]/findings/[findingId]/suppress` & `DELETE`: suppresses/restores finding by `owner`.
  - `POST /api/scans/[id]/findings/[findingId]/explain`: accepts optional `{ lang: 'en' | 'ar' }`, calls `enrichFinding`.

- [ ] **Step 1: Update and expand `tests/api.test.ts` and `tests/api-access.test.ts`**
  Assert:
  1. CSRF `Origin` guard rejects cross-origin `POST`/`DELETE` requests (`403`).
  2. Auth routes (`register`, `login`, `logout`) issue `HttpOnly`, `SameSite=Lax` cookies and rate-limit brute force (`429`).
  3. Cross-account isolation: User B gets `404` on User A's project, scan status, suppress, export, and prompt endpoints.
  4. `POST /api/scans/:id/findings/:fid/suppress` marks finding suppressed and `DELETE` restores it.
  5. `GET /api/scans/:id/status` returns lightweight `{ id, status, stage, updated_at, events }` without full findings payload.
- [ ] **Step 2: Run tests to verify failure**
  Run: `node --import tsx --test tests/api.test.ts tests/api-access.test.ts`
  Expected: FAIL (new route handlers do not exist yet).
- [ ] **Step 3: Create `src/app/api/_shared.ts` and all modular route handlers; delete `[...path]/route.ts`**
  Ensure every mutating route awaits `validateOrigin(req)`, checks `requireUser(req, store)`, enforces rate limits, catches `HttpError` / `ZodError` cleanly with redacted error messages, and keeps `export const runtime = 'nodejs'; export const dynamic = 'force-dynamic';`.
- [ ] **Step 4: Run tests to verify pass**
  Run: `node --import tsx --test tests/api.test.ts tests/api-access.test.ts`
  Expected: PASS.
- [ ] **Step 5: Commit**
  ```bash
  git add src/app/api tests/api.test.ts tests/api-access.test.ts
  git commit -m "feat: split monolithic API catch-all into modular serverless route handlers"
  ```

---

### Task 10: Bilingual (`EN` Default + `AR`) Clean UI Refactor & End-to-End Verification

**Files:**
- Create: `src/lib/i18n/types.ts`, `src/lib/i18n/en.ts`, `src/lib/i18n/ar.ts`, `src/lib/i18n/index.ts`
- Create: `src/components/auth/AuthScreen.tsx`, `src/components/layout/AppShell.tsx`, `src/components/projects/ProjectsView.tsx`, `src/components/projects/VerifyDomainModal.tsx`, `src/components/scans/NewScanModal.tsx`, `src/components/scans/ScanProgressView.tsx`, `src/components/security/SecurityDashboard.tsx`, `src/components/security/FindingDetailModal.tsx`
- Modify: `src/components/workspace.tsx` (thin state coordinator using lightweight `/api/scans/:id/status` polling), `src/app/layout.tsx` (default `lang="en" dir="ltr"` + pre-hydration theme/lang script), `src/app/page.tsx`, `src/app/demo/page.tsx`, `src/app/workspace.css` (unpacked, clean CSS fixing `var(--border)` -> `var(--line)`), `src/lib/client-api.ts`, `src/components/modal.tsx`, `src/components/theme-toggle.tsx`, `src/components/repository-panel.tsx`, `src/components/api-test-panel.tsx`
- Delete obsolete legacy widgets: `src/components/crawl-summary.tsx`, `src/components/deep-tool-status.tsx`, `src/components/score-dashboard.tsx`, `src/components/check-ledger.tsx`, `src/components/security-center.tsx`, `src/components/security-details.tsx`, `src/components/security-engines.tsx`, `src/components/repository-report.tsx`, `src/components/scan-activity.tsx`, `src/components/scan-outputs.tsx`
- Modify: existing UI/interface tests (`tests/interface.test.ts`, `tests/client-api.test.ts`)

**Interfaces:**
- Consumes: `src/lib/types.ts`, `src/lib/client-api.ts`, modular `/api/*` endpoints
- Produces:
  - `export function useI18n(): { lang: 'en' | 'ar'; dir: 'ltr' | 'rtl'; t: Dictionary; setLang: (l: 'en' | 'ar') => void }`
  - `Workspace` preserving `{ preview?: boolean; initial?: State | null }` props for `src/app/page.tsx` and `src/app/demo/page.tsx`.

- [ ] **Step 1: Write failing tests in `tests/i18n.test.ts` and update `tests/interface.test.ts` / `tests/client-api.test.ts`**
  Assert:
  1. `en` and `ar` dictionaries have identical key sets (`Object.keys(en)` deep-matches `Object.keys(ar)` with no empty strings).
  2. `src/app/layout.tsx` defaults to `lang="en"` and `dir="ltr"`.
  3. Demo page renders clean security-only data without `SEO`/`GEO`/`UX` axes.
  4. `workspace.css` contains zero references to undefined `var(--border)`.
- [ ] **Step 2: Run tests to verify failure**
  Run: `node --import tsx --test tests/i18n.test.ts tests/interface.test.ts tests/client-api.test.ts`
  Expected: FAIL.
- [ ] **Step 3: Implement `src/lib/i18n/*`, refactor UI components, update `layout.tsx`/`demo/page.tsx`/`workspace.css`**
  Follow the 6-zone clean component structure (`Imports`, `Config/Constants`, `Types`, `Helpers/Hooks`, `Sub-components`, `Main Component`) with no nested ternaries or 100-line JSX blocks. Implement lightweight `/api/scans/:id/status` polling only when an active scan is `queued`/`running`, finding suppression toggle (`Suppress` / `Restore`), EPSS + `crt.sh` + `URLhaus` views, and CWE/OWASP + Fix Prompt + AI Explain modal.
- [ ] **Step 4: Run full project verification gates**
  Run:
  - `npm test` (Expected: 100% pass, 0 failures on Windows and Linux)
  - `npm run typecheck` (Expected: exit 0)
  - `npm run build` (Expected: Next.js production build succeeds with 0 errors)
- [ ] **Step 5: Commit**
  ```bash
  git add src tests
  git commit -m "feat: implement bilingual clean security UI and finalize serverless verification"
  ```
