# Kestrel — Brand Redesign, Design System, Security Features & MCP Roadmap Spec

**Date:** 2026-12-27  
**Status:** Draft awaiting user review  
**Scope Classification:** Architectural (4 sequenced, independently shippable phases)

---

## 1. Shared Understanding & Decisions Locked

This spec captures the approved direction for transforming **Aegis Audit** into **Kestrel** — a bilingual, security-only serverless application security workspace running on Vercel + Turso.

### Confirmed Decisions
- **Brand & Aesthetic Direction:** **Kestrel** — *Precision Security Bench / Swiss Industrial* (DFII: **13/15**).
- **Default Theme:** Follow the user's operating system preference (`prefers-color-scheme`), with persistent manual Light/Dark toggle.
- **Rename Scope:** User-facing branding, metadata, logos, favicon, i18n copy, and downloaded export filenames only. Internal compatibility identifiers remain unchanged:
  - Session cookie: `aegis_session`
  - Storage keys: `aegis-theme`, `aegis-lang`
  - Domain verification DNS/file records: `_aegis-audit.<host>`, `aegis-audit=<token>`, `/.well-known/aegis-audit.txt`
  - API test marker prefix: `aegis-test-*`
  - Package name (`aegis-audit-beta`), Turso table names, and engine version (`0.12.0`)
- **Delivery Sequence:** Phase 1 (Kestrel Brand + Design System + Full UI Redesign) **first**, followed sequentially by Phase 2 (Tier 1 Quick Wins), Phase 3 (Tier 2 Power Features), and Phase 4 (Stateless MCP Server for AI Agents).

### Preserved Invariants
- Security-only 5-axis scoring model (`web_transport`, `attack_surface`, `secrets`, `code_auth_db`, `dependencies`); detection rules and `SCORE_VERSION` stay unchanged.
- Bilingual parity: English (`en`, LTR default in `layout.tsx`) and Arabic (`ar`, RTL toggle), validated by `tests/i18n.test.ts`.
- Strict account isolation, SSRF guards, AES-256-GCM vault (`src/lib/repository/vault.ts`), fail-closed `getStore()`, and secret redaction across all API/AI/MCP/shared outputs.
- `workspace.css` must contain zero `var(--border)` references; `auth.css` must use logical `inset-inline-end: 16px` (`tests/interface.test.ts`).
- `AGENTS.md` `next dev` block stays untouched.
- Additive Turso migrations only (`CREATE TABLE IF NOT EXISTS` / guarded `ALTER TABLE`) so live production data is preserved.

---

## 2. Phase 1 — Kestrel Brand, Design System & Full UI Redesign

### 2.1 Identity & Logo
- **Wordmark:** `KESTREL` (lowercase geometric option `kestrel` in sidebar/header; Arabic transliteration **كيستريل** only in prose where helpful, keeping `Kestrel` crisp in headers).
- **SVG Mark (`src/components/shared/KestrelMark.tsx`):**
  - Clean monoline geometric **reticle-chevron** inside an open-corner square frame (`viewBox="0 0 32 32"`, `strokeWidth="1.75"`, `currentColor` + amber focal dot).
  - Scales cleanly at `16px` (favicon), `24px` (topbar/sidebar), and `48px` (auth showcase / empty states).
- **Favicon & Metadata:**
  - Add `src/app/icon.svg` matching `KestrelMark`.
  - Update `src/app/layout.tsx` metadata title/description to **Kestrel — Application Security Bench** (keeping `lang="en" dir="ltr"` and existing `aegis-theme` / `aegis-lang` pre-hydration script).
  - Update exported filenames: `kestrel-<id>.json`, `kestrel-<id>.sarif.json`, `kestrel-fix-prompt-<id>.md`, `kestrel-report-<id>.md`, `kestrel-check-ledger.json`, `kestrel-demo-report.md`, and SARIF `tool.driver.name = "Kestrel"` (keeping `aegis_session`, `aegis-theme`, `aegis-lang`, and domain verification records unchanged).

### 2.2 Design System Tokens (`DESIGN.md` + `src/app/tokens.css`)
Create a single authoritative `DESIGN.md` and extract CSS custom properties into `src/app/tokens.css` (imported first by `globals.css`):

| Token | Light (`:root`, `[data-theme="light"]`) | Dark (`[data-theme="dark"]`) | Purpose |
|---|---|---|---|
| `--bg` | `#F5F4F0` | `#0C0E10` | Warm architectural paper / obsidian bench |
| `--surface` | `#FFFFFF` | `#121519` | Primary panels, cards, modals |
| `--surface-2` | `#ECEAE4` | `#181C22` | Secondary inset rows, code wells |
| `--line` | `#DDD9CF` | `#232A33` | Hairline structural dividers |
| `--line-strong` | `#C6C0B3` | `#323C48` | Active borders, reticle ticks |
| `--ink` | `#14171A` | `#EDEFF2` | Primary text |
| `--muted` | `#5C636A` | `#8E98A4` | Secondary labels & metadata |
| `--accent` | `#B37200` | `#E5A00D` | Signal Amber primary action & focus |
| `--accent-ink` | `#FFFFFF` | `#0C0E10` | Text on accent fill |
| `--accent-soft` | `rgba(179,114,0,0.10)` | `rgba(229,160,13,0.12)` | Active nav & selected state wash |
| `--danger` | `#C9343A` | `#E5484D` | Critical / High / destructive |
| `--warn` | `#A36800` | `#F0B429` | Medium / partial / legacy |
| `--ok` | `#1E7E34` | `#3FB950` | Pass / verified / online |
| `--info` | `#1D63B8` | `#58A6FF` | Low / info / passive intel |

### 2.3 Typography & Visual Grammar
- Load via `next/font/google` in `src/app/layout.tsx` (with resilient system fallbacks):
  - **Display & EN UI:** `Space Grotesk` (`--font-display`)
  - **Arabic UI:** `IBM Plex Sans Arabic` (`--font-arabic`)
  - **Technical Evidence, CWE, Scores, Hashes:** `JetBrains Mono` (`--font-mono`, `font-variant-numeric: tabular-nums`)
- **Shape & Elevation:** Sharp precision geometry (`2px–4px` radii, `1px` crisp hairlines, zero bloated drop shadows). Subtle elevated sheet shadow only on modals/popovers.
- **Differentiation Anchor (`.k-reticle`):** Thin `8px × 8px` corner-tick brackets rendered via CSS gradients/pseudo-elements on the Score Hero Panel, Auth Showcase Frame, Evidence Blocks, and Command Palette — immediately recognizable as a calibrated security bench even with the logo hidden.
- **Motion:** Crisp `120–160ms` ease-out transitions for tabs/modals/focus; honor `prefers-reduced-motion: reduce`.
- **RTL/LTR Discipline:** Use CSS logical properties (`padding-inline`, `margin-inline`, `inset-inline-start/end`, `text-align: start`) everywhere.

### 2.4 Full Screen Redesign Scope
Restyle and unify every screen under the Kestrel system without changing core scan logic:
1. `src/components/layout/AppShell.tsx` — crisp slim rail sidebar (mobile horizontal scroll bar), breadcrumb topbar with live worker/serverless dot, `⌘K` / `Ctrl+K` hint button (wired in Phase 2), theme & language switches.
2. `src/components/auth/AuthScreen.tsx` — Swiss split dossier layout with `.k-reticle` live telemetry preview card, crisp form inputs, OS-aware theme toggle.
3. `src/components/projects/ProjectsView.tsx`, `AddProjectModal.tsx`, `VerifyDomainModal.tsx` — structured project inventory grid with status strips, domain verification step cards.
4. `src/components/scans/NewScanModal.tsx`, `ScanProgressView.tsx` — clear URL vs. Repository mode selector cards and monospace event timeline.
5. `src/components/security/` (`SecurityDashboard`, `ScoreOverviewSection`, `IntelAndDepsSection`, `IssuesAndFixesSection`, `CheckLedgerSection`, `FindingDetailModal`) — calibrated score dial/gauge with reticle frame, 5-axis matrix cards, severity distribution bar, monospace check ledger, clear CWE/OWASP/EPSS badges, remediation evidence panel.
6. `src/components/reports/ReportsHistoryView.tsx`, `ServicesView.tsx`, `SettingsView.tsx`, `repository-panel.tsx`, `api-test-panel.tsx`, `modal.tsx`, `theme-toggle.tsx`, `src/app/demo/page.tsx`.
7. Update `src/lib/i18n/en.ts` and `src/lib/i18n/ar.ts` brand strings while maintaining deep key parity.
8. Update `tests/interface.test.ts` assertions only where they intentionally check `Kestrel` branding / filename updates; keep `lang="en"`, `dir="ltr"`, `aegis-theme`, `aegis-lang`, zero `var(--border)`, and logical `inset-inline-end` checks passing.

### 2.5 Phase 1 Verification Criteria
- `npm run typecheck` passes.
- `npm test` passes (all unit + i18n + interface tests).
- `npm run build` (`next build --webpack`) succeeds.
- Manual/visual check of Light + Dark and EN (LTR) + AR (RTL) across `/demo`, auth, and workspace screens.

---

## 3. Phase 2 — Tier 1 Quick Wins

Each feature is a small, isolated module integrated into the Kestrel shell:

### 3.1 Command Palette (`Ctrl+K` / `⌘K`)
- **Component:** `src/components/shared/CommandPalette.tsx` mounted in `AppShell`.
- **Capabilities:** Fuzzy filter over current user's projects, recent scans, active scan findings (when viewing a report), navigation tabs, New Project / New Scan actions, Theme toggle, and Language toggle.
- **UX & A11y:** Keyboard navigation (`ArrowUp`/`ArrowDown`/`Enter`/`Escape`), focus trap, `role="dialog"`, ARIA combobox/listbox labels, EN/AR strings.

### 3.2 Scan Diff / Regression View
- **Pure module:** `src/lib/scan-diff.ts` exporting `diffScans(current: Scan, previous: Scan): ScanDiff`.
- **Matching:** Match findings by `fingerprint` first; fallback to normalized `rule + (file ?? url) + (line ?? '')`. Ignore suppressed findings in score delta calculation.
- **Output:** `{ scoreDelta, axisDeltas, newFindings, fixedFindings, persistingFindings }`.
- **UI:** `src/components/security/ScanDiffCard.tsx` placed inside `SecurityDashboard` whenever `previousComparable(scans, selected)` returns a prior scan.

### 3.3 Posture Trend Sparkline
- **Component:** `src/components/shared/TrendSparkline.tsx` — zero-dependency responsive inline SVG chart.
- **Data:** Completed/partial non-demo scans for the selected project sorted chronologically (`created_at` ascending), showing overall score (0–100) and delta badge. Gracefully handles 0 or 1 data points.

### 3.4 Fix Prompt Studio
- **Extension:** `src/lib/prompts.ts` adds:
  - `PromptTarget = 'generic' | 'cursor' | 'claude-code' | 'codex' | 'copilot'`
  - `buildTargetedPrompt(findings: Finding[], options: { target: PromptTarget; lang: PromptLang; groupByFile?: boolean }): string`
  - Every output runs through `scrub()` and preserves the untrusted-evidence safety envelope.
- **UI:** Target selector pills + single/grouped-by-file toggle in `FindingDetailModal` and `IssuesAndFixesSection` bundle prompt panel.

### 3.5 Free API Key Setup Status in `SettingsView`
- **API extension:** Extend `activeAiStatus()` in `src/app/api/_shared.ts` to expose boolean configuration flags only (never key values):
  - `configured: { gemini: boolean; groq: boolean; ollama: boolean; urlhaus: boolean }`
- **UI:** Add a live status checklist inside `SettingsView` listing `GEMINI_API_KEY`, `GROQ_API_KEY`, and `URLHAUS_AUTH_KEY` with free-tier setup instructions and active fallback chain summary.

### 3.6 README Security Badge Generator
- **Schema addition (additive):** Guarded `ALTER TABLE projects` adding `badge_enabled INTEGER NOT NULL DEFAULT 0` and `badge_token TEXT`.
- **Routes:**
  - `POST /api/projects/[id]/badge` — owner enables/rotates/disables the project's public badge token.
  - `GET /api/badge/[token]` — public read-only SVG badge (`image/svg+xml`, `Cache-Control: public, max-age=300`) returning the latest completed non-demo score & grade, or `N/A` if none exists. Never leaks project URL, internal ID, or finding details.
- **UI:** Badge toggle + live preview + copyable Markdown snippet (`![Kestrel Security Score](https://<host>/api/badge/<token>)`) inside `ProjectsView` / `SecurityDashboard`.

---

## 4. Phase 3 — Tier 2 Power Features

### 4.1 Scheduled Recurring Scans (Vercel Cron)
- **Schema addition:**
  ```sql
  CREATE TABLE IF NOT EXISTS scan_schedules (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'url',
    cadence TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    next_run_at INTEGER NOT NULL,
    last_run_at INTEGER,
    last_scan_id TEXT,
    created_at INTEGER NOT NULL
  );
  ```
- **Routes:**
  - `GET / POST /api/projects/[id]/schedule` and `DELETE /api/projects/[id]/schedule` (owner auth).
  - `GET /api/cron/scans` secured with `Authorization: Bearer ${CRON_SECRET}` (`timingSafeEqual`; fail-closed `401` if `CRON_SECRET` is unset or invalid).
- **Execution & Vercel Hobby Fit:** Add `vercel.json` cron entry `"0 3 * * *"` (daily). On each run, pick up to **3** due enabled schedules (`next_run_at <= now`), launch scans using the existing pipeline, advance `next_run_at` (`+24h` for `daily`, `+7d` for `weekly`), and evaluate webhook alerts on completion.

### 4.2 Webhook Alerts (Discord / Slack / Telegram / Generic)
- **Schema addition:**
  ```sql
  CREATE TABLE IF NOT EXISTS notification_webhooks (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    project_id TEXT,
    provider TEXT NOT NULL,
    url_encrypted TEXT NOT NULL,
    secret_encrypted TEXT,
    chat_id TEXT,
    min_severity TEXT NOT NULL DEFAULT 'high',
    on_regression_only INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_triggered_at INTEGER,
    created_at INTEGER NOT NULL
  );
  ```
- **Security:**
  - Encrypt webhook URL/bot token with `vault.ts` AES-256-GCM (`AAD = webhook:${ownerId}:${id}`).
  - Strict provider host allowlist (`discord.com`, `hooks.slack.com`, `api.telegram.org`); for `generic`, enforce HTTPS + `validateTarget` SSRF check before every dispatch.
  - Redacted alert payloads only (project name, scan score, score delta, severity counts, link — zero raw evidence or secrets).
- **Routes:** `GET / POST /api/webhooks`, `DELETE /api/webhooks/[id]`, `POST /api/webhooks/[id]/test` (owner auth + rate limit).
- **UI:** Webhook configuration section in `SettingsView` with provider selector, severity threshold, regression-only toggle, and Test button.

### 4.3 Shareable Read-Only Signed Report Links
- **Schema addition:**
  ```sql
  CREATE TABLE IF NOT EXISTS shared_reports (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    scan_id TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    include_evidence INTEGER NOT NULL DEFAULT 0,
    expires_at INTEGER NOT NULL,
    revoked_at INTEGER,
    created_at INTEGER NOT NULL
  );
  ```
- **Routes:**
  - `GET / POST / DELETE /api/scans/[id]/share` (owner auth). Plaintext token returned once at creation; only `sha256(token)` is persisted.
  - `GET /api/shared/[token]` — public read-only JSON; checks hash, `revoked_at IS NULL`, `expires_at > now`; strips owner email, internal IDs, and tokens; strips raw `evidence` unless `include_evidence = 1`.
  - `src/app/shared/[token]/page.tsx` — clean read-only Kestrel report view with expiry banner and watermark.

### 4.4 OpenAPI / Swagger Importer (`ApiTestPanel`)
- **Pure parser:** `src/lib/openapi-import.ts` accepting uploaded/pasted JSON OpenAPI 3.x or Swagger 2.0 documents (capped at `1 MiB`, validated with Zod; **no remote URL fetching** to eliminate SSRF surface).
- **Behavior:** Extracts paths, HTTP methods, and auth requirement markers (`security` array). Suggests safe read-only (`GET`/`HEAD`) candidate endpoints and populates the `ApiTestPanel` draft so the user reviews and saves explicitly.

---

## 5. Phase 4 — Stateless MCP Server for AI Agents

Enables Claude Code, Antigravity, Cursor, and any MCP client to interact with Kestrel programmatically instead of manually entering projects and reading findings in the UI.

### 5.1 Authentication & Token Management
- **Schema addition:**
  ```sql
  CREATE TABLE IF NOT EXISTS api_tokens (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    name TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    prefix TEXT NOT NULL,
    scopes_json TEXT NOT NULL,
    last_used_at INTEGER,
    expires_at INTEGER,
    revoked_at INTEGER,
    created_at INTEGER NOT NULL
  );
  ```
- **Format:** `kst_<48 random hex chars>` shown **once** on creation; stored solely as `sha256` hash with short visible prefix (`kst_abcd…`) for management UI.
- **Scopes:**
  - `read`: list projects/trends/scans/findings/diffs, generate fix prompts.
  - `scan`: trigger/cancel scans (enforces existing domain verification & rate limits).
  - `manage`: add projects, suppress findings (with required `reason`).
- **Routes:** `GET / POST /api/tokens`, `DELETE /api/tokens/[id]` (session auth).
- **UI:** "AI Agent / MCP Access" card in `SettingsView` with token creation, scope checkboxes, one-time copy dialog, revoke action, and copy-ready MCP client JSON snippet for Claude Code / Cursor / Antigravity.

### 5.2 Transport (`POST /api/mcp`)
- **Stateless Streamable HTTP (JSON-RPC 2.0)** endpoint (`runtime = 'nodejs'`, `dynamic = 'force-dynamic'`) compatible with Vercel Serverless with zero background daemon or WebSocket dependency.
- Supports standard MCP lifecycle methods: `initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`.
- Request body cap: `128 KiB`.
- Per-token rate limit via existing `Store.allow()`.
- Returns `401` when `Authorization: Bearer kst_...` is missing, malformed, revoked, or expired.

### 5.3 Tool Surface (10 Tools)
| Tool | Scope | Purpose |
|---|---|---|
| `kestrel_list_projects` | `read` | List owner's projects with verification status and latest score |
| `kestrel_get_project_trend` | `read` | Return chronological score history for a project |
| `kestrel_add_project` | `manage` | Register a new project URL/name (runs existing `validateTarget`) |
| `kestrel_list_scans` | `read` | List scans (optionally filtered by `projectId`) |
| `kestrel_trigger_scan` | `scan` | Start a URL or linked-repository scan (enforces verification + limits) |
| `kestrel_get_scan_status` | `read` | Fetch current scan status, stage, and recent events |
| `kestrel_get_scan_findings` | `read` | Query redacted findings filtered by `severity`, `category`, `status` |
| `kestrel_diff_scans` | `read` | Run `diffScans()` against previous comparable scan |
| `kestrel_get_fix_prompt` | `read` | Generate targeted remediation prompt (`generic`/`cursor`/`claude-code`/`codex`/`copilot`) |
| `kestrel_suppress_finding` | `manage` | Suppress a finding fingerprint with mandatory `reason` |

### 5.4 MCP Security Guardrails
- Never expose encrypted repository tokens, webhook URLs, password hashes, or session IDs.
- Scrub every tool output with `redact(redactText(...))`.
- Wrap finding evidence and remediation prompt responses with an explicit untrusted-data warning so consuming AI agents resist prompt injection embedded in scanned targets.
- Update `last_used_at` opportunistically on valid calls without failing requests if an update write races.

---

## 6. Testing & Verification Strategy

- **Phase 1:** Existing `tests/i18n.test.ts` + updated `tests/interface.test.ts` + `npm run typecheck` + `npm test` + `npm run build` + visual check of Light/Dark & EN/AR.
- **Phase 2:** Unit tests for `scan-diff.ts`, targeted prompts (`PromptTarget`), badge token generation/SVG route, `activeAiStatus` boolean-only contract, and `CommandPalette` / `TrendSparkline` SSR render tests.
- **Phase 3:** Unit tests for `openapi-import.ts` (size limit, malformed JSON, SSRF-free parsing), `CRON_SECRET` fail-closed route tests, webhook encryption + SSRF host-allowlist tests, shared report token expiry/revocation/evidence-stripping tests.
- **Phase 4:** Full JSON-RPC 2.0 MCP route tests covering auth failures (`401`), scope enforcement (`403`), rate limiting, `initialize` / `tools/list` / `tools/call`, redaction, and untrusted-data envelopes.

---

## 7. Open Non-Blocking Risks & Notes
- **Vercel Hobby Cron:** Allows daily cron schedules only; `weekly` schedules are evaluated during the daily `03:00 UTC` run using `next_run_at`.
- **Previous Token Rotation:** Previously pasted GitHub/Turso tokens should be rotated by the user outside this task.
- **Live Repo Link Retest:** Confirming whether `Taskora` linking succeeds on deployment `dpl_AxS3vueJxarrWHA5dq5mC7FxQow9` remains an optional user verification step.
