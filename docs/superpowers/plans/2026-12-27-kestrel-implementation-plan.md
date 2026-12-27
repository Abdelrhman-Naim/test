# Kestrel Redesign, Security Features & MCP Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Transform Aegis Audit into **Kestrel** (*Precision Security Bench / Swiss Industrial*), ship a full bilingual (EN LTR default / AR RTL) design system and UI redesign across every screen, then deliver Tier 1 Quick Wins, Tier 2 Power Features, and a stateless HTTP MCP Server for AI agents.

**Architecture:** Sequential 4-phase rollout on Next.js 16 + React 19 + TypeScript + Turso (`@libsql/client`) + Vercel Serverless. Every database schema change is additive (`CREATE TABLE IF NOT EXISTS` / guarded `ALTER TABLE`). All internal compatibility keys (`aegis_session`, `aegis-theme`, `aegis-lang`, `_aegis-audit.`, `/.well-known/aegis-audit.txt`, `aegis-test-*`) remain intact.

**Tech Stack:** Next.js 16.4.5, React 19.2, TypeScript 5.9, Zod 4.1, `@libsql/client`, `lucide-react`, `next/font/google` (with local fallbacks), `node:test` + `tsx`.

**Spec:** `docs/superpowers/specs/2026-12-27-kestrel-redesign-and-roadmap-design.md`

## Global Constraints
- Keep `AGENTS.md` intact (`next dev` block).
- Keep `lang="en" dir="ltr"` default in `src/app/layout.tsx`, plus `aegis-theme` and `aegis-lang` pre-hydration script (OS `prefers-color-scheme` default).
- User-facing branding & exported filenames become **Kestrel** (`kestrel-*`, SARIF driver `Kestrel`); keep `aegis_session`, `aegis-theme`, `aegis-lang`, `_aegis-audit.`, `/.well-known/aegis-audit.txt`, `aegis-test-*` untouched.
- `workspace.css` must contain zero `var(--border)` references.
- `auth.css` must contain zero `left: 16px` and include `inset-inline-end: 16px`.
- `src/app/demo/page.tsx` must contain zero `\b(SEO|GEO|UX)\b`.
- Do not modify detection rules, severity scoring formulas, or `SCORE_VERSION`.
- Deep key parity between `src/lib/i18n/en.ts` and `src/lib/i18n/ar.ts` with no empty strings.
- Never log, echo, or commit secrets/tokens; scrub all API/AI/MCP/shared/webhook payloads via `redact(redactText(...))`.
- Use `git grep` or PowerShell `Select-String` instead of `rg` on Windows.

## Review Focus
1. Dark/Light contrast and RTL/LTR symmetry when switching themes or languages before/after hydration.
2. `diffScans` handling duplicate rules on the same file, missing fingerprints, suppressed findings, and scans with zero findings.
3. `GET /api/badge/[token]` never leaking project URL/ID/findings and gracefully returning `N/A` SVG when no completed scan exists.
4. `GET /api/cron/scans` failing closed (`401`) when `CRON_SECRET` is unset, and `POST /api/webhooks` blocking SSRF / non-allowlisted hosts.
5. `POST /api/mcp` rejecting missing/revoked/expired/under-scoped tokens (`401`/`403`), bounding body size (`128 KiB`), scrubbing outputs, and framing finding evidence as untrusted data.

---

### Phase 1: Kestrel Brand, Design System & Full UI Redesign

#### Task 1: Design System Documentation, Logo Mark, Favicon & Tokens
**Files:**
- Create: `DESIGN.md`
- Create: `src/app/tokens.css`
- Create: `src/app/icon.svg`
- Create: `src/components/shared/KestrelMark.tsx`
- Modify: `src/app/layout.tsx`
- Modify: `src/lib/exporters.ts`
- Modify: `src/lib/i18n/en.ts`, `src/lib/i18n/ar.ts`

- [ ] Write `DESIGN.md` documenting Kestrel Swiss-Industrial aesthetic, palette, typography, `.k-reticle` anchor, elevation, motion, and RTL rules.
- [ ] Write `src/app/tokens.css` with Light (default paper `#F5F4F0`) and Dark (obsidian `#0C0E10`) tokens + Signal Amber `#E5A00D` / `#B37200` + semantic risk hues.
- [ ] Write `src/components/shared/KestrelMark.tsx` and matching `src/app/icon.svg`.
- [ ] Update `src/app/layout.tsx` with `Space Grotesk`, `IBM Plex Sans Arabic`, `JetBrains Mono` via `next/font/google` (with resilient fallback), Kestrel metadata, and `tokens.css` import order (keeping `lang="en" dir="ltr"`, `aegis-theme`, `aegis-lang`).
- [ ] Update brand strings in `en.ts`/`ar.ts`, `exporters.ts` (`tool.driver.name = 'Kestrel'`), and export filenames across `workspace.tsx`, `IssuesAndFixesSection.tsx`, `CheckLedgerSection.tsx`.

#### Task 2: Restyle All Surfaces & Components (Globals, Workspace, Auth)
**Files:**
- Modify: `src/app/globals.css`, `src/app/workspace.css`, `src/app/auth.css`
- Modify: `src/components/layout/AppShell.tsx` (integrate `KestrelMark`, reticle accents, crisp rail sidebar, `⌘K` trigger button)
- Modify: `src/components/auth/AuthScreen.tsx` (Swiss split dossier + `.k-reticle` showcase)
- Modify: `src/components/security/ScoreOverviewSection.tsx`, `src/components/security/FindingDetailModal.tsx`, `src/components/security/IssuesAndFixesSection.tsx`, `src/components/security/CheckLedgerSection.tsx` (`.k-reticle` anchors, monospace ledger)
- Modify: `tests/interface.test.ts` (update only intentional Kestrel brand assertions if needed)

- [ ] Align `globals.css`, `workspace.css`, and `auth.css` with Kestrel tokens, sharp `2–4px` geometry, `1px` hairlines, tabular numbers, `.k-reticle` utility, zero `var(--border)` in `workspace.css`, logical `inset-inline-end: 16px` in `auth.css`.
- [ ] Update `AppShell.tsx`, `AuthScreen.tsx`, and security panels to use `KestrelMark` and `.k-reticle` accents cleanly.
- [ ] Run `npm run typecheck`, `npm test`, and `npm run build`.
- [ ] Commit Phase 1 cleanly.

---

### Phase 2: Tier 1 Quick Wins

#### Task 3: Pure Logic Helpers (`scan-diff.ts`, Targeted Prompt Studio, AI Setup Status)
**Files:**
- Create: `src/lib/scan-diff.ts`
- Modify: `src/lib/prompts.ts` (`PromptTarget`, `buildTargetedPrompt`)
- Modify: `src/app/api/_shared.ts` (add `configured: { gemini, groq, ollama, urlhaus }` booleans)
- Create: `tests/kestrel-features.test.ts`

- [ ] Write failing unit tests for `diffScans()`, `buildTargetedPrompt()` (all 5 IDE targets + `groupByFile` + untrusted-data envelope + redaction), and `activeAiStatus().configured`.
- [ ] Implement `src/lib/scan-diff.ts`, extend `src/lib/prompts.ts`, extend `activeAiStatus()`.
- [ ] Verify unit tests pass.

#### Task 4: Badge Backend (`badge_enabled` / `badge_token` + `/api/projects/[id]/badge` + `/api/badge/[token]`)
**Files:**
- Modify: `src/lib/types.ts` (optional `badge_enabled`, `badge_token`)
- Modify: `src/lib/db.ts` (guarded `ALTER TABLE projects` + `setProjectBadge` / `getBadgeByToken`)
- Create: `src/app/api/projects/[id]/badge/route.ts`
- Create: `src/app/api/badge/[token]/route.ts`
- Modify: `tests/kestrel-features.test.ts`

- [ ] Write failing tests for badge enable/rotate/disable + SVG response sanitization + zero secret/URL leakage + `N/A` fallback.
- [ ] Implement additive DB migration, store methods, and API routes.
- [ ] Verify tests pass.

#### Task 5: Quick Wins UI (`CommandPalette`, `ScanDiffCard`, `TrendSparkline`, Prompt Studio UI, Settings Setup Checklist, Badge UI)
**Files:**
- Create: `src/components/shared/CommandPalette.tsx`
- Create: `src/components/shared/TrendSparkline.tsx`
- Create: `src/components/security/ScanDiffCard.tsx`
- Modify: `src/components/layout/AppShell.tsx`, `src/components/workspace.tsx`
- Modify: `src/components/security/SecurityDashboard.tsx`, `src/components/security/FindingDetailModal.tsx`, `src/components/security/IssuesAndFixesSection.tsx`
- Modify: `src/components/projects/ProjectsView.tsx`
- Modify: `src/components/settings/SettingsView.tsx`
- Modify: `src/lib/i18n/en.ts`, `src/lib/i18n/ar.ts`, `src/lib/i18n/types.ts`
- Modify: `src/app/workspace.css`

- [ ] Add i18n keys to `types.ts`, `en.ts`, and `ar.ts`.
- [ ] Build `CommandPalette`, `TrendSparkline`, `ScanDiffCard`.
- [ ] Wire Prompt Studio target selector (`generic`, `cursor`, `claude-code`, `codex`, `copilot` + `groupByFile`), AI/URLhaus setup status checklist in `SettingsView`, and README Badge generator in `ProjectsView`.
- [ ] Run `npm run typecheck`, `npm test`, `npm run build`.
- [ ] Commit Phase 2 cleanly.

---

### Phase 3: Tier 2 Power Features

#### Task 6: OpenAPI / Swagger Importer (`openapi-import.ts` + `ApiTestPanel`)
**Files:**
- Create: `src/lib/openapi-import.ts`
- Modify: `src/components/api-test-panel.tsx`
- Modify: `tests/kestrel-features.test.ts`

- [ ] Write failing tests for OpenAPI 3.x / Swagger 2.0 JSON parsing, `1 MiB` size cap, malformed input rejection, zero remote fetch, safe `GET`/`HEAD` extraction.
- [ ] Implement `src/lib/openapi-import.ts` and integrate file upload / paste drawer in `ApiTestPanel`.

#### Task 7: Scheduled Scans (Vercel Cron), Webhooks & Shareable Read-Only Reports
**Files:**
- Modify: `src/lib/db.ts` (additive tables: `scan_schedules`, `notification_webhooks`, `shared_reports` + CRUD methods)
- Create: `src/lib/webhooks.ts` (AES-256-GCM storage, provider host allowlist, SSRF guard, redacted dispatch)
- Create: `src/app/api/projects/[id]/schedule/route.ts`
- Create: `src/app/api/cron/scans/route.ts` (`CRON_SECRET` fail-closed `401`)
- Create: `vercel.json` (daily cron `0 3 * * *`)
- Create: `src/app/api/webhooks/route.ts`, `src/app/api/webhooks/[id]/route.ts`, `src/app/api/webhooks/[id]/test/route.ts`
- Create: `src/app/api/scans/[id]/share/route.ts`, `src/app/api/shared/[token]/route.ts`
- Create: `src/app/shared/[token]/page.tsx`
- Modify: `src/components/settings/SettingsView.tsx` (Webhooks UI)
- Modify: `src/components/security/IssuesAndFixesSection.tsx` (Share Report link dialog)
- Modify: `src/components/projects/ProjectsView.tsx` (Schedule cadence toggle)
- Modify: `tests/kestrel-features.test.ts`

- [ ] Write failing tests for `CRON_SECRET` fail-closed auth, webhook allowlist + SSRF blocking + encryption + redacted payload, shared report token hash/expiry/revocation/evidence-stripping.
- [ ] Implement DB methods, `webhooks.ts`, API routes, `vercel.json`, `/shared/[token]` page, and UI controls.
- [ ] Run `npm run typecheck`, `npm test`, `npm run build`.
- [ ] Commit Phase 3 cleanly.

---

### Phase 4: Stateless MCP Server for AI Agents

#### Task 8: API Tokens (`api_tokens`) & Stateless MCP Endpoint (`POST /api/mcp`)
**Files:**
- Modify: `src/lib/db.ts` (additive table `api_tokens` + create/list/verify/revoke/touch methods)
- Create: `src/app/api/tokens/route.ts`, `src/app/api/tokens/[id]/route.ts`
- Create: `src/lib/mcp.ts` (JSON-RPC 2.0 MCP handler, 10 tools, scope checks, output redaction, untrusted-data envelope)
- Create: `src/app/api/mcp/route.ts`
- Modify: `src/components/settings/SettingsView.tsx` (AI Agent / MCP token management + config snippet generator)
- Create: `tests/mcp.test.ts`

- [ ] Write failing tests covering `401` missing/invalid/revoked/expired tokens, `403` insufficient scope, `128 KiB` payload limit, `initialize`/`tools/list`/`tools/call` for key tools, output redaction, and untrusted-data warning envelope.
- [ ] Implement `api_tokens` store methods, token routes, `src/lib/mcp.ts`, `src/app/api/mcp/route.ts`, and `SettingsView` MCP UI.
- [ ] Run full `npm run typecheck`, `npm test`, `npm run build`.
- [ ] Commit Phase 4 cleanly.
