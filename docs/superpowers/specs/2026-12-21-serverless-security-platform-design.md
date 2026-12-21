# Serverless Security-Only Platform & Free APIs Design

**Date:** 2026-12-21
**Target Version:** 1.0.0-serverless (transition from 0.12.0)
**Deployment Target:** Vercel (Hobby / Free Tier with Fluid Compute) + Turso (`libSQL`) + Free External Security & AI APIs

## 1. Vision & Scope

Transform Aegis Audit into a **public, multi-user, security-only SaaS platform** focused exclusively on:
1. Detecting security vulnerabilities, misconfigurations, secret leaks, and potential attack vectors across **verified websites (URL scans)** and **GitHub repositories (deep code scans)**.
2. Enriching findings with free threat/exploit intelligence (`OSV.dev`, `FIRST EPSS`, `crt.sh`, and optional `URLhaus`).
3. Generating actionable, CWE/OWASP-mapped **AI remediation prompts** (deterministic local templates + optional free cloud AI customization via Google Gemini Free Tier or Groq).

### Decommissioned Components (YAGNI & Serverless Fit)
To run cleanly within free serverless limits (stateless compute, 300s Fluid Compute cap, 2 GB RAM, no persistent disk, no Docker daemon):
- **Removed non-security audit axes:** `SEO`, `GEO/AEO`, `UX/UI`, `Performance` (LCP/CLS/INP), and `Accessibility` (`axe-core`).
- **Removed heavy runtime dependencies from production execution:** `playwright` / headless Chromium, `axe-core`, the persistent `src/worker.ts` polling loop, and the Linux/Docker-only `services/scan-service` pipeline.
- **Preserved core security foundations:** SSRF-hardened network transport (`src/lib/network.ts`, `worker/ssrf-guard.ts`), fail-closed secret redaction (`packages/findings/redact.ts`), canonical finding normalization and suppression (`packages/findings/`), TypeScript AST analyzer, SQL/RLS analyzer, and scrypt + HttpOnly session auth.

---

## 2. Security Axes & Detection Rules

The former 7 mixed categories are replaced by **5 security-only axes** (`SecurityCategory`):

| Axis ID | Label (EN / AR) | Covered Rules & Engines |
|---|---|---|
| `web_transport` | Web & Transport Hardening / تحصين الويب والنقل | `HTTPS`, `CSP`, `HSTS`, `frame-ancestors/XFO`, `nosniff`, `Referrer-Policy`, `Permissions-Policy`, `Cookies`, `CORS`, `SRI`, insecure password forms. |
| `attack_surface` | Attack Surface & Exposure / سطح الهجوم والانكشاف | Verified-origin sensitive path exposure probes (`/.env`, `/.git/HEAD`, exposed `.map` / backup indicators), passive CT subdomain discovery (`crt.sh`), optional external link reputation (`URLhaus`). |
| `secrets` | Secrets & Credential Leaks / تسريب الأسرار والمفاتيح | HTML/JS bundle secret scanning, repo source/config secret matching, `NEXT_PUBLIC_*` misuse, local `service_role` JWT decoding, strict `first4+last4` or full redaction. |
| `code_auth_db` | Code, Auth & DB Security / أمان الكود والمصادقة | TypeScript AST checks (`sql-concat`, `shell`, `eval`, `html-sink`, `jwt-expiry`, `jwt-none`, `cors-reflection`, `weak-hash`, `tls-bypass`), SQL/RLS/TOML policies (`SUPABASE`), optional two-account API/RLS read matrix. |
| `dependencies` | Dependencies & Exploit Intel / ثغرات المكتبات والاستغلال | `OSV.dev` queries (extended from npm lockfiles to pinned `PyPI` and `Go` manifests) enriched with `FIRST.org EPSS` exploitation probability scores. |

### Mandatory Security Boundaries (Public Multi-User Enforcement)
- **Close automatic third-party API probing gap:** `runAutomaticApiHttp` (`HEAD`/`OPTIONS` checks) MUST only probe origins that are **same-origin** with the verified project URL or an explicitly verified API config origin. Discovered external third-party origins are inventoried as `observed_reference` without active probing.
- **Passive CT log discovery only:** `crt.sh` subdomain lookups run strictly for the project's verified domain and report results passively; discovered subdomains are never actively crawled or probed unless added and verified separately.
- **Fail-closed check semantics:** Timed-out, errored, or unconfigured external API checks record `status: 'unavailable'` (`configuration_required` or `collection_error`), never `pass`.
- **Sensitive path probes:** Exposure checks (`/.env`, `/.git/HEAD`) run strictly against the verified same-origin target using `HEAD`/`GET` with bounded size and explicit secret redaction so leaked file contents are never persisted in raw form.

---

## 3. Serverless Architecture & Cloud Database

### 3.1 Database: Turso (`@libsql/client`)
Replace local `node:sqlite` (`data/aegis.sqlite`) with **Turso (`libSQL`)**:
- **Production:** Connects via `TURSO_DATABASE_URL` and `TURSO_AUTH_TOKEN`.
- **Local Dev & Tests:** Supports `file:./data/aegis.sqlite` in local dev and `:memory:` in automated tests via `@libsql/client`, enabling fast offline testing without internet access.
- **Encryption Key:** Replace `data/.repository-key` disk file with `REPOSITORY_ENCRYPTION_KEY` (64 hex chars via env var). In production, storing GitHub tokens or API test configs fails closed if `REPOSITORY_ENCRYPTION_KEY` is missing; in `:memory:` tests an ephemeral key is used.
- **Configurable Limits:** Replace hardcoded 3-project limit with `MAX_PROJECTS_PER_USER` env var (default `10`).

### 3.2 Normalized Schema
Break up the monolithic `scans.result` JSON blob into relational tables while keeping scan metadata lean:
- `users`, `sessions`, `projects`, `repository_links`, `api_test_configs`, `limits` (rate limiting).
- `scans`: `id`, `project_id`, `owner_id`, `kind` (`'url' | 'repository'`), `status` (`'queued' | 'running' | 'completed' | 'partial' | 'failed' | 'cancelled'`), `stage`, `schema_version` (integer `2`, removing `queued_v3..v12` legacy string hacks), `summary_json` (scores, coverage, repo/crawl stats, engine status), `created_at`, `updated_at`, `lease_until`, `error`, `is_demo`.
- `scan_findings`: `id`, `scan_id`, `project_id`, `owner_id`, `fingerprint`, `rule`, `category`, `severity`, `confidence`, `cwe_id`, `owasp_category`, `title`, `description`, `attack_vector`, `url`, `file_path`, `line_number`, `evidence` (redacted), `recommendation`, `checks_json`, `security_json`, `epss_score`, `epss_percentile`, `status` (`'open' | 'suppressed'`).
- `suppressions`: `id`, `project_id`, `owner_id`, `fingerprint`, `reason`, `created_at` — activates `packages/findings/suppress.ts` so users can suppress/restore false positives across rescans.
- `scan_events`: `id`, `scan_id`, `at`, `phase`, `status`, `message`, `url`.

### 3.3 Serverless Scan Execution (Replacing `src/worker.ts`)
- No background polling daemon.
- `POST /api/projects/[id]/scan` sets `export const maxDuration = 300;`, creates the scan record (`queued`), schedules execution via Next.js `after()` inside the same request lifecycle, and immediately returns the queued scan to the client.
- **Bounded Serverless Budgets:**
  - URL scan: default max `25` pages (cap `50`), max duration `90_000ms`.
  - Repository scan: default max `400` eligible files (cap `600`), max duration `120_000ms`.
  - Cancellation: `POST /api/scans/:id/cancel` updates `scans.status = 'cancelled'`; the running job checks DB status before each page/file/API batch and aborts cleanly via `AbortController`.
- **Lightweight Frontend Polling:** When a scan is `queued` or `running`, the UI polls `GET /api/scans/:id/status` (returning only scan status, counts, and latest 15 events) rather than re-fetching the entire `/api/state` every 4 seconds.

### 3.4 Modular Route Handlers
Split the monolithic `src/app/api/[...path]/route.ts` into focused App Router handlers:
- `src/app/api/health/route.ts`
- `src/app/api/auth/login/route.ts`, `register/route.ts`, `logout/route.ts`
- `src/app/api/state/route.ts`
- `src/app/api/demo/route.ts`
- `src/app/api/projects/route.ts`, `projects/[id]/route.ts`, `projects/[id]/verify/route.ts`, `projects/[id]/repository/route.ts`, `projects/[id]/api-tests/route.ts`, `projects/[id]/scan/route.ts`
- `src/app/api/scans/[id]/route.ts`, `scans/[id]/status/route.ts`, `scans/[id]/cancel/route.ts`, `scans/[id]/export/route.ts`, `scans/[id]/prompt/route.ts`, `scans/[id]/findings/[findingId]/suppress/route.ts`, `scans/[id]/findings/[findingId]/prompt/route.ts`, `scans/[id]/findings/[findingId]/explain/route.ts`

All mutating routes retain `Origin` CSRF validation (`APP_ORIGIN` / `VERCEL_URL` fallback in production) and per-user/global rate limiting.

---

## 4. Free External APIs & Prompt Engine

### 4.1 Free Security & Threat Intelligence APIs
All external APIs use dedicated SSRF-safe transports with fixed `https:` endpoints, `redirect: 'error'`, strict timeouts (`4000-6000ms`), and bounded response sizes:
1. **OSV.dev (`https://api.osv.dev/v1/querybatch`, keyless):**
   - Extend `src/lib/repository/dependencies.ts` beyond `package-lock.json` / `npm-shrinkwrap.json` to parse exact pinned versions from `requirements.txt` (lines with `==`), `poetry.lock`, and `go.mod` (`require` pinned semver). Sends only `{package, version, ecosystem}`.
2. **FIRST.org EPSS (`https://api.first.org/data/v1/epss`, keyless):**
   - Takes CVE aliases returned by OSV advisories, batches them (`?cve=...`), and attaches `epss` probability and `percentile` to dependency findings so users can prioritize actively exploitable CVEs.
3. **crt.sh (`https://crt.sh/?q=%.<domain>&output=json`, keyless):**
   - Runs passively for verified project domains (extracting root hostname safely), deduplicating discovered subdomains (capped at 100 entries) into attack-surface inventory without probing them.
4. **URLhaus (`https://urlhaus-api.abuse.ch/v1/host/`, optional `URLHAUS_AUTH_KEY`):**
   - When `URLHAUS_AUTH_KEY` is set (`Auth-Key` header), checks discovered external script/API hosts against malware threat feeds. When unset, records `not_configured` explicitly.

### 4.2 CWE / OWASP Mapping & Fix Prompt Engine (`src/lib/prompts.ts`)
- Maintain a centralized metadata table mapping every security rule ID to:
  - `cweId` (e.g., `CWE-89`, `CWE-79`, `CWE-798`, `CWE-942`, `CWE-284`, `CWE-693`)
  - `owaspCategory` (OWASP Top 10 2021, e.g., `A01:2021`, `A03:2021`, `A05:2021`, `A06:2021`, `A07:2021`)
  - `attackVector` (EN + AR concise explanation of how an attacker exploits the flaw)
- Deterministic fix prompts (`remediationPrompt`, `scanRemediationPrompt`) generate copy-ready engineering prompts in the selected language (`en` or `ar`), including file/line/URL evidence (redacted), attack vector, fix requirements, and concrete verification steps.

### 4.3 Free Cloud AI Provider Chain (`src/lib/ai.ts`)
Support configurable free AI providers with automatic graceful fallback to deterministic templates:
1. **Google Gemini Free Tier** (`GEMINI_API_KEY`, default model `gemini-2.5-flash` or `GEMINI_MODEL`).
2. **Groq Free Tier** (`GROQ_API_KEY`, OpenAI-compatible chat endpoint, default `GROQ_MODEL`).
3. **Ollama** (`OLLAMA_BASE_URL`, optional fallback if self-hosted).
- **Privacy Guarantee:** Sends only redacted finding title, category, CWE/OWASP metadata, redacted evidence, and recommendation. Never sends raw credentials, GitHub tokens, or unredacted repository files.
- On rate-limit (`429`), timeout (`15s`), or missing key, returns a structured fallback indicator so the UI seamlessly shows the upgraded local remediation prompt without failing.

---

## 5. Bilingual Clean UI (`EN` Default + `AR`)

### 5.1 Internationalization (`src/lib/i18n/`)
- Default language: **English (`en`, `dir="ltr"`)**, with instant UI switch to **Arabic (`ar`, `dir="rtl"`)** persisted in `localStorage` and synced to `document.documentElement.lang` / `dir`.
- All UI labels, security axis names, rule descriptions, attack vectors, and generated prompts support both `en` and `ar`.

### 5.2 Component Refactoring (`nextjs-react-clean-code`)
Unpack and refactor the compressed `src/components/workspace.tsx` and `src/app/workspace.css` into readable, single-responsibility modules:
- `src/components/auth/AuthScreen.tsx`
- `src/components/layout/AppShell.tsx` (navigation, theme toggle, language toggle `EN/AR`)
- `src/components/projects/ProjectsView.tsx` & `VerifyDomainModal.tsx`
- `src/components/scans/NewScanModal.tsx` & `ScanProgressView.tsx`
- `src/components/security/SecurityDashboard.tsx` (5 security axes, EPSS highlights, `crt.sh` subdomain inventory, `URLhaus` status, finding suppression controls)
- `src/components/security/FindingDetailModal.tsx` (CWE/OWASP badges, attack vector, redacted evidence, one-click Fix Prompt + AI Explain/Customize)
- Fix CSS bug in `src/app/workspace.css` (`var(--border)` → `var(--line)`).

---

## 6. Testing & Verification Strategy

1. **Core Security Invariants:** Retain all SSRF tests (`worker/ssrf-guard.test.ts`, `tests/network.test.ts`), redaction/normalizer tests (`packages/findings/*.test.ts`), AST/SQL tests, and add explicit regression tests ensuring `runAutomaticApiHttp` blocks unverified third-party origins.
2. **External API Adapter Tests:** Deterministic mocked tests for `OSV` (npm + PyPI + Go), `EPSS`, `crt.sh`, `URLhaus`, and `Gemini/Groq` covering valid responses, timeouts, HTTP 429, and malformed JSON (verifying fail-closed `unavailable` states).
3. **Database & API Route Tests:** Run against `:memory:` `libSQL` verifying schema creation, finding persistence, suppression persistence across rescans, cross-account isolation, and CSRF `Origin` checks across all split API route handlers.
4. **Cross-Platform Quality Gates:** Ensure temporary file cleanup in tests avoids Windows `EPERM` lock issues so `npm test`, `npm run typecheck`, and `npm run build` pass cleanly on both Windows and Linux.
