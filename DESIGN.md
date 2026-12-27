# Kestrel — Design System (`DESIGN.md`)

**Direction:** Precision Security Bench / Swiss Industrial  
**DFII:** 13 / 15 (`Impact 5 + Fit 5 + Feasibility 4 + Performance 4 − Consistency Risk 5 → wait: 4+5+4+4−4 = 13`)  
**Default Theme:** Follows OS `prefers-color-scheme`, persisted via `localStorage['aegis-theme']`  
**Default Locale:** English (`lang="en" dir="ltr"`), toggleable to Arabic (`lang="ar" dir="rtl"`) via `localStorage['aegis-lang']`

## 1. Visual Thesis & Differentiation Anchor
Kestrel looks like a **calibrated Swiss security bench**, not a soft generic SaaS dashboard.
- **Signature Anchor (`.k-reticle`):** Thin `8px × 8px` corner-tick inspection brackets in `--line-strong` framing the score hero panel, auth telemetry showcase, evidence blocks, and command palette.
- **Geometry:** Crisp `2px–4px` radii, `1px` structural hairlines, tabular monospace figures (`font-variant-numeric: tabular-nums`), zero soft glow spam or purple gradients.
- **Brand Mark (`KestrelMark` / `src/app/icon.svg`):** Monoline open-corner reticle housing a calibrated kestrel chevron and Signal Amber focal point.

## 2. Color Tokens (`src/app/tokens.css`)

| Token | Light (Warm Paper) | Dark (Obsidian Bench) | Usage |
|---|---|---|---|
| `--bg` | `#F5F4F0` | `#0C0E10` | Canvas background |
| `--surface` | `#FFFFFF` | `#121519` | Primary cards, topbar, modals |
| `--surface-2` | `#ECEAE4` | `#181C22` | Inset rows, code wells, inputs |
| `--line` | `#DDD9CF` | `#232A33` | Hairline dividers |
| `--line-strong` | `#C6C0B3` | `#323C48` | Active borders, reticle ticks |
| `--ink` | `#14171A` | `#EDEFF2` | Primary text |
| `--muted` | `#5C636A` | `#8E98A4` | Secondary labels |
| `--accent` | `#B37200` | `#E5A00D` | Signal Amber primary action & active focus |
| `--accent-ink` | `#FFFFFF` | `#0C0E10` | Text on Signal Amber fills |
| `--accent-soft` | `rgba(179,114,0,0.10)` | `rgba(229,160,13,0.12)` | Active nav / selected wash |
| `--danger` | `#C9343A` | `#E5484D` | Critical / High / destructive |
| `--warn` | `#A36800` | `#F0B429` | Medium / partial / legacy |
| `--ok` | `#1E7E34` | `#3FB950` | Pass / verified / online |
| `--info` | `#1D63B8` | `#58A6FF` | Low / info / passive intel |

## 3. Typography
- **Display & English UI:** `Space Grotesk` (`--font-display`)
- **Arabic UI:** `IBM Plex Sans Arabic` (`--font-arabic`)
- **Technical Evidence, CWE, Scores, Hashes:** `JetBrains Mono` (`--font-mono`, `font-variant-numeric: tabular-nums`)
- Resolved font stack switches automatically via `:lang(ar)` and `[dir='rtl']`.

## 4. Layout & Accessibility Rules
- Use CSS logical properties (`padding-inline`, `margin-inline`, `inset-inline-start/end`, `text-align: start`) so LTR and RTL mirror cleanly.
- Never reference undefined `var(--border)` in `workspace.css` — always use `var(--line)` or `var(--line-strong)`.
- Respect `prefers-reduced-motion: reduce` for all transitions and animations.
- Keep focus outlines crisp and high contrast (`2px solid var(--accent)` with `2px` offset).
