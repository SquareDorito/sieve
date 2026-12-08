# Design System — sieve

> Generated via **Tone** (`wabi-kanso` / `washi-stone` / `indigo-sage` / default `light`).
> AI coding agents MUST follow this specification for all UI, dashboard, and frontend changes in this repository.

## 1. Aesthetic Direction: Wabi-Kanso Minimal
- **Intent:** Whisper-quiet washi stone / sumi ink dark, generous negative space, restrained indigo.
- **References:** Muji, Kinfolk, Linear Light
- **Color Modes:** Paired **Light** (`Washi Stone`) & **Dark** (`Sumi Ink`), defaulting to `light`. Switchable via `data-theme="light"|"dark"` or automatic `prefers-color-scheme`.

## 2. Non-Negotiable Anti-AI-Slop Rules
- **NO** generic dark-navy + neon-cyan/purple gradients, glassmorphic blur cards, or glowing drop shadows.
- **NO** decorative emojis in headings, buttons, or KPI cards—use typographic hierarchy and crisp rules instead.
- **NO** wall-of-tables layouts; group related information into scannable cards/tabs with drill-down drawers.
- **ALWAYS** use `font-variant-numeric: tabular-nums` and `--font-mono` for prices, percentages, counts, and timestamps.
- **ALWAYS** reserve `--positive` and `--negative` strictly for directional metrics/P&L, never decorative backgrounds.

## 3. Color Tokens (Import `design/tokens.css`)
| Token | Light (`Washi Stone`) | Dark (`Sumi Ink`) | Usage |
|---|---|---|---|
| `--bg` | `#F3F1EC` | `#151513` | Page canvas background |
| `--surface` | `#FAF9F6` | `#1D1D1A` | Primary card / panel surface |
| `--surface-alt` | `#EAE6DD` | `#262521` | Secondary wells, hover rows, inputs |
| `--ink` | `#1C1B19` | `#ECEAE4` | Primary text & crisp rules |
| `--ink-muted` | `#6E6A61` | `#98948B` | Labels, timestamps, metadata |
| `--border` | `#E0DBD0` | `#2E2D28` | Structural hairlines & table dividers |
| `--accent` | `#2B4C7E` | `#6E95D0` | Primary interactive action & active tab |
| `--positive` | `#2D6A4F` | `#5BB88A` | Gains, active buys, healthy checks |
| `--negative` | `#A63A3A` | `#DF6F6F` | Losses, sells, errors, risk alerts |
| `--warning` | `#9C6615` | `#DFA74A` | Cautions, resting orders, fee drag |

## 4. Typography & Hierarchy (Neo-Grotesk + Tabular Mono)
- **Display / Headings:** `"Inter", -apple-system, BlinkMacSystemFont, "Helvetica Neue", sans-serif` (weight `650`, tracking `-0.025em`)
- **Body / UI:** `"Inter", -apple-system, BlinkMacSystemFont, "Helvetica Neue", sans-serif` (base size `14px`)
- **Data / Code / Metrics:** `"SF Mono", ui-monospace, Menlo, monospace` with `tabular-nums`

## 5. Geometry, Elevation & Density
- **Corners (Tactile (8px)):** `--radius-sm: 5px`, `--radius-md: 8px`, `--radius-lg: 10px`
- **Elevation (Tonal Surface):** `border-width: 0px`, `box-shadow: none`
- **Density (Spacious):** Card padding `22px`, table rows `11px 12px`, grid gap `18px`
- **Charts (Minimal Sparkline):** Zero axis clutter—pure shape + latest value callout.
