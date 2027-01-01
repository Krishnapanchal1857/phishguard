# 09 — UI/UX Design System (Glassmorphism)

Status: **Draft for review** · Prerequisite for UI implementation · Target: WCAG 2.2 AA, dark-first with a complete light theme, mobile-first responsive.

Priority order: **Usability → Clarity → Accessibility → Performance → Visual polish.**

## 1. Visual direction

PhishGuard AI should feel like a calm security operations workspace, not a neon "hacker"
template. Refined glassmorphism is used to create depth and hierarchy:

- Deep navy/charcoal canvas with low-contrast ambient cyan and violet light (very low opacity).
- Translucent, blue-tinted glass layers over the ambient canvas, with 1 px light borders
  and soft shadows.
- Glass is reserved for **structural surfaces**: cards, panels, sidebar/navbar, modals,
  popovers. Table rows, chart marks, code blocks, badges and form controls use clearer
  solid/translucent fills so data stays legible.
- Maximum **two glass tiers** nested in a view (panel → card). Never "glass inside glass
  inside glass". Charts and graph nodes sit on readable, mostly solid surfaces inside a
  glass panel.
- No bright neon glows, no animated gradient text, no decorative animated backgrounds, no
  blur on scrolling content, no excessive blur radius. Blur is capped at 24 px and reduced
  on mobile.
- Severity is always communicated by **icon + text label + color** (and pattern/texture in
  charts), never color alone.

## 2. Design tokens

Tokens are CSS custom properties applied through `data-theme="dark|light"` on `<html>`.
Components consume semantic tokens only; hex values never appear in component code.

### 2.1 Color tokens (semantic)

Contrast ratios below are computed against the composite glass surface (glass over base
canvas), not against raw alpha values. Dark values were checked at ≥ 6.5:1 for text; light
values at ≥ 4.5:1 (most above 5:1). Ratios are design-time checks; automated + manual
verification is still required after implementation.

| Token | Dark | Light | Typical use |
|-------|------|-------|-------------|
| `--bg-canvas` | `#070D1A` | `#EEF3FA` | App background base |
| `--bg-canvas-deep` | `#050912` | `#E4EBF6` | Sidebar/edge gradient anchor |
| `--bg-solid` | `#0F1A2E` | `#FFFFFF` | Solid fallback for blur-unsupported contexts |
| `--glass-1` | `rgba(143,180,255,.08)` | `rgba(255,255,255,.72)` | Cards, panels |
| `--glass-2` | `rgba(143,180,255,.12)` | `rgba(255,255,255,.84)` | Popovers, dropdowns, modal, sticky bars |
| `--glass-3` | `rgba(143,180,255,.16)` | `rgba(255,255,255,.92)` | Rare highlight/feature surfaces, inspector header |
| `--glass-fallback-1` | `#141D2F` | `#FFFFFF` | When backdrop-filter unsupported / reduced transparency |
| `--glass-fallback-2` | `#1A253A` | `#F8FAFD` | Fallback for tier 2/3 |
| `--glass-border` | `rgba(180,205,255,.16)` | `rgba(15,23,42,.10)` | Decorative container borders |
| `--glass-border-strong` | `rgba(180,205,255,.28)` | `rgba(15,23,42,.18)` | Hover/selected container border |
| `--control-border` | `#7C8DA8` | `#64748B` | Inputs/controls boundary (≥ 3:1 on glass) |
| `--text-1` | `#F4F7FC` | `#0B1526` | Headings, primary text |
| `--text-2` | `#C3CFE3` | `#3A4A63` | Body secondary |
| `--text-3` | `#93A4BF` | `#56677F` | Captions, metadata (not for essential sole text) |
| `--text-on-accent` | `#04131F` | `#FFFFFF` | Text/icon on accent fill |
| `--accent` | `#22D3EE` | `#0E7490` | Primary actions, active indicators, focus fill |
| `--accent-text` | `#67E8F9` | `#0E7490` | Links/accent text on glass |
| `--accent-soft` | `rgba(34,211,238,.14)` | `rgba(14,116,144,.10)` | Selected/active backgrounds |
| `--violet` | `#A78BFA` | `#6D28D9` | Secondary accent, AI/agent hints, charts |
| `--violet-text` | `#C4B5FD` | `#6D28D9` | Inconclusive risk, AI labels |
| `--violet-soft` | `rgba(167,139,250,.14)` | `rgba(109,40,217,.08)` | Inconclusive badge background |
| `--success` / `--success-text` | `#34D399` / `#6EE7B7` | `#047857` / `#047857` | Verified, low risk, healthy |
| `--success-soft` | `rgba(52,211,153,.14)` | `rgba(4,120,87,.10)` | Low-risk badge background |
| `--warning` / `--warning-text` | `#FBBF24` / `#FBBF24` | `#B45309` / `#B45309` | Suspicious, attention needed |
| `--warning-soft` | `rgba(251,191,36,.14)` | `rgba(180,83,9,.10)` | Badge background |
| `--high` / `--high-text` | `#FB923C` / `#FDBA74` | `#C2410C` / `#C2410C` | High risk |
| `--high-soft` | `rgba(251,146,60,.16)` | `rgba(194,65,12,.10)` | Badge background |
| `--critical` / `--critical-text` | `#F87171` / `#FCA5A5` | `#B91C1C` / `#B91C1C` | Critical risk, destructive actions |
| `--critical-soft` | `rgba(248,113,113,.16)` | `rgba(185,28,28,.09)` | Badge background |
| `--critical-fill` | `#B91C1C` | `#B91C1C` | Destructive button fill (white text ≥ 4.5:1) |
| `--info` / `--info-text` | `#38BDF8` / `#7DD3FC` | `#0369A1` / `#0369A1` | Informational, guarded risk |
| `--focus-ring` | `#67E8F9` | `#0E7490` | 2 px outline + 2 px offset |
| `--scrim` | `rgba(3,7,16,.64)` | `rgba(15,23,42,.38)` | Modal/drawer backdrop |
| `--chart-grid` | `rgba(180,205,255,.12)` | `rgba(15,23,42,.10)` | Chart gridlines |

**Risk level mapping (must always pair with label + icon shape):**

| Level | Color token | Icon cue | Plain-language label | Score range |
|-------|-------------|----------|----------------------|-------------|
| Low | success | shield-check | "No strong signals found" (only when checks are sufficient) | 0–19 |
| Guarded | info | shield | "A few weak signals" | 20–39 |
| Suspicious | warning | triangle-alert | "Several warning signs" | 40–64 |
| High | high | octagon-alert | "Strong phishing signals" | 65–84 |
| Critical | critical | shield-x / stop | "Severe or confirmed threat" | 85–100 |
| Inconclusive | violet | circle-help | "Not enough evidence yet" | any score with low coverage override |

If `provisional=true`, display a "Provisional" badge with tooltip ("Some checks were
skipped, unavailable or conflicting") next to the level. Never label a provisional/thin
result as "Safe". If ML is unavailable, show "ML check not available", not 0%.

### 2.2 Typography

- **UI / body:** Inter Variable (OFL) bundled locally via `next/font/local`; fallback
  `system-ui, -apple-system, "Segoe UI", sans-serif`. No runtime Google Fonts dependency.
- **Technical/data:** JetBrains Mono Variable (OFL) bundled locally; fallback
  `ui-monospace, SFMono-Regular, Menlo, monospace`. Use for URLs, hashes, code, JSON payload
  excerpts, metric IDs and tabular score numbers.
- Base font size 16 px; body text typically 14–16 px. Never below 12 px for meaningful text.
- Font features: `"cv02","cv03","cv04","cv11"` optional for Inter; `font-variant-numeric: tabular-nums` for scores, counts, timestamps in tables.

| Token | Size / line-height | Weight | Letter spacing | Use |
|-------|--------------------|--------|----------------|-----|
| `display-lg` | 48 / 56 px (mobile 36 / 44) | 700 | −0.02em | Landing hero only |
| `display-sm` | 36 / 44 (mobile 30 / 38) | 700 | −0.02em | Landing section headlines |
| `h1` | 30 / 38 (mobile 26 / 34) | 650 | −0.015em | Page titles |
| `h2` | 24 / 32 | 600 | −0.01em | Section titles |
| `h3` | 20 / 28 | 600 | −0.005em | Card/panel titles |
| `title` | 16 / 24 | 600 | 0 | Subsections, table titles |
| `body` | 15 / 24 | 400 | 0 | Default body (long-form 16/26) |
| `body-sm` | 14 / 22 | 400 | 0 | Dense UI, tables |
| `label` | 13 / 18 | 550 | 0.005em | Form labels, buttons, badges |
| `caption` | 12 / 16 | 500 | 0.01em | Metadata, helper text, chart axes |
| `mono` | 13 / 20 | 450 | 0 | URLs, hashes, payload |
| `score-xl` | 44 / 48 | 700 tabular | −0.02em | ThreatScoreCard main score |
| `score-md` | 24 / 28 | 650 tabular | −0.01em | Compact risk indicators |

Use `text-wrap: balance` for headings and `pretty` where supported. Prose width ≤ 72ch.

### 2.3 Spacing, sizing, radii, blur, shadows, motion

| Token group | Values |
|-------------|--------|
| Spacing (4 px base) | `0, 1=4, 2=8, 3=12, 4=16, 5=20, 6=24, 8=32, 10=40, 12=48, 16=64, 20=80, 24=96` px |
| Radius | `xs 6`, `sm 10`, `md 14`, `lg 20`, `xl 28`, `pill 9999` px. Cards/panels `lg`, inputs/buttons `md` (buttons `sm` when compact), modals `xl` (mobile sheet top radius `xl`) |
| Blur | `sm 8px`, `md 16px` (cards/panels/sidebar/navbar), `lg 24px` (modal/popover only). Mobile: `md 10px`, `lg 16px`; no blur on elements below 768 px except navbar, bottom sheet and modal |
| Shadow (dark) | `sm: 0 1px 2px rgba(0,0,0,.35)`, `md: 0 12px 32px rgba(0,0,0,.32)`, `lg: 0 24px 64px rgba(0,0,0,.45)`; inset top highlight `inset 0 1px 0 rgba(255,255,255,.06)` on glass tier 1–2 |
| Shadow (light) | `sm: 0 1px 2px rgba(15,23,42,.06)`, `md: 0 12px 32px rgba(30,41,59,.10)`, `lg: 0 24px 64px rgba(30,41,59,.16)`; inset highlight `inset 0 1px 0 rgba(255,255,255,.7)` |
| Layout constants | Sidebar 264 px; collapsed rail 80 px; top bar 64 px; mobile bottom nav 64 px + safe-area inset; main max-width 1440 px; readable 720 px; modal widths 400/560/720 px; inspector 360–400 px |
| Motion | `fast 120ms`, `base 180ms`, `slow 240ms`; easing `cubic-bezier(.2,0,0,1)` for enter, `cubic-bezier(.4,0,1,1)` for exit; hover/press 120–180 ms; modal/drawer 180–240 ms; no decorative infinite loops |
| Z-index | `base 0`, `sticky 10`, `dropdown 30`, `overlay 40`, `modal 50`, `toast 60`, `tooltip 70` |

**Reduced motion.** Under `prefers-reduced-motion: reduce`: durations become 0.01 ms,
transitions that move or scale are removed, skeleton shimmer becomes a static tint, live
progress uses a static status label + spinner only if the spinner is explicitly allowed, or
a text-only "Investigating…" state. No smooth scrolling is forced.

**Reduced transparency / unsupported blur.** Under
`@supports not ((backdrop-filter: blur(1px)) or (-webkit-backdrop-filter: blur(1px)))`,
`prefers-reduced-transparency: reduce` (where supported), or the app's "Reduce visual
effects" setting, replace glass fills with `--glass-fallback-*` solid colors, remove
`backdrop-filter`, and keep borders/shadows for hierarchy.

### 2.4 Token skeleton (target CSS)

```css
:root[data-theme="dark"] {
  --bg-canvas: #070d1a; --bg-canvas-deep: #050912; --bg-solid: #0f1a2e;
  --glass-1: rgba(143,180,255,.08); --glass-2: rgba(143,180,255,.12); --glass-3: rgba(143,180,255,.16);
  --glass-fallback-1: #141d2f; --glass-fallback-2: #1a253a;
  --glass-border: rgba(180,205,255,.16); --glass-border-strong: rgba(180,205,255,.28);
  --control-border: #7c8da8;
  --text-1: #f4f7fc; --text-2: #c3cfe3; --text-3: #93a4bf; --text-on-accent: #04131f;
  --accent: #22d3ee; --accent-text: #67e8f9; --accent-soft: rgba(34,211,238,.14);
  --violet: #a78bfa; --violet-text: #c4b5fd; --violet-soft: rgba(167,139,250,.14);
  --success: #34d399; --success-text: #6ee7b7; --success-soft: rgba(52,211,153,.14);
  --warning: #fbbf24; --warning-text: #fbbf24; --warning-soft: rgba(251,191,36,.14);
  --high: #fb923c; --high-text: #fdba74; --high-soft: rgba(251,146,60,.16);
  --critical: #f87171; --critical-text: #fca5a5; --critical-soft: rgba(248,113,113,.16); --critical-fill: #b91c1c;
  --focus-ring: #67e8f9; --scrim: rgba(3,7,16,.64);
  --blur-md: 16px; --blur-lg: 24px;
  --radius-md: 14px; --radius-lg: 20px;
  --glass-highlight: rgba(255,255,255,.06);
  --shadow-md: 0 12px 32px rgba(0,0,0,.32); --shadow-lg: 0 24px 64px rgba(0,0,0,.45);
}
:root[data-theme="light"] {
  --bg-canvas: #eef3fa; --bg-canvas-deep: #e4ebf6; --bg-solid: #ffffff;
  --glass-1: rgba(255,255,255,.72); --glass-2: rgba(255,255,255,.84); --glass-3: rgba(255,255,255,.92);
  --glass-fallback-1: #ffffff; --glass-fallback-2: #f8fafd;
  --glass-border: rgba(15,23,42,.10); --glass-border-strong: rgba(15,23,42,.18);
  --control-border: #64748b;
  --text-1: #0b1526; --text-2: #3a4a63; --text-3: #56677f; --text-on-accent: #ffffff;
  --accent: #0e7490; --accent-text: #0e7490; --accent-soft: rgba(14,116,144,.10);
  --violet: #6d28d9; --violet-text: #6d28d9; --violet-soft: rgba(109,40,217,.08);
  --success: #047857; --success-text: #047857; --success-soft: rgba(4,120,87,.10);
  --warning: #b45309; --warning-text: #b45309; --warning-soft: rgba(180,83,9,.10);
  --high: #c2410c; --high-text: #c2410c; --high-soft: rgba(194,65,12,.10);
  --critical: #b91c1c; --critical-text: #b91c1c; --critical-soft: rgba(185,28,28,.09); --critical-fill: #b91c1c;
  --focus-ring: #0e7490; --scrim: rgba(15,23,42,.38);
  --blur-md: 16px; --blur-lg: 24px;
  --radius-md: 14px; --radius-lg: 20px;
  --glass-highlight: rgba(255,255,255,.7);
  --shadow-md: 0 12px 32px rgba(30,41,59,.10); --shadow-lg: 0 24px 64px rgba(30,41,59,.16);
}
/* Shared card recipe (illustrative) */
.glass-card {
  background: var(--glass-1);
  border: 1px solid var(--glass-border);
  border-radius: var(--radius-lg);
  box-shadow: var(--shadow-md), inset 0 1px 0 var(--glass-highlight);
  backdrop-filter: blur(var(--blur-md)) saturate(120%);
  -webkit-backdrop-filter: blur(var(--blur-md)) saturate(120%);
}
@supports not ((backdrop-filter: blur(1px)) or (-webkit-backdrop-filter: blur(1px))) {
  .glass-card, .glass-panel, .glass-navbar, .glass-sidebar, .glass-modal { background: var(--glass-fallback-1); backdrop-filter: none; }
}
```

### 2.5 Ambient background

- Dark: `--bg-canvas` + two very large, soft radial gradients: cyan (`rgba(34,211,238,.10)`)
  top-left and violet (`rgba(139,92,246,.10)`) bottom-right, plus a subtle vertical gradient
  to `--bg-canvas-deep`. Optional 1px grid at 3% opacity on marketing/auth only. No animated
  blobs; no image-heavy backgrounds.
- Light: `--bg-canvas` + pale cyan/violet radial tints (≤ 12% opacity) on white-blue; glass
  surfaces read as frosted white.
- Backgrounds are fixed decorative layers (`aria-hidden`, `pointer-events: none`), not on
  scrolling content containers (avoids blur repaint cost).

## 3. Responsive layout system

### 3.1 Breakpoints

| Name | Min width | Primary layouts |
|------|-----------|-----------------|
| `xs` | 0 | Phones portrait: 4-column content grid, single column, bottom nav, sheets |
| `sm` | 480 px | Large phones: still single column, two-up stat cards allowed |
| `md` | 768 px | Tablets: 8-column grid, 80 px icon rail with flyout, two-column cards, cards instead of dense tables |
| `lg` | 1024 px | Laptops: 12-column grid, full 264 px sidebar, multi-column dashboard, side inspectors |
| `xl` | 1280 px | Desktops: richer 2–3 column layouts, persistent detail panes |
| `2xl` | 1536 px | Wide monitors: content centers at 1440 px; no stretched reading lines |

Grid gutters/margins: mobile 16 px / 16 px margin, 16 px gutter; tablet 20/24; desktop
24/32. Use CSS Grid/Flexbox with `minmax(0, 1fr)` to prevent overflow. Test reflow at 320 CSS
px and 200% zoom (WCAG 1.4.10 / 1.4.4 intent).

### 3.2 Responsive navigation shell

- **Mobile (< 768 px):** top app bar (brand/context title, notifications, avatar). Bottom
  navigation with five items: **Overview**, **Scan** (primary accent action; opens scanner
  chooser sheet), **Investigations** (history/active), **Approvals** (badge count when
  allowed, otherwise hidden), **More** (bottom sheet listing Intelligence, Incidents,
  Agents, Analytics, Awareness, Admin sections role-gated, Settings, Help, theme).
  Bottom nav respects `env(safe-area-inset-bottom)`; touch targets ≥ 48 px. Content has
  bottom padding so the nav never covers actions; page primary actions may use a sticky
  bottom bar above the nav.
- **Tablet (768–1023 px):** 80 px icon rail; tapping/expanding opens a 280 px overlay
  navigation with labels; top bar keeps page title, search, notifications, avatar. Rail
  items have accessible names and tooltips.
- **Desktop (≥ 1024 px):** 264 px `GlassSidebar` with grouped labeled navigation, org
  switcher at top, collapse control (persists preference), theme toggle, help and user menu
  at bottom. `GlassNavbar` 64 px with breadcrumbs, global search/command button, notifications
  and user menu. Main content max 1440 px.

### 3.3 Page scaffolding

Every app page uses: `PageHeader` (eyebrow/breadcrumb optional, title, one-line description,
primary action right on desktop / below title or sticky on mobile), then content sections.
Loading uses layout-matched `LoadingSkeleton`; errors use an inline `ErrorState` with retry
and request ID; empty/filtered-empty use `EmptyState`; permission-denied pages explain which
role is required without leaking data. No blank white screens.

## 4. Component library

Components live in `frontend/components/glass` (primitives) and `frontend/components/domain`
(PhishGuard-specific composites) and are documented in a component gallery route during
development. All accept `className` only as an escape hatch; variants are props. Every
interactive component supports `ref` forwarding where needed and passes through ARIA props.

| Component | Purpose and anatomy | Key variants / states | Accessibility requirements |
|-----------|---------------------|-----------------------|----------------------------|
| **GlassCard** | Tier-1 container for one coherent unit: optional header (title, subtitle, action), body, footer. Radius `lg`, padding 20–24 px, subtle glass border and shadow | `default`, `interactive` (whole card link/button, only when truly clickable), `selected`, `tinted` (risk/info tint ≤ 8%), `loading`; static risk stripe uses icon + label in header, not a bare colored line | `interactive` renders as `<a>`/`<button>` (or contains one primary link) with visible focus; selected state uses `aria-current`/`aria-pressed`; headings follow hierarchy; never trap keyboard on hover-only actions |
| **GlassPanel** | Large section/aside surface with optional title toolbar, sticky header, scroll body, footer. Tier 1; nested tier-2 only for popovers | `default`, `flush` (table/list edge-to-edge), `inspector`, `sticky-toolbar`, `collapsible` (use disclosure pattern) | Uses `<section>`/`<aside>` with `aria-labelledby`; toolbar controls keyboard reachable; no nested scrolling region without `tabindex="0"` and accessible name; scroll contained with `overscroll-behavior: contain` |
| **GlassModal** | Centered dialog/confirm form over scrim + blurred backdrop; header, body, footer actions; sizes 400/560/720 px | `info`, `form`, `confirm`, `destructive-confirm`; mobile becomes bottom sheet/full-height dialog; busy state disables close | `role="dialog" aria-modal="true"`, labelled by title, description via `aria-describedby`; focus trap, initial focus on first meaningful field or Cancel for destructive, Esc closes unless busy, focus returns to trigger; background scroll locked; destructive confirm requires typed target or checkbox for org-wide/irreversible actions |
| **GlassSidebar** | Primary desktop nav / tablet rail / mobile drawer content: brand, org switcher, grouped nav items, role-gated admin section, footer utilities | expanded 264 px, collapsed 80 px; active item, hover, badge counts; mobile drawer hidden by default | `<nav aria-label="Primary">`; active `aria-current="page"`; icon-only has visible tooltip + `aria-label`; skip link before nav; org switcher is a labelled button/menu |
| **GlassNavbar** | Top bar: sidebar toggle (tablet/mobile), breadcrumbs/page title, search trigger, notifications, user menu; mobile brand + title + notifications | desktop 64 px, mobile 56–64 px, sticky with tier-2 glass when content scrolls under; offline/server-degraded banner slot | `<header>`; breadcrumbs in `<nav aria-label="Breadcrumb">` with `aria-current="page"`; icon buttons named; notification count includes visually hidden text; skip-to-content target `#main` |
| **GlassButton** | Action control: optional leading/trailing icon, label, loading spinner | `primary` (accent fill), `secondary` (glass + strong border), `ghost`, `destructive` (critical fill), `link`; sizes `sm 32`, `md 40`, `lg 48`; `loading` with label "Working…" + `aria-busy`; `disabled` explained via helper/tooltip; icon-only square | Real `<button>`/`<a>`; 44×44 px minimum touch area (visual box may be smaller but hit area ≥ 44 px on touch); never icon-only without accessible name; focus ring visible; loading prevents double submit; disabled buttons don't hide critical explanations (use helper text) |
| **GlassInput** | Label, optional description, input/textarea, optional prefix/suffix/icon, helper text, error text. 44 px min height (48 px on mobile forms), radius `md`, solid-ish readable fill | text/email/password/url/search/number/textarea; `default`, `focus`, `filled`, `error`, `success`, `disabled`, `read-only`; password reveal button; count for limited textareas; file dropzone separate composite | Visible `<label for>` always; `aria-describedby` links helper/error; `aria-invalid` on error; errors include icon + text and announced via `role="alert"` or summary; placeholder is example only, never label; autocomplete tokens; keyboard-visible focus; no validation only on blur that clears user input |
| **GlassDropdown** | Menu, popover, select/combobox, filter menu with trigger button and floating tier-2 glass surface | menu, single-select combobox, multi-select with checkmarks, action menu; width ≥ trigger, max-height scroll | Trigger `aria-haspopup`, `aria-expanded`, `aria-controls`; Arrow/Home/End/Escape/Enter handling; roving focus or `aria-activedescendant`; returns focus to trigger on close; clicking outside closes; typeahead for combobox; selected option communicated beyond color |
| **GlassTabs** | Section switching with horizontal tab list; optional counts; URL-synced where tab = meaningful view | underline/pill style, `default`, `with-count`, `scrollable` on mobile | `role="tablist"` with `aria-label`; `role="tab"`, `aria-selected`, `aria-controls`; roving tabindex + Left/Right/Home/End; panel `role="tabpanel"` labelled by tab; horizontal scroll affordance not hidden scrollbar only |
| **GlassBadge** | Compact status/label with optional icon. Tones: neutral, info, accent, success, warning, high, critical, inconclusive/violet | sizes `sm 20 px`, `md 24 px`; removable variant only for filter chips with named remove button | Text always present (no dot-only status); contrast ≥ 4.5:1; not uppercase-only tiny text; icons decorative `aria-hidden`; status changes announced when relevant |
| **RiskIndicator** | PhishGuard risk display: icon, level label, numeric score, confidence/provisional markers, optional one-line meaning, link/tooltip to "Why this score" | sizes `sm` (table/chip), `md` (cards), `lg` (result header); levels low/guarded/suspicious/high/critical/inconclusive; `provisional`; ML unavailable; loading | Icon + text label + score (not color alone); label text reads e.g. "High risk, score 72 of 100, provisional"; meter has text alternative; tooltip/InfoTip keyboard accessible (not hover-only); score meaning reflects coverage |
| **AgentStatusCard** | One agent's live state: name, agent key/version, status badge, current task, plan round, tool-call/time budget usage, latest error summary, link to trace | queued, running, succeeded, failed, skipped, waiting/awaiting_approval; compact and full; pulse only on running status dot (disabled reduced motion) and accompanied by text | `<article>` with `aria-labelledby`; status text announced (not only changing color); time/budget displays use text; errors plain-language with code in tooltip; link has descriptive name ("View URL Investigation trace") |
| **InvestigationTimeline** | Chronological investigation events grouped by phase: icon, title, agent/tool, timestamp, status, expandable details; error entries pinned/labeled; "Load earlier" for long histories | live and replay; filter by phase/agent/errors; empty (queued); terminal states | Semantic `<ol>` with `<time>`; live additions via polite `aria-live` region, not announcing every heartbeat; no auto-scroll hijack; keyboard-accessible details/disclosures; timestamps show absolute + relative, timezone-aware |
| **EvidenceCard** | Evidence summary: type badge, title, source name, observed/collected time, reliability label + meter, summary, expandable structured payload, raw download when available, "cited in decision" marker | types/sources; reliability high/medium/low/unverified; raw available/expired; cited/not cited; compact/expanded; loading | Heading + descriptive metadata; payload shown as escaped text in `<pre>` with copy button (announces copied); reliability has numeric/text label; download link states file type/size; untrusted content never rendered as HTML |
| **ThreatScoreCard** | Final assessment: large score, level label, plain-language meaning ("What this means"), confidence band, coverage, provisional flag, evidence reliability, separate ML probability (or "not available"/"out of scope/OOD"), "What we couldn't check", top contributing factors with evidence links | sufficient / provisional / inconclusive; ML active / OOD / not deployed / disabled; compact vs full | Score + level + meaning in readable text order; separate labels for risk score vs ML probability vs confidence; factor bars have text values; missing evidence is not visually hidden; no animated counting numbers |
| **ResponsiveDataTable** | Data collection with sorting, optional row selection, row actions, pagination/load-more; converts to stacked cards/list below `md` (or container width) rather than shrinking or only horizontal scrolling | desktop table, tablet condensed columns, mobile card list; `loading`, `empty`, `filtered-empty`, `error`, `partial` (some columns unavailable); compact/comfortable density; sticky header | Real `<table>` with `<caption>`, `scope="col"`, `aria-sort`; row actions reachable by keyboard with descriptive names; selection uses labelled checkboxes + "select all" with count; mobile cards preserve label/value pairs; virtualization keeps accessibility (tested) or paginates instead |
| **EmptyState** | Friendly explanation with icon/illustration, title, one or two sentences, primary action and optional docs link | initial (no data), filtered (with "Clear filters"), not-configured (provider), permission-limited, error-adjacent, success-empty (all caught up) | Clear heading; action is a real button/link; not announced on initial page load unless dynamic; honest wording (never fake example data presented as real) |
| **LoadingSkeleton** | Layout-matched placeholder blocks for cards, tables, charts, timeline; `aria-busy` on region + visually hidden "Loading…" text | card, chart, table-row, detail, inline; static shimmer only when motion allowed; timeout to ErrorState after 15 s with retry | `aria-hidden` decorative skeleton; status message via `role="status"` (throttled); respects reduced motion; no fake numbers or realistic fabricated content |

**Supporting composites:** `ThemeToggle`, `OrgSwitcher`, `GlobalSearch` (command palette
opening from navbar; keyboard `Ctrl/⌘+K`), `GlassTooltip`/`InfoTip` (glossary term
explanations; hover + focus + tap accessible), `GlassToast` (polite/assertive by type,
dismissible, auto-dismiss ≥ 6 s and pausable on hover/focus), `GlassDrawer` (detail inspector
on desktop, full-height sheet on mobile), `ConfirmDialog` (built on GlassModal),
`PhaseStepper` (9 phases, text + state icons), `ScannerForm`, `FindingList`, `ProviderStatus`,
`PermissionGate` (UI convenience only; backend remains authority), `CopyButton`, `ErrorState`,
`Pagination`, `FilterBar` + `FilterSheet` (mobile), `ChartCard` (title, context, sample size,
chart/table toggle), `ThreatGraph`, `RiskChart`, `VolumeChart`, `FormErrorSummary`.

## 5. Accessibility standard (WCAG 2.2 AA target)

| Area | Requirement |
|------|-------------|
| Contrast | Text ≥ 4.5:1 (large ≥ 3:1); UI boundaries, icons, chart marks ≥ 3:1; verify over actual translucent composites and both themes; never place essential text directly over ambient gradients without a glass/solid backing that passes |
| Color independence | Severity/status uses icon + label + color; charts use direct labels/dash patterns/legends + accessible table; links underlined or otherwise distinguishable beyond color |
| Keyboard | Every interactive element reachable and operable; logical DOM order; no keyboard traps; skip-to-content link; Escape closes overlays; focus returns to trigger; no hover-only actions; visible focus ring 2 px + 2 px offset |
| Focus (2.4.11) | Sticky headers/sidebars/bottom bars must not fully obscure focused elements; use `scroll-margin-top` and test tabbing through long pages |
| Forms (3.3.x) | Visible persistent labels, instructions before errors, specific error messages, error summary at top, suggestions for correction; don't re-enter already provided info; accessible authentication (no cognitive tests, paste allowed, password managers supported) |
| Target size (2.5.8) | Minimum 24×24 CSS px; our default control height is 40–44 px and touch hit areas ≥ 44×44 px; icon buttons have ≥ 44 px hit areas on touch |
| Dragging (2.5.7) | Graph pan/zoom has button alternatives (zoom in/out/reset, focus node); no drag-only interactions; React Flow keyboard-accessible via node list alternative |
| Status messages (4.1.3) | Live regions for scan submitted, investigation status, approval results, save toasts; polite by default, assertive only for errors that block; no focus theft on background updates |
| Screen readers | Proper landmarks (`header`, `nav`, `main`, `aside`, `footer`), one `h1` per page, logical heading order, ARIA only when semantic HTML is insufficient, accessible names for icon buttons, `aria-current` on active nav |
| Zoom / reflow | Usable at 200% text zoom and 320 CSS px reflow; no loss of content or two-dimensional scrolling for text blocks; tables adapt to cards |
| Motion | `prefers-reduced-motion` respected for all transitions/skeletons/animations; no flashing > 3 times/s; animations never block or delay security workflows |
| Transparency | Solid fallbacks under unsupported blur or reduced transparency; text not placed over busy glass without contrast testing |
| Reduced data | Charts/tables have text summaries and empty/loading/error states; pagination and filter counts announced |
| Language | `lang` attribute on `<html>`; language changes marked; SMS content may be Hindi/Marathi — use appropriate fonts and `lang` spans when language detected |

## 6. UX writing and beginner-friendly patterns

**Voice:** direct, calm, specific, non-judgmental. Explain what was observed, not just a
technical label. Avoid certainty the evidence doesn't support ("likely", "signals",
"we couldn't check" as appropriate). Never say "100% safe" or "guaranteed phishing".

**Result hierarchy for every scan:**

1. **Verdict first:** risk level + score + confidence/provisional + one-sentence meaning.
2. **Why flagged:** top factors in plain language, each linked to its evidence and source.
   Technical detail available via expandable "Technical detail" and InfoTips.
3. **What we couldn't check:** unavailable providers, unverified email auth, sandbox
   disabled, budget exhaustion, unsupported language/file. Never hide this section.
4. **What you should do:** concrete next steps (e.g. "Do not enter credentials or make a
   payment. If you already did, contact your bank/IT team using a number you trust.").
   Response actions appear only if authorized and configured.
5. **Technical evidence:** optional expandable evidence cards, timeline, agent trace.

**Plain-language risk copy**

| Level | Label | One-line description (when evidence sufficient) |
|-------|-------|------------------------------------------------|
| Low | Low risk | "No strong phishing signals were found in the checks completed." (Add "Some checks were unavailable" if provisional/gaps exist.) |
| Guarded | Guarded | "A few weak warning signs were found. Stay cautious and verify the sender or site independently." |
| Suspicious | Suspicious | "Several warning signs were found. Avoid sharing information or making payments until verified." |
| High | High risk | "Strong signs of phishing were found. Do not interact with this content." |
| Critical | Critical risk | "Severe or confirmed malicious indicators were found. Do not interact; follow the recommended response steps." |
| Inconclusive | Inconclusive | "There is not enough reliable evidence yet. Do not treat this as safe." |

**Tooltips and glossary.** InfoTip icons appear next to technical terms (SPF, DKIM, DMARC,
RDAP, redirect chain, homoglyph, UPI collect request, provider verdict, TL;DR of risk score).
Tooltip text is 1–2 sentences with an optional "Learn more" link to the Awareness center.
Tooltips open on hover and focus, dismiss with Escape, and are also available as tap targets
on mobile. Essential explanations are never tooltip-only.

**Onboarding (first-time users).** Dismissible checklist on Overview driven by real state:
verify email → run your first scan (link to scanner chooser) → open the result and read "Why
flagged" → enable MFA (if privileged role) → invite a teammate / configure an integration
(role-gated). No fake sample scans or pre-filled charts. A short guided tour (max 4 steps)
points to navigation, scanner, command center and approval center, can be skipped and is
stored locally. Empty dashboard invites the first scan with a large, clear CTA.

**Sensitive actions.** Cancel investigation, remove member, change role, revoke API key,
disconnect integration, delete organization, approve/reject actions: confirmation dialog
explaining consequences, target name, and reversibility; irreversible/org-wide actions
require typed confirmation or checkbox and step-up MFA. Approve/reject dialogs show the
canonical target/body preview and an optional/required reason. Buttons say what they do
("Block domain", "Reject request") rather than "Yes/No".

## 7. Data visualization, graph and tables

- **Real data only.** Every chart receives data from a documented API; no random or
  hardcoded series. If data is absent or insufficient: `EmptyState` or `insufficient_data`
  message with sample size; never zero-filled fake trend.
- **Chart card anatomy:** title, one-line description, period/sample size, "View as table"
  toggle, optional export. Recharts components use CSS token colors; direct labels or
  legends; no dual axes by default; tooltips keyboard-accessible; gridlines subtle.
- **Risk distribution:** horizontal stacked/bar by level; colors plus patterns or direct
  labels/icons; counts and percentages in a table alternative; provisional/inconclusive
  separated, not merged into low.
- **Volume/trend time series:** line/area for investigation volume and threat types, max 3–4
  series, accessible summary ("Investigations rose from 12 to 28 between …"). Time axis uses
  org timezone with label.
- **Detection performance:** precision/recall/F1/FPR only from labelled feedback; always show
  `n` labelled cases and label coverage; if below minimum sample (e.g. n < 20 for a metric),
  show "Not enough labelled cases yet (n=x)" instead of unstable percentages.
- **Tables vs mobile cards:** ResponsiveDataTable switches below 768 px; pagination 25 rows
  default; filters in a sheet on mobile; active filter chips with clear-all.
- **Threat graph (React Flow):** 65% canvas / 35% inspector on desktop; node types have
  distinct icon + shape + text label; risk encoded by icon/label + colored border; edges have
  legend and are labeled in inspector. Controls: zoom in/out/reset, fit view, search, type
  filters, depth selector, "Open as table/list" (default-accessible alternative). Node cap
  150; "Expand" loads neighbors on demand; never auto-animate layout. On mobile graph is
  secondary tab to a searchable list; tapping an item opens the inspector sheet. Empty graph
  explains that no correlation links have been found yet.
- **Charts/Graph lazy-load** via dynamic import; Recharts/React Flow are client components
  only.

## 8. Required pages and layouts

Route map assumes Next.js App Router. All app pages require authentication and org context;
admin routes are additionally role-gated and show a permission-limited state for other roles.

| # | Page | Route | Layout and key content | Mobile behavior | Primary data |
|---|------|-------|------------------------|-----------------|--------------|
| 1 | Landing | `/` | Public marketing: hero (headline, subcopy, primary "Create account" + secondary "Sign in"), capability grid (URL/email/SMS/QR/file, multi-agent investigation, threat intel, response), "How it works" 5-step loop, trust/security section (permission-gated actions, evidence-backed scoring, tenant isolation — no unverified certifications), honest status ("private platform"), footer with docs/privacy/contact slots. Ambient glass hero only; no fake metrics/testimonials/logos | Single column, sticky simple header with menu sheet, CTAs full-width ≥ 48 px; diagrams become vertical steps | Static content |
| 2 | Auth | `/login`, `/register`, `/verify-email`, `/forgot-password`, `/reset-password`, `/mfa` | Two-panel desktop: brand/trust panel + centered GlassCard form; clear labels, password rules shown before submit, show-password toggle, SSO/MFA challenge where enabled, links between flows. Registration shows organization creation choice (personal workspace default) | Single column with compact brand header; 48 px inputs/buttons; no horizontal scroll; error summary above form | `/auth/*` |
| 3 | Security overview | `/overview` | Greeting + onboarding checklist (if incomplete); KPI row (active investigations, completed in period, pending approvals, open incidents); risk distribution chart + investigation volume chart; "Needs attention" list (pending approvals, investigations with conflicts/errors); recent investigations table; operations snapshot (agent completion, tool success) with sample sizes. Member variant shows own scope and no admin-only widgets | Stacked cards; KPI cards 2-up at ≥ 480 px; charts with table toggle; recent items as cards | `/dashboard/overview`, `/notifications/unread-count` |
| 4 | Investigation Command Center | `/investigations/[id]` | Header: title, artifact type, status badge, RiskIndicator/ThreatScoreCard summary, actions (Cancel, Rescan, Export report — permission-aware). PhaseStepper. Tabs: **Overview** (ThreatScoreCard, decision summary, missing evidence, recommended actions, active approvals), **Agents & tools** (AgentStatusCards, task list, tool execution table with expandable redacted args/results), **Evidence** (filterable EvidenceCards, counts by category), **Report** (structured report + export). Desktop right rail: active agents + budget usage + pending approvals. SSE live updates with "Live/Reconnecting" indicator and manual refresh fallback | Single column tabbed view; sticky compact status header; timeline/evidence cards full width; right rail content becomes sections after Overview; table → cards/sheets; actions in overflow menu; no horizontal page scroll | `/investigations/{id}`, `/status`, `/evidence`, `/events` (SSE), `/report`, `/agents/runs/{runId}/trace` |
| 5 | URL scanner | `/scanners/url` | Shared ScannerWorkspace: left form GlassCard (URL input with example, optional context, "What we check" InfoTips list, submit "Run URL investigation"), right column: "What happens next" steps + "Your recent URL checks" (real, own/org scope). After submit → navigate to Command Center; inline validation for format/length | Full-width form first, 48 px input/button, context collapsible, recent checks below; sticky submit not needed | `POST /scan/url`, `/scan-history?artifact_type=url` |
| 6 | Email scanner | `/scanners/email` | ScannerWorkspace with tabs "Upload .eml" / "Paste email content"; upload dropzone (drag+click, keyboard, camera not relevant; file size/type guidance) or fields for raw email; explanation that missing headers limit SPF/DKIM/DMARC checks; recent email checks | Dropzone large touch target; paste tab textarea; form errors inline + summary | `POST /scan/email` |
| 7 | Message scanner | `/scanners/message` | ScannerWorkspace: channel select (SMS/WhatsApp/RCS/Other), message textarea with character count, sender hint optional, language note (English/Hindi/Marathi supported; others may be less accurate). Tips about not sharing OTPs/PINs in the message text | Textarea comfortable, submit full-width, keyboard type optimized, helper text visible | `POST /scan/message` |
| 8 | QR scanner | `/scanners/qr` | ScannerWorkspace: upload QR image (PNG/JPEG/WebP) and device camera capture (`capture="environment"`) where available; preview; note that only the image is sent and decoded safely; recent QR checks | Large "Take photo" and "Choose image" buttons; preview responsive; manual file selection fallback | `POST /scan/qr` |
| 9 | File analysis | `/scanners/file` | ScannerWorkspace: dropzone for suspicious files with size/type guidance, explicit notice "Files are inspected in an isolated sandbox; encrypted/unsupported files cannot be fully checked"; progress while uploading; recent file checks | Large dropzone, upload progress bar with cancellation, mobile-friendly file picker | `POST /scan/file` |
| 10 | Threat intelligence | `/intelligence` | Tabs/segmented views: Indicators, Campaigns, Providers. Indicators: filters (type, verdict, campaign, date, search), ResponsiveDataTable with type/value/latest verdict/sources/campaign/last seen; row opens inspector with provider verdicts and provenance. Provider strip/list shows configured / not configured / error honestly | Filter sheet, cards instead of table, detail full-height sheet; horizontal tabs scrollable | `/intelligence/indicators*` |
| 11 | Threat relationship graph | `/intelligence/graph` (optional `?root=...`) | Root selector/search (investigation or campaign), depth filter, legend, React Flow canvas + node inspector, "Table view" toggle; empty state explaining no graph yet and link to investigations | List/tree view first with graph tab; inspector as sheet; controls as buttons | `/intelligence/graph/{id}`, `/expand` |
| 12 | Campaign investigations | `/intelligence/campaigns`, `/intelligence/campaigns/[id]` | List: status, confidence, indicator count, first/last seen, linked investigations/incidents. Detail: summary, indicators table, linked investigations, linked incidents, related evidence, "Open graph" CTA; rename/close controls gated; confidence explained via InfoTip | Cards on mobile; detail sections stacked; sticky CTA to graph | `/intelligence/campaigns*`, `/response/actions?incident_id=...` |
| 13 | Agent execution monitor | `/agents` (+ `/agents/runs/[runId]` trace route or inspector) | Header stats from real runs (runs in period, success rate, failure categories). Agent cards grid (version, allowed tools summary, last run, recent run counts) → selecting shows runs table (investigation link, status, duration, tokens/cost where available). Trace view: tasks, ordered tool executions, evidence refs, LLM metadata, errors | Cards single column; runs as list; trace sections stacked with sticky section tabs; no code editor | `/agents`, `/agents/{agentKey}/runs`, `/agents/runs/{runId}/trace` |
| 14 | Incident response center | `/response` | Incident list panel (severity, status, assignee, linked investigation) + detail panel: summary, linked indicators/campaigns, response actions with policy and status, verification results, request action dialog. "Create incident" from investigation or here; status change forms | List → detail navigation (back button); actions sheets; destructive/approval-sensitive actions clearly routed to approval | Incidents API (Phase 5), `/response/actions*` |
| 15 | Approval center | `/approvals` | Split master-detail: queue of pending approvals (action type, target, risk context, requester, time remaining) + detail: why requested, evidence summary, canonical target/body preview ("What will change"), policy, requester (cannot equal approver), expiry; Approve / Reject buttons open confirmation dialogs with reason; step-up MFA prompt if required. Tabs: Pending, History (approved/rejected/expired) | List first, detail full screen/sheet; sticky decision bar with 48 px buttons; disabled with explanation if user lacks role or is requester | `/response/actions?status=awaiting_approval`, `/approve`, `/reject` |
| 16 | Scan history | `/history` | Search + filter panel (artifact type, status, risk level, date range; persisted in URL params), ResponsiveDataTable: artifact preview (redacted), type, status, risk, created/completed, actions (Open). Cursor pagination. Export not in v1 | Filter sheet + active chips; cards show preview, status, risk, date; "Open" full-width link | `/scan-history` |
| 17 | Security analytics | `/analytics` | Period selector (7/30/90 days); section tabs: Detections (labelled precision/recall/F1/FPR with n + label coverage, otherwise insufficient-data cards), Investigations (completion, p50/p95 latency, budget exhaustion, cost), Agents (runs, success, tool success, evidence coverage, failures), Operations (provider health, approvals turnaround, verification). Each ChartCard has table toggle and notes; definitions via InfoTip | Tabs scrollable; charts full width with table toggle; KPIs 2-up; filters sheet | `/organizations/{orgId}/analytics/*` |
| 18 | User management + Admin dashboard | `/admin`, `/admin/members`, `/admin/logs` | `/admin`: admin home with member counts, integration status summary, rule counts, recent audit entries, system health (sanitized). `/admin/members`: invite dialog (email, role with descriptions), members table (name/email, role, MFA status, last active, actions), pending invitations, role change dialog explaining permissions, remove confirmation; last-owner protection explained; tabs for Members/Invitations. `/admin/logs`: tabs **Detection logs** (org-wide rule/model/provider/tool execution log with filters) and **Audit logs** (security actions, actor, resource, time; export) | Cards for members/log rows; actions in bottom sheet; invite/role dialogs full-height sheets; admin nav accessible from More | `/organizations/{orgId}/members*`, `/invitations*`, `/detection-logs`, `/audit-logs*`, `/system-health` |
| 19 | Organization management | `/admin/organization` | Org profile (name, timezone, plan/usage read-only), data retention settings within allowed bounds with plain explanations, notification defaults, danger zone: schedule organization deletion (owner-only, typed confirmation + step-up, 30-day grace with cancel). Members see read-only or permission-limited state | Single column; sticky save button per section; danger zone clearly separated | `/organizations/{orgId}`, `/usage`, `/deletion` |
| 20 | Integrations and settings | `/settings` with tabs Integrations, Detection rules, API keys, Notifications, Appearance | Integrations: provider cards grouped Threat intelligence / LLM / Email / Response connectors, each status badge (Configured / Not configured / Error / Disabled), license note, last check; Configure drawer with write-only secret inputs (never displayed back), non-secret fields, Test connection button showing real result. Detection rules: system rules read-only + org rules table, create/edit drawer with test panel. API keys: list + create (secret shown once) + revoke. Notifications: preferences. Appearance: theme, reduce visual effects, density | Tabs scrollable; provider cards stacked; configure form full-screen sheet; test result inline toast + status; destructive actions confirmed | `/organizations/{orgId}/integrations*`, `/detection-rules*`, `/api-keys*`, `/users/me/*` |
| 21 | Security awareness center | `/awareness` | Intro + topic cards (phishing email, smishing/UPI, QR/quishing, lookalike domains, attachments, safe browsing, what to do if hooked). Guide pages/accordions with annotated real-looking (clearly marked educational) examples, glossary, downloadable checklist, short quiz with immediate explanations and local-only score (no fake account analytics) | Single column, readable 16 px text, collapsible sections, touch-friendly quiz options | Versioned static `content/awareness/*` (no API required) |

**Not-found / error pages:** custom 404 inside shell (or public for logged-out), 500 with
request ID, offline/service-unavailable banner, session-expired modal preserving form
context where safe. Maintenance mode page with honest status; never show stale/fabricated data.

## 9. Performance guidance for glass UI

- Only apply `backdrop-filter` to a bounded number of large surfaces per viewport; avoid it
  on table rows, chips, badges, chart tooltips, each graph node, or elements that move
  during scroll. Cap visible glass layers; use `contain: paint`/`isolation` carefully.
- Mobile (≤ 767 px): reduce blur radius, remove blur on the bottom nav (use solid fallback
  with border) and on stat cards; give the option "Reduce visual effects" in Appearance.
- Backgrounds use CSS gradients (no large images/videos). Icons are tree-shaken inline SVG
  (Lucide-style set) with `aria-hidden` by default. Fonts are self-hosted variable WOFF2 with
  `font-display: swap` and preload for primary UI face only.
- Code-split React Flow, Recharts and heavy drawers via `next/dynamic`; keep initial app
  shell JS small. Prefetch the Command Center route on scanner submit. Paginate/virtualize
  long lists; graph node cap; debounce search/filters; cache server data appropriately with
  explicit invalidation after mutations and SSE events.
- Respect `Save-Data`/slow connection by falling back to no blur where feasible; never let
  visual effects block scanning/approval controls.

## 10. Design acceptance checklist (per page/PR)

- [ ] Uses tokens only; dark and light themes both visually reviewed.
- [ ] Desktop (1440, 1280), tablet (768), mobile (390, 360) and 320 CSS px reflow checked; no unintended horizontal scroll.
- [ ] Loading, empty, filtered-empty, partial/unavailable, error, success and (where applicable) running/awaiting-approval/cancelled states implemented with real-data semantics.
- [ ] Keyboard-only traversal works; focus visible; overlays trap/restore focus; Escape behavior correct; skip link works.
- [ ] axe automated checks pass; contrast checked on real glass composites in both themes; severity not color-only.
- [ ] `prefers-reduced-motion` and blur-unsupported/reduced-transparency fallbacks verified.
- [ ] Touch targets ≥ 44 px on mobile; forms have visible labels, helpful errors, error summary.
- [ ] Charts have table/text alternatives, sample sizes and honest insufficient-data states; no invented numbers.
- [ ] Sensitive actions use confirmation dialogs (and step-up where required); destructive copy names the target and consequence.
- [ ] No fabricated activity, provider success, agent progress, metrics or testimonials anywhere.
- [ ] Screenshots or Playwright checks attached to the PR; component gallery updated for new components.

## 11. UI delivery order

1. **Phase 1:** tokens (dark/light), typography, background, GlassCard/Panel/Button/Input/Badge/Modal/Dropdown/Tabs, shell (Sidebar/Navbar/bottom nav), EmptyState/LoadingSkeleton, landing, auth, onboarding shell, settings foundation.
2. **Phase 2:** ScannerWorkspace + five scanners, RiskIndicator/ThreatScoreCard, EvidenceCard, history, overview charts, analytics foundations, integrations/rules admin, awareness content.
3. **Phase 3:** Command Center, AgentStatusCard, InvestigationTimeline, ResponsiveDataTable, SSE live regions, agent monitor/trace.
4. **Phase 4:** Threat graph (React Flow + accessible fallback), indicator/campaign pages, reports.
5. **Phase 5:** Approval center, Incident response, confirmation + step-up flows, audit log view, notifications.
6. **Phase 6:** performance tuning of blur/charts/graph on low-end mobile, reduced-effects mode, final accessibility audit and screenshot regression set.
