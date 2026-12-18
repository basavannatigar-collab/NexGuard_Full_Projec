# NexGuard — Design System & UI Architecture

## 1. Stack & Design Plugin Lineage

NexGuard's frontend is a zero-build vanilla HTML/CSS/JS SPA (`Frontend/index.html`, `style.css`, `fx.css`, `fx.js`, `app.js`, `config.js`) compatible with both Flask static serving and `$0` Vercel static hosting (`outputDirectory: "Frontend"`).

The visual layer integrates three installed design plugins adapted to vanilla CSS/JS:
- **UI/UX Pro Max (`liquid-glass`)**: Adaptive translucent navigation material, dark/light polarity tokens, `prefers-reduced-transparency` / `prefers-reduced-motion` safeguards, `>= 4.5:1` text contrast, and `>= 44px` touch targets.
- **VengeanceUI (`SpotlightNavbar`) + React Bits (`GlassSurface`, `PillNav`)**: Pointer-tracking radial spotlight (`--spotlight-x`, `--spotlight-y`) inside `#nav` plus a spring-physics sliding glass mover pill (`.nav-mover`) tracking active, hovered, and keyboard-focused links.
- **MotionSites Web Builder (`references/craft.md`)**: Consistent frosted surface tokens with specular top highlights (`inset 0 1px 0`), pill action buttons (`border-radius: 999px`), subtle SVG fractal-noise hero grain (`0.038` opacity), and restrained transitions that avoid live `backdrop-filter` blur on long scroll grids.

## 2. Color & Liquid-Glass Tokens (`Frontend/style.css`, `Frontend/fx.css`)

### Dark Theme (`:root`, default)
- Background: `--bg: #0b0f17`, `--bg-2: #0f1521`
- Text hierarchy: `--text: #e8edf4`, `--muted-2: #b9c2d2`, `--muted: #9aa4ba`
- Semantic accents: `--accent: #22c55e`, `--info: #7dd3fc`, `--warn: #d29a3a`, `--danger: #ef4444`
- Liquid glass chrome: `--lg-topbar-bg`, `--lg-pill-bg` (`rgba(24,34,54,.78)` -> `rgba(13,19,32,.72)`), `--lg-mover-bg` (emerald/cyan translucent wash with specular top highlight), `--lg-mover-border`, `--lg-card-bg`, `--lg-card-border`.

### Light Theme (`body.theme-light`)
- Background: `--bg: #f1f4f7`, `--bg-2: #f8fafc`, `--panel: #ffffff`
- Text hierarchy: `--text: #15283e`, `--muted-2: #334155`, `--muted: #4b5e74`
- Semantic accents: `--accent: #15803d`, `--info: #0369a1`, `--warn: #a16207`, `--danger: #b91c1c`
- Light-mode liquid glass keeps high-contrast active text (`#0f291c`) over light frosted pills.

### Risk & Verdict Palette
- `LOW` (`--risk-low`), `MEDIUM` (`--risk-medium`), `HIGH` / `CRITICAL` (`--risk-high`), `UNDETERMINED` (`--risk-undetermined`). Always paired with text labels (`Threat detected`, `Warning signs found`, `No detection`, `Could not confirm`) rather than relying on color alone.

## 3. Typography & Hierarchy

- Display & headings: `Manrope` with `"DM Sans"` fallback; tight negative tracking on hero display headings (`clamp(42px, 6.2vw, 78px)`, `line-height: 1.02`, `letter-spacing: -0.036em`).
- Body copy: `DM Sans` (`15px` desktop base, `1.6` line-height).
- Hashes, diagnostics IDs, and plain-text report drafts: `ui-monospace, SFMono-Regular, Consolas, monospace`.

## 4. Navigation Bar, Hero & Component Craft

- **Sticky Liquid-Glass Header (`.topbar`)**: `70px` height (`66px` at `<= 1180px`) with `backdrop-filter: blur(22px) saturate(1.75)` and opaque `var(--panel)` fallback when `prefers-reduced-transparency: reduce` is enabled.
- **Sliding Pill Mover (`fx.js: liquidNavMover`)**: Uses a `requestAnimationFrame` spring (`k = 0.24`, `damp = 0.72`) animating `transform: translate3d(...)` and pixel width on `.nav-mover`. Automatically hides on mobile drawer breakpoints (`<= 900px`) and secondary routes outside `#nav` (`#support`, `#privacy`), and snaps directly when `prefers-reduced-motion: reduce` is active.
- **Hero Canvas (`app.js: heroVisual`)**: Draws interactive network nodes, radar sweeps (`--info`), live traveling packets (`--accent`), and a pulsing shield badge paused automatically when offscreen (`IntersectionObserver`) or when switching tabs.
- **Scanner Drop Zones & Coverage Grid**: Dashed specular drop bays with `.drop-zone:focus-within` rings, explicit per-route limits (`#fileDropLimit`, `#apkDropLimit`, `#qrDropLimit`), per-engine status badges, and inline feedback controls.
