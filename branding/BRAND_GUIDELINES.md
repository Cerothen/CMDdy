# CMDdy Brand Guidelines

**Identity version:** 1.0  
**Product name:** `CMDdy` (exact capitalization)  
**Pronunciation:** “Command-y”  
**Product description:** A self-hosted management and monitoring interface for a Caddy-based reverse proxy environment.

## 1. Brand positioning and voice

CMDdy is an approachable command center for building, controlling, and observing reverse proxy infrastructure. It supports both homelab administrators and professional deployments. The brand should read as **competent, modern, technical, and quietly playful**.

CMDdy is an independent application, **not an official Caddy project product**. Never use the Caddy logo or wording that implies endorsement or affiliation.

### Approved naming

- Always use **CMDdy** in UI, documentation, filenames, releases, and promotion.
- Do not use `CMDdy` with a hyphen, space, different capitalization, or an alternate expansion.
- It is pronounced “Command-y,” not “C-M-D-d-y.”

### Taglines and supporting copy

The **approved primary logo has no written tagline**. Three small swept triangular wedges beneath the wordmark act as its visual signature. That is an intentional design decision made during review.

The earlier proposed *“Build. Control. Monitor.”* was **not selected** and should not be used as part of the approved lockup unless deliberately reapproved.

Approved descriptive copy for web pages, documentation, and product listings—not printed into the logo:

> A unified command center for your Caddy server.

Optional longer explanation:

> Configure, secure, and monitor your Caddy-based reverse proxy environment from one self-hosted interface.

## 2. Logo construction

The symbol consists of two distinct vector groups:

1. **Outer vanes:** Six broad clockwise-swept, separated geometric triangular forms create a softened hexagonal silhouette. Five use the primary teal and the upper-right element uses coral.
2. **Inner network:** Four dark nodes joined in a diamond arrangement represent connected services and centralized routing.

The custom **CMDdy** wordmark uses heavy, squared command-style lettering, with angular bevelled cuts on `CMD` and matching lowercase `dy` in coral. Three small wedges—navy, teal, coral—sit underneath the name with their long straight edges aligned at the top.

These features are part of the approved design. Do not remove the underline wedges or add the discarded colored dots and horizontal line from earlier concepts.

### Master source

- `source/master-vector.svg`: editable vector master using path geometry.
- `source/approved-reference.png`: the approved reference image retained for fidelity checks.
- `source/build_assets.py`: reproducible tracing, exporting, and packaging helper.

**Important:** The wordmark is stored as vector outlines rather than a font dependency. It remains editable in vector software, but is not live text. Do not substitute a typeface for the outlined wordmark in an official logo.

## 3. Logo clear space and sizes

Use **X = one inner network node diameter** as the clear-space reference. Maintain at least **1 X** around the combined logo and at least **0.5 X** around the standalone icon. Avoid placing UI controls, decorative patterns, or other words inside this zone.

| Asset | Recommended minimum | Usage |
|---|---:|---|
| Full horizontal lockup | 220 px wide | Site headers, README banners, app login headers |
| Standalone symbol | 24 px wide | Sidebars, shortcuts, app navigation |
| Favicon | 16 × 16 px | Browser tab only; icon without wordmark |
| Documentation cover | 320 px wide | Use SVG where possible |
| Animated loading icon | 48 × 48 px | Use SVG for responsive scaling |

At small sizes, always use the icon-only export. Do not shrink the combined lockup into a tiny square. The `16` and `32` pixel PNGs are antialiased exports from the same vector geometry.

## 4. Approved logo variants

| Variant | File | Surface |
|---|---|---|
| Primary full colour | `logos/svg/logo-primary.svg` | Transparent; optimized for white or very light backgrounds |
| Light surface | `logos/svg/logo-light.svg` | White and light-grey surfaces |
| Dark surface | `logos/svg/logo-dark.svg` | Dark navy, dark grey, or deep brand surfaces |
| White monochrome | `logos/svg/logo-monochrome-white.svg` | Dark photographic or colored backgrounds |
| Black monochrome | `logos/svg/logo-monochrome-black.svg` | High-contrast light-background use |
| Teal monochrome | `logos/svg/logo-accent.svg` | Single-colour applications |
| Standalone icon | `logos/svg/logo-icon.svg` | App icon, favicon, loading fallback |
| Dark-surface icon | `logos/svg/logo-icon-dark.svg` | Dark backgrounds |
| Combined icon and wordmark | `logos/wordmarks/cmddy-lockup.svg` | The approved primary lockup |
| Wordmark with signature | `logos/wordmarks/cmddy.svg` | Narrow spaces where the symbol is already visible nearby |

All SVG variants have an **actual transparent background** and the **same traced geometry**. Only fill colours change. The PNG dark and light exports include a solid presentation background; the transparent PNG does not.

### Incorrect usage

- Do not stretch, skew, crop, spin, or rearrange the **static** logo.
- Do not rotate the icon's components in a static logo; rotation is reserved for the loading animation.
- Do not recolour individual vanes arbitrarily or change the single coral vane's initial position.
- Do not place the dark navy wordmark on a dark surface; use `logo-dark.svg`.
- Do not add shadows, glow, texture, gradients, outlines, or terminal prompt characters.
- Do not place text inside the standalone symbol.
- Do not replace the three small under-wordmark wedges with a written tagline.
- Do not mimic the Caddy project's own visual identity or imply official affiliation.

## 5. Color system

### Brand identity colors

| Token | HEX | Role |
|---|---|---|
| Deep ink navy | `#0A354C` | Primary wordmark on light backgrounds, center network, signature wedge |
| Route teal | `#01879B` | Five outer vanes, signature wedge, primary brand accent |
| Signal coral | `#DE535E` | One outer vane, `dy` lettering, signature wedge |
| Midnight | `#0B1422` | High-contrast dark background |
| Brand navy | `#14283F` | Alternative dark brand background |
| Ivory | `#F5F2E9` | Dark-surface wordmark and inner network |
| Light teal | `#4CB9C9` | Dark-surface outer vanes |
| Light coral | `#FF8273` | Dark-surface `dy` and highlighted vane |

### Interface palette (suggested application UI tokens)

These support the brand but do not change the approved logo fills.

| Role | Light theme | Dark theme |
|---|---|---|
| Page background | `#F5F8FA` | `#101B29` |
| Elevated surface | `#FFFFFF` | `#1A2938` |
| Primary text | `#0A354C` | `#F5F2E9` |
| Secondary text | `#496576` | `#B8CCD5` |
| Border / divider | `#D4E1E7` | `#385062` |
| Primary interactive | `#087D94` | `#4CB9C9` |
| Hover | `#05677A` | `#76CFD9` |
| Active / selected | `#075C70` | `#9DDCE3` |
| Focus ring | `#0C7495` | `#76CFD9` |
| Success | `#17795D` | `#54C89C` |
| Warning | `#975A08` | `#F4C267` |
| Error | `#B53D4A` | `#FF8994` |
| Information | `#176F9E` | `#75C8EC` |

Use the light palette for white/light-grey surfaces and the dark palette for navy/charcoal-grey surfaces. On medium-grey backgrounds where neither variant has strong contrast, place the mark in a solid white or midnight container with adequate clear space.

Ensure body text and interactive states meet appropriate contrast standards in the final UI. Treat these as design tokens to validate in actual screens—not as a guarantee that every arbitrary text/background combination is accessible.

## 6. Typography

**Logo:** Custom outlined, squared, angular CMD-style wordmark; always use the SVG artwork.

**Recommended UI family:** `Inter`, `IBM Plex Sans`, or a well-rendered system sans-serif fallback. Use normal text weights for information density and semibold for section headers.

**Recommended code family:** `IBM Plex Mono`, `JetBrains Mono`, or a system monospace stack for configuration snippets, logs, hostnames, and ports.

These are recommendations, not bundled font dependencies. The logo's SVG files do not require font installation.

## 7. Application icon and favicon

Use the standalone six-vane / four-node icon, **without** the CMDdy lettering or the three signature wedges. The icon is centered in a square view box with even padding.

Included exports: `16`, `32`, `48`, `128`, `256`, and `512` pixels, plus a multi-resolution `favicon.ico` and an editable `logo-icon.svg`.

For a platform shortcut or PWA, let the operating system or browser provide its own rounded-square mask. Do not bake a proprietary OS-specific decoration into the core icon. SVG scales cleanly for high-DPI screens.

## 8. Loading animation

### Motion design

- Outer six vanes: **clockwise, 12 seconds per rotation**.
- Inner four-node network: **counterclockwise, 6 seconds per rotation**.
- Both use continuous **linear** motion.
- The combined cycle repeats perfectly after **12 seconds**, making an efficient seamless GIF possible.

The original 12s / 7s suggestion was adjusted to 12s / 6s because these timings share a 12-second loop boundary while retaining independent, different speeds.

The production `animation/loading.svg` is self-contained, transparent, and contains two named groups: `#outer-vanes` and `#inner-network`. Its CSS uses independent rotations. `prefers-reduced-motion: reduce` disables both animations and leaves a fully legible static symbol.

### Usage

```html
<img src="animation/loading.svg" alt="Loading" width="64" height="64">
```

`animation/loading.css` contains equivalent styles for **inline SVG** embedding. The standalone `loading.svg` already includes its CSS and needs no external stylesheet. `animation/demo.html` shows the spinner on different surfaces.

`animation/loading.gif` is a convenient compatibility fallback. Prefer the SVG for production because it is resolution independent, supports true alpha transparency and reduced motion, and does not require continuously decoding raster frames.

## 9. File layout

```text
branding/
├── logos/
│   ├── svg/                  # Primary, surface variants, monochrome, standalone icons
│   ├── png/                  # Primary transparent, dark/light, icon, favicon
│   └── wordmarks/            # Wordmark alone and complete lockup
├── animation/                # SVG, CSS, HTML demo, GIF
├── previews/                 # Dark, light, brand, three-surface comparison
├── icons/                    # PNG sizes and favicon.ico
├── source/                   # Reference image, editable vector, reproducible builder
├── README.md
└── BRAND_GUIDELINES.md
```

## 10. Rebuild and quality assurance

Use the provided, already-generated SVGs as production assets. If you need to regenerate all exports from the original approved reference, install **Python 3, Pillow, NumPy, SciPy, Matplotlib, and Inkscape**, then run from the `branding` directory:

```bash
python3 source/build_assets.py
```

This rebuilds clean standalone SVG path objects with no embedded bitmap, then renders the matching PNGs and animation assets. It retains the original letter shapes, six outer pieces, four connected nodes, and three signature wedges across each variant. Minor subpixel changes from tracing and flat-colour vectorization are expected; the included approved raster is the visual reference for future revisions.

Before a production release, test the `16px` favicon in actual tabs, review the logo against the application's light and dark surfaces, and verify the SVG loader in the browsers you support.

