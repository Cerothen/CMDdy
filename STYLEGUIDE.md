# CMDdy UI Style Guide

Rules for every page and dialog of the web UI, so new features look and behave like the
rest. The UI is vanilla JavaScript (`frontend/static/js/app.js`) and CSS
(`frontend/static/css/app.css`) with no build step. Shared helpers live in the
"Shared UI primitives" section of `app.js`; their styles are at the end of `app.css`.

> **Sites & Routes** (host list, host and route editors) is not yet aligned with this
> guide. Don't restyle it as a side effect of other work.

## 1. Page Hierarchy

| Level | Use for | Markup / helper |
| --- | --- | --- |
| **Tab** | A distinct feature or plugin domain (Caddy vs SSH Tunnel). | `CATEGORIES` entry in `app.js` (`k`, `l`, `help`, `feat`, `plugin`) |
| **Card** | A functional group inside a tab (Supervisor, Live Logs). | `<div class="card">` with `.card-header` + `<h3>`; `foldCardHtml()` when it can fold |
| **Boxed section** | One configuration goal inside a card. | `sectionHtml()` → `<fieldset class="fieldset"><legend>` (pattern: Monitoring › Health Checks) |
| **Field** | One setting. | `.form-group` > `<label>` + control; `.form-row` for side-by-side fields |

- Tabs show status as a **coloured dot only**: `<span class="tab-dot dot-ok|dot-warn|dot-err">`. No text badges on tabs.
- A **warning banner** at the top of a tab appears only when a prerequisite is missing (plugin not in the running Caddy, GeoIP database missing). Use `tabPluginBanners()` / `info-banner warn-banner`.
- Tab bars scroll sideways on small screens (`.settings-tabs`); they never wrap.
- Cards fold (`foldCardHtml`) when their content is long or secondary: logs, history, recently sent, danger zones. The open state is remembered.
- Badges are fine on card, section and field headers.

## 2. Casing & Acronyms

**Proper Case** for tab, card, section and field labels: capitalise every word except
connecting words (a, an, the, and, but, or, nor, for, so, yet, as, at, by, in, of, on, to,
up, via, per, vs, from, with, into, over, than) unless first or last. Words after a hyphen
are capitalised (`Two-Factor Sign-In`).

Keep technical and brand casing: SSH, TLS, SSL, API, IP, IPv4, IPv6, TTL, DDNS, URL, URI, DNS, DNS-01, HTTP,
HTTPS, TCP, UDP, L4, WAF, JSON, YAML, PEM, CIDR, SNI, ALPN, ACME, CA, OIDC, SAML, SSO,
TOTP, LAN, ID, IdP, UI, GeoIP, GeoLite2, MaxMind, SQLite, Caddyfile, CMDdy, CrowdSec,
Coraza, SecLang, xcaddy, and the lowercase names **fail2ban**, **caddy-security**,
**caddy-l4**. The full list is `PC_KEEP` in `app.js`; `window.cmddyProperCase(text)`
applies the rule (the UI tests use it as a lint).

Labels are short names. Explanations, units of meaning, examples and the Caddyfile
directive name go into the field's ⓘ popover, not the label:

```html
<label>Restart Attempts <button type="button" class="info-btn" data-info="Before giving up. 0 = unlimited." ...>&#9432;</button></label>
```

Body text, hints, buttons, toasts and dialog messages stay in sentence case.

**Translations**: `translations.psv` keys are the English text. Lookups ignore letter
case, so re-casing a label keeps its translation; a reworded label needs its psv row
renamed (then `go run ./frontend/i18n`).

## 3. Theme Tokens

Never write a literal colour (hex, `rgb()`, named colours) in component CSS or in markup
built by `app.js`. Use these tokens; every one of the 17 themes defines them.

| Role | Tokens |
| --- | --- |
| Surfaces | `--bg`, `--bg-elevated`, `--card`, `--card-hover`, `--input-bg`, `--code-bg`, `--overlay`, `--row-hover`, `--selected-bg`, `--surface-popover` (opaque: popovers, menus, sticky columns) |
| Text | `--text`, `--text-muted`, `--code-text`, `--on-accent` (text on accent buttons), `--on-danger` |
| Lines | `--border`, `--border-hover`, `--danger-line`, `--warning-line`, `--info-line` |
| Action | `--accent`, `--accent-hover`, `--accent-soft` |
| Status | `--success` (= accent), `--danger`, `--danger-soft`, `--warning`, `--warning-soft`, `--info`, `--info-soft`, `--pending`, `--pending-soft` |
| Charts | `--ch-grid`, `--ch-axis`, `--ch-ink`; series via `CH.blue/aqua/warn/crit/good/alt` (read from tokens) |
| Shape | `--radius`, `--shadow`, `--touch` (36px minimum touch target) |

Tints: `color-mix(in srgb, var(--token) N%, transparent)`. New tokens go on `:root` (and
`[data-theme="light"]` when they differ). Exceptions, commented in `app.css`: the white
background behind 2FA QR codes and the switch knob. A UI test fails on any other literal
colour in `app.css`.

## 4. Components

| Helper | Purpose |
| --- | --- |
| `infoHtml(text)` / `.info-btn[data-info]` | ⓘ popover beside a label; opens on hover and on click/tap; Esc or outside click closes. |
| `sectionHtml({title, info, badge, body})` | Boxed section. |
| `foldCardHtml({id, title, sub, badge, open, body, actions})` | Card that folds to a title bar; state remembered per id. |
| `select[data-search]` | Searchable select. Use for every select filled from data (hosts, certificates, providers, portals, templates). The native `<select>` keeps the value, so `el.value` and `change` work as usual. |
| `pickerHtml(id, items, selected, opts)` + `bindPicker(root, id)` | Searchable multi-select with chips (the GeoIP country picker's look) for picking many items from a long list (hosts, hostnames) instead of a wall of checkboxes. `opts.custom` (validator.js `isFQDN` options) lets users type entries that are not listed. Read with `pickerValues(root, id)`. |
| `.seg` with `.seg-btn[aria-pressed]` | One of 2 to 4 short choices that applies at once (Requests: All, Public, LAN). In forms use a select. |
| `input[type=password]` | Gets a show/hide toggle automatically (`data-nosecret` to opt out). |
| `copyHtml(value)` / `input[readonly][data-copyable]` | Copy-to-clipboard button. Use on read-only paths, IPs, endpoints, tokens, fingerprints. |
| `timeHtml(ts, text)` | Timestamp: local time shown, full local and ISO date-time on hover. |
| `badgeList(items, {max: 4})` | Up to 4 badges and a `+ N More` badge listing everything. |
| `menuHtml(id, items, label, text)` | Row overflow menu (`⋯`), or a labelled menu button in a dialog footer when `text` is given. Group with `{ sep: true }`; items with `danger: true` always go last, red, after a divider. The menu floats above scrolling tables. |
| `confirmAction(message, {target, danger, ok, alt})` | The one confirmation dialog. Every destructive action uses it and names the item with `target`. `alt` adds a second way to go on (resolves `'alt'`). |
| `skeletonHtml('table'|'card'|'form', rows)` | Layout-shaped loading placeholder instead of a spinner or "Loading...". |
| `loadingCoverHtml()` | Last child of a `.loading-box`: CMDdy's animation over the box while it has `is-loading`. For cards that can load slowly; the card and its old content stay in place. |
| `emptyHtml(text, cta)` | Empty state with a clear next step. |
| `pagerHtml(id, page, pages, total)` + `bindPager()` | Pagination for long lists (logs, bans, history). |
| `Toast.show(msg, type)` | Feedback for every async mutation: `success`, `error`, `warning`, `info`. |
| `trackDirty(form)` / `leaveDirty()` | Unsaved-changes prompt before navigation and unload. |

Async buttons: any button that triggers a POST/PUT/DELETE is disabled with a spinner
until the request ends (automatic, via `API.request`). Don't build your own.

## 5. Forms & Validation

- Use **validator.js** (vendored, `window.validator`) for any value it can check:
  `isIP`, `isIPRange`, `isFQDN`, `isURL`, `isPort`, `isEmail`, `isInt`, `isJSON`,
  `isISO31661Alpha2`, ...
- Declare rules, don't write check functions. Either add an entry to `INPUT_RULES` in
  `app.js` (`sel`, `v`, `opts`, `list`, `allow`, `alt`, `port`, `strip`, `msg`) or put it
  in the markup:

  ```html
  <textarea data-v="isIP|isIPRange" data-v-list="lines" data-v-allow="private_ranges"
            data-v-msg='Not an IP address or CIDR range: "{item}"'></textarea>
  ```

  `|` means any one method may accept the value; `data-v-list` is `lines`, `comma` or
  `space`; `data-v-opts` is JSON keyed by method.
- Where validator.js has nothing, use **only HTML constraints**: `required`, `min`, `max`,
  `step`, `pattern`, `maxlength`, input `type`. Textareas can't use `pattern`; use
  `data-v` or leave free text to the server.
- Errors appear beneath the field (`.field-error`, `aria-invalid`). A failed save stops,
  scrolls to and focuses the first wrong field.
- Number inputs always carry `min`, `max` and `step`.

## 6. Field Affordances

- ⓘ for any supplementary explanation (see §2).
- Show/hide on every secret; copy on every read-only identifier.
- IPs, ports, domains, paths, hashes and keys use monospace (`.mono`, `code-input`;
  table cells holding addresses or hashes get it automatically).
- Timestamps via `timeHtml`.

## 7. Tables

- Wrap every table in `.table-wrap` (scrolls sideways on small screens).
- Toolbar: search/filter left, primary create button (`+ Add ...`) right, in the card
  header or `.table-toolbar`. Tables with 10+ rows get a filter box automatically
  (`data-nofilter` to opt out).
- **Bulk selection only when the table has bulk actions** (today: Certificates in Storage,
  Caddy Binaries). Then a leading checkbox column and a bulk bar shown when 1+ rows are
  checked. Otherwise no checkboxes.
- Linked items (hosts using a certificate, plugins in a build) use `badgeList`.
- Last column = row actions: 1–2 inline buttons, the rest in `menuHtml`. It is sticky and
  opaque (`.col-actions`, applied automatically when every row ends with buttons).
- Long lists paginate; empty tables show `emptyHtml`.

## 8. Responsive

- Breakpoints: **640px** (phones: one column), **820px** (off-canvas sidebar), **1100px**
  (tablets).
- `.form-row` fields wrap to one column on phones.
- Dialogs and popovers stay within `95vw`.
- Touch targets are at least `--touch` (36px) on coarse pointers: buttons, checkboxes,
  ⓘ buttons, menu buttons.
- Mobile sidebar: closed, the page scrolls normally (browser bars can fold away); open,
  the drawer and backdrop are fixed at `100dvh`, the drawer scrolls itself
  (`overscroll-behavior: contain`) and the page is locked until it closes.
- Dashboard: widgets live on a GridStack.js grid (vendored): 12 columns, 6 on tablets, 1
  on phones. New widgets are added to `DASH_WIDGETS`.

## 9. Feedback & Performance

- Skeletons, not full-page spinners (`loadingCoverHtml()` for a card with a slow query). Keep the loaded layout's height to avoid jumps.
- Heavy views (logs, request history, charts, editors) load their data when opened.
- Every destructive action goes through `confirmAction` with the item's name.
- Every async mutation ends with a toast. Toasts sit just below the title bar while it is in view, never over it.

## 10. Checklist for New UI (humans and agents)

1. Placed in the right tab → card → section; no new top-level page without a reason.
2. Headers and labels in Proper Case with acronyms kept; explanations in ⓘ.
3. No literal colours; only tokens from §3.
4. Dynamic selects have `data-search`; secrets, copy, mono and timestamps per §6.
5. Validation via validator.js rules or HTML constraints only; errors beneath fields.
6. Tables per §7; bulk only with bulk actions; destructive items last and red.
7. Works at 360px wide: no sideways page scroll, 36px targets.
8. Destructive actions confirm with the target name; mutations toast; saves can't double-submit.
9. Tests: extend `test/ui/tests/styleguide.spec.js` (or the feature's spec) for new rules.
10. Vendored libraries (`frontend/static/vendor`) are updated only together with
    `test/ui/package.json`, `THIRD_PARTY_LICENSES.md` and the vendor README.
11. New or renamed pages, tabs, cards, settings and dialogs: regenerate the search list and
    the map of the interface with `frontend/uimap/build.mjs`.
