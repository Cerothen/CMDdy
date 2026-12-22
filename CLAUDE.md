# CMDdy Project Instructions

## Token Economy & Exploration
- Terse, direct answers only—skip filler, apologies, and recap summaries.
- Plan a brief, concrete approach (affected files, schema/API impact, edge cases) before editing code.
- Never read whole large files (`frontend/static/js/app.js`, `frontend/static/css/app.css`, `docs/host-json-format.md`) or ingest entire directories. Use `rg` (ripgrep) and line-range reads (`offset`/`limit`) to inspect exact symbols, rules, and call sites. Delegate broad read-only codebase sweeps to a fast Explore/Haiku subagent.
- Touch only what is requested. Clean up dead code, unused imports, and legacy workarounds in the immediate files you modify without expanding into unrelated files.

## Standard Libraries & Dependencies
- **Go Backend**: Prefer Go standard library packages (`net/http`, `database/sql`, `embed`, `html/template`, `encoding/json`, `log/slog`, `crypto/*`, `net/netip`) before adding dependencies. When external libraries are warranted (SQLite, Caddy config/admin, GeoIP, DNS-01 providers), use well-maintained, industry-standard Go modules rather than custom parsers, validators, or helpers.
- **Frontend**: Stick to vanilla ES/JS (`frontend/static/js/app.js`), CSS (`frontend/static/css/app.css`), native browser APIs (`fetch`, `<dialog>`, Constraint Validation API), and vendored `validator.js` / GridStack.js. Do not introduce build bundlers or unapproved frameworks.

## Database Architecture
- **Configuration DB (`cmddy.db` — Normalized)**: Structure all configuration schema changes using normalized tables, explicit `FOREIGN KEY` constraints (`PRAGMA foreign_keys = ON`), and lookup/join queries. Never duplicate or snapshot configuration blobs across tables.
- **Requests DB (`requests.db` — Speed-First)**: Optimize request history and telemetry tables for write and aggregation throughput (denormalized columns, batched inserts, `WAL` mode, targeted composite indexes).
- **Migrations & State**: Every schema change requires a numbered migration file plus an automated pre-migration backup (`cmddy.db.pre-v<N>-<time>.bak`). Store runtime state (e.g., `installed` flag, snapshot limits) in the `app_state` table, never in `config.yaml`.

## Frontend & UI (`STYLEGUIDE.md`)
- **Mandatory Pre-Flight**: Read `STYLEGUIDE.md` before making *any* HTML, CSS, or frontend JS change, and run through its "Checklist for New UI" (§10) before finishing.
- **Strict Conventions**:
  - Use CSS theme tokens (`§3`) only—zero literal hex, `rgb()`, or named colours.
  - Proper Case (`PC_KEEP` / `window.cmddyProperCase`) for tab, card, section, and field labels; put explanations in `ⓘ` popovers (`infoHtml` / `.info-btn[data-info]`).
  - Validation via vendored `validator.js` (`INPUT_RULES` or `data-v`) or HTML constraints only (`§5`)—never write custom validation functions.
  - Tables (`§7`): max 2 inline action buttons + `menuHtml` row overflow menu; checkboxes and Bulk Actions bar only on tables with bulk actions.
  - Leave **Sites & Routes** (host list, host and route editors) untouched unless explicitly requested.
  - Clean up legacy inline styles, hardcoded colours, or non-standard controls in the specific UI files you edit.

## Documentation, Tests & Changelog
- Update `docs/host-json-format.md` whenever host/route schema fields or import/export behaviour change.
- Add or update tests for every change (`test/caddy` for backend; `test/ui/tests/styleguide.spec.js` or feature specs for UI).
- Use `CHANGELOG.md` for release notes (never `changes.md` or `CHANGES.md`).

## Git, CI & Attribution Rules
- **Branch & Commits**: Work exclusively on `dev`—never commit to `main` and never open PRs unless asked. Commit each logical step separately with a plain imperative message and push to `dev` immediately when ready.
- **Zero AI Attribution**: Never mention Claude, Anthropic, or AI assistance in commit messages, trailers, code comments, docs, or release notes (enforced by `.github/workflows/ci.yml`).
- **Offload Verification to CI**: Never run `go test`, `go build`, `golangci-lint`, Playwright, Docker builds, or CodeQL locally unless explicitly instructed, and never wait or poll for GitHub Actions to finish. Push cleanly and stop; pushes do not start CI, and the user will ask for a run when one is wanted.
- **CI Runs on Request Only**: CI, CodeQL and Screenshots are `workflow_dispatch` only (Actions minutes are limited). Never add `push`, `pull_request` or `schedule` triggers, and never start a run or push `docs/releases/<tag>.md` unless the user asks for it.
- **CodeQL Alerts**: GitHub Code Scanning REST API is disabled for tokens, but `.github/workflows/codeql.yml` logs `FINDING ...` lines directly in workflow run logs and uploads `codeql-sarif-<language>` artifacts.
- **Privacy & Secrets**: Never commit secrets, tokens, or the owner's real name (always use `Cerothen`).
- **Releases**: Versions follow `vYYYY.MM.DD.HHmm` (UTC). Pushing `docs/releases/<tag>.md` to `dev` creates a pre-release; merging `dev` into `main` creates a full release. Notes use concise bullets under `New`, `Improved`, and `Fixed`.
