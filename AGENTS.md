# Notes for coding agents

- **Web UI (`frontend/`)**: Follow [STYLEGUIDE.md](STYLEGUIDE.md) and run through its
  "Checklist for New UI" (§10) before finishing.
  - Never hardcode colours in UI code (`STYLEGUIDE.md` §3): use CSS theme tokens only.
  - Never add custom JS validation functions (`STYLEGUIDE.md` §5): use vendored `validator.js`
    rules (`INPUT_RULES` or `data-v`) or HTML constraints.
  - Keep Proper Case headers/labels (`PC_KEEP` / `window.cmddyProperCase`) with explanations in
    `ⓘ` popovers (`STYLEGUIDE.md` §2).
  - Sites & Routes (host list, host and route editors) is not yet aligned with the style guide;
    don't restyle it as a side effect of other work.
  - When modifying other UI files, clean up legacy inline styles, hardcoded colours, or
    non-standard controls in the touched scope.
- **Database Architecture**:
  - **Configuration DB (`cmddy.db`)**: Keep configuration tables strictly normalized with explicit
    `FOREIGN KEY` constraints (`PRAGMA foreign_keys = ON`) and lookup/join queries—never copy or
    snapshot config blobs across tables. Runtime state (`installed` flag, snapshot limits) lives
    in `app_state`, not `config.yaml`.
  - **Requests DB (`requests.db`)**: Optimize request history tables for write and query speed
    (denormalized columns, batched writes, `WAL` mode, targeted indexes).
  - Schema changes require numbered migrations plus automated pre-migration backups.
- **Standard Libraries First**: Prefer Go standard library packages (`net/http`, `database/sql`,
  `embed`, `html/template`, `encoding/json`, `log/slog`, `crypto/*`, `net/netip`) and established,
  actively maintained Go modules over custom parsers, validators, or helpers. Vendored frontend
  libraries (`frontend/static/vendor`) are updated only together with `test/ui/package.json`,
  `THIRD_PARTY_LICENSES.md`, and the vendor README (verified by CI).
- **Documentation & Changelog**:
  - Keep `docs/host-json-format.md` updated whenever host/route fields or import/export change.
  - Record release notes in `CHANGELOG.md` (and `docs/releases/<tag>.md` for pre-releases); do not
    reintroduce `changes.md` or `CHANGES.md`.
- **Contribution & CI**: Follow [CONTRIBUTING.md](CONTRIBUTING.md) for commits, tests (`test/caddy`),
  and GitHub Actions CI.
