---
name: ui-styleguide
description: Enforce CMDdy STYLEGUIDE.md rules and incremental UI cleanup when modifying frontend HTML, CSS, or JavaScript.
---

# UI Styleguide & Cleanup Workflow

1. Read `STYLEGUIDE.md` before editing any file under `frontend/` or `test/ui/`.
2. Do NOT restyle **Sites & Routes** (host list, host and route editors) unless explicitly requested.
3. Enforce `STYLEGUIDE.md` rules on all new and touched code:
   - **Hierarchy (§1)**: Tab (`CATEGORIES` + `.tab-dot`) → Card (`.card` / `foldCardHtml`) → Boxed section (`sectionHtml`) → Field (`.form-group` / `.form-row`).
   - **Casing & Info (§2)**: Proper Case (`PC_KEEP` / `window.cmddyProperCase`) on labels/headers; explanations in `ⓘ` popovers (`infoHtml`). Update `translations.psv` if English labels are reworded.
   - **Theme Tokens (§3)**: Zero literal hex, `rgb()`, or named colours. Replace any legacy hardcoded colours in touched files with `--bg`, `--card`, `--text`, `--border`, `--accent`, `--danger`, `--warning`, `--info`, etc.
   - **Validation (§5)**: Use vendored `validator.js` (`INPUT_RULES` in `app.js` or `data-v` attributes) or HTML constraints (`required`, `min`, `max`, `step`, `pattern`, `maxlength`) only—never write custom validation functions.
   - **Tables (§7)**: `.table-wrap`, max 2 inline row buttons + `menuHtml` overflow (`danger: true` last), checkboxes only on tables supporting bulk actions.
4. Run through `STYLEGUIDE.md` §10 ("Checklist for New UI") and update `test/ui/tests/styleguide.spec.js` if new rules or patterns are added.
