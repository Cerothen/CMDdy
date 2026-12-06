# Notes for coding agents

- Web UI work (`frontend/`) follows [STYLEGUIDE.md](STYLEGUIDE.md); run through its
  "Checklist for New UI" (§10) before finishing.
- Contribution rules (commits, tests, CI) are in [CONTRIBUTING.md](CONTRIBUTING.md).
- Never hardcode colours in UI code, and never add custom JS validation functions:
  use validator.js rules or HTML constraints (STYLEGUIDE.md §3, §5).
- Sites & Routes is not yet aligned with the style guide; don't restyle it as a side effect.
