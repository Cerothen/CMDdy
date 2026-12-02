# Vendored web libraries

The web UI has no build step, so third-party browser libraries are copied here
unchanged from their npm packages and embedded in the CMDdy binary.

| Library | Version | Files | License |
| --- | --- | --- | --- |
| [validator.js](https://github.com/validatorjs/validator.js) | 13.15.35 | `validator/validator.min.js` | MIT |
| [GridStack.js](https://github.com/gridstack/gridstack.js) | 14.1.1 | `gridstack/gridstack-all.js`, `gridstack/gridstack.min.css` | MIT |

The same versions are pinned in `test/ui/package.json`, which Dependabot watches. CI
(`Vendored libraries match npm` in the UI job) fails when a file here differs from the
installed npm package, so a Dependabot bump is merged together with a refreshed copy:

```sh
cd test/ui && npm ci
cp node_modules/validator/validator.min.js ../../frontend/static/vendor/validator/
cp node_modules/gridstack/dist/gridstack-all.js node_modules/gridstack/dist/gridstack.min.css ../../frontend/static/vendor/gridstack/
# update VERSION files, this table, and regenerate THIRD_PARTY_LICENSES.md
```
