# Vendored web libraries

The web UI has no build step, so third-party browser libraries are copied here
unchanged from their npm packages and embedded in the CMDdy binary.

| Library | Version | Files | License |
| --- | --- | --- | --- |
| [validator.js](https://github.com/validatorjs/validator.js) | 13.15.35 | `validator/validator.min.js` | MIT |
| [GridStack.js](https://github.com/gridstack/gridstack.js) | 14.1.2 | `gridstack/gridstack-all.js`, `gridstack/gridstack.min.css` | MIT |
| [@svg-maps/world](https://github.com/VictorCazanave/svg-maps/tree/master/packages/world) (based on [MapSVG](https://mapsvg.com/maps/world)) | 2.0.0 | `svg-maps-world/world.js` (the package's `index.js`, loaded only when the Request History country map opens) | CC BY 4.0 |
| Province outlines from [Natural Earth](https://www.naturalearthdata.com) 1:10m Admin 1 | 5.1.1 | `provinces/index.json` and one `provinces/<CC>.json` per country, loaded when the country map is zoomed in. Not from npm: made with `frontend/provinces/build.mjs`, which says how to refresh them | Public domain |

The npm versions are pinned in `test/ui/package.json`, which Dependabot watches. CI
(`Vendored libraries match npm` in the UI job) fails when a file here differs from the
installed npm package, so a Dependabot bump is merged together with a refreshed copy:

```sh
cd test/ui && npm ci
cp node_modules/validator/validator.min.js ../../frontend/static/vendor/validator/
cp node_modules/gridstack/dist/gridstack-all.js node_modules/gridstack/dist/gridstack.min.css ../../frontend/static/vendor/gridstack/
cp node_modules/@svg-maps/world/index.js ../../frontend/static/vendor/svg-maps-world/world.js
# update VERSION files, this table, and regenerate THIRD_PARTY_LICENSES.md
```
