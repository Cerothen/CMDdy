# Web UI tests

Browser tests (Playwright, Chromium) for the CMDdy web interface. They sign in, open every page, create a host
through the UI, and check that the UI is safe against stored XSS and hides edit controls from viewers.

CI runs them on every push. To run them yourself, start CMDdy with a Caddy binary and `ui_tls: "off"`, then:

```sh
cd test/ui
npm install
npx playwright install chromium
CMDDY_URL=http://127.0.0.1:18443 CMDDY_USER=admin CMDDY_PASSWORD=... npx playwright test
```
