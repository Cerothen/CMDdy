// Browser tests for the CMDdy web UI. CMDdy must already be running at CMDDY_URL
// (CI starts it; see .github/workflows/ci.yml and README.md).
const { defineConfig } = require('@playwright/test');

module.exports = defineConfig({
  testDir: './tests',
  timeout: 30000,
  retries: process.env.CI ? 1 : 0,
  workers: 1, // tests share one CMDdy instance
  reporter: process.env.CI ? [['list'], ['html', { open: 'never' }]] : 'list',
  use: {
    baseURL: process.env.CMDDY_URL || 'http://127.0.0.1:18443',
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
  },
});
