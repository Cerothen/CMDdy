// Playwright config for the screenshot capture (see screenshots/capture.spec.js).
const { defineConfig } = require('@playwright/test');

module.exports = defineConfig({
  testDir: './screenshots',
  workers: 1,
  reporter: 'list',
  use: { baseURL: process.env.CMDDY_URL || 'http://127.0.0.1:18443' },
});
