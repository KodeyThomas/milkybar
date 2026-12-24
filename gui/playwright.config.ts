import { defineConfig, devices } from '@playwright/test';

const ci = !!process.env['CI'];
export default defineConfig({
  testDir: 'browser',
  outputDir: 'test-results',
  forbidOnly: ci,
  reporter: 'list',
  use: { viewport: { width: 1440, height: 900 } },
  projects: ci
    ? [{ name: 'chromium', use: { ...devices['Desktop Chrome'], viewport: null } }, { name: 'webkit', use: { ...devices['Desktop Safari'], viewport: null } }].map(p => ({ ...p, use: { ...p.use, viewport: { width: 1440, height: 900 } } }))
    : [{ name: 'chrome', use: { channel: 'chrome' } }],
});
