import { defineConfig } from '@playwright/test';

const standalone = process.env.ADPATH_TEST_URL;
const oidc = process.env.ADPATH_TEST_OIDC_FILE;
export default defineConfig({
  testDir: './tests',
  testMatch: oidc ? 'oidc.spec.ts' : process.env.ADPATH_TEST_ACCOUNT_FILE ? 'accounts.spec.ts' : standalone ? 'standalone.spec.ts' : 'workflows.spec.ts',
  workers: 1,
  use: {
    baseURL: standalone || 'http://127.0.0.1:4182',
    browserName: 'chromium',
    launchOptions: { executablePath: process.env.ADPATH_CHROMIUM || undefined },
  },
  webServer: standalone ? undefined : {
    command: 'vite --mode fixtures --host 127.0.0.1 --port 4182 --strictPort',
    url: 'http://127.0.0.1:4182',
  },
});
