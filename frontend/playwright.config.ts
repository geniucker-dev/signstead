import { defineConfig } from '@playwright/test';

export default defineConfig({
  testDir: './e2e',
  workers: 1,
  timeout: 120_000,
  use: {
    launchOptions: {
      args: [
        `--host-resolver-rules=MAP *.signstead.test 127.0.0.1:${process.env.SIGNSTEAD_TEST_TLS_PORT ?? 17443}`,
        `--ignore-certificate-errors-spki-list=${process.env.SIGNSTEAD_TEST_SPKI}`,
        '--no-proxy-server'
      ]
    }
  }
});
