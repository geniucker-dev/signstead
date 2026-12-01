import { defineConfig } from '@playwright/test';

const tlsPort = process.env.SIGNSTEAD_TEST_TLS_PORT ?? 17443;
const domains = ['*.signstead.test','*.independent.test','*.research.test'];
const hostRules = domains.map(domain => `MAP ${domain} 127.0.0.1:${tlsPort}`).join(',');

export default defineConfig({
  testDir: './e2e',
  outputDir: './test-results/playwright',
  workers: 1,
  timeout: 120_000,
  use: {
    launchOptions: {
      args: [
        `--host-resolver-rules=${hostRules}`,
        `--ignore-certificate-errors-spki-list=${process.env.SIGNSTEAD_TEST_SPKI}`,
        '--no-proxy-server'
      ]
    }
  }
});
