import { existsSync } from "node:fs";
import { defineConfig } from "@playwright/test";

// The walk-through drives the real page in Chromium against a daemon that runs over the
// fake machine and the mock server (see e2e/daemon.ts). Nothing here reaches a real machine.
// The system's Chromium is used when there is one, so no browser has to be downloaded;
// NEXUS_CHROMIUM names another binary, and "playwright" selects Playwright's own.
const wanted = process.env.NEXUS_CHROMIUM ?? "/usr/bin/chromium";
const executablePath = wanted !== "playwright" && existsSync(wanted) ? wanted : undefined;

export default defineConfig({
  testDir: "e2e",
  // screenshot specs run only on their own: "mise run scheduler:screens" sets NEXUS_SCREENS;
  // NEXUS_SCREENS=cluster or NEXUS_SCREENS=vm-logs picks that view's screenshots instead
  testMatch: process.env.NEXUS_SCREENS === "cluster" ? "cluster-vms.spec.ts" : process.env.NEXUS_SCREENS === "vm-logs" ? "vm-logs-screens.spec.ts" : process.env.NEXUS_SCREENS ? "screens.spec.ts" : /[\\/](walkthrough|browser-storage|busy|design-guide|jobs-shell|row-actions|parity|scoped-styles|vm-logs)\.spec\.ts$/,
  outputDir: "e2e/test-results",
  workers: 1, // one daemon, one browser: keep the machine quiet
  fullyParallel: false,
  retries: 0,
  timeout: 90_000,
  expect: { timeout: 15_000 },
  reporter: [["list"]],
  use: {
    browserName: "chromium",
    launchOptions: { executablePath },
    viewport: { width: 1360, height: 900 },
    colorScheme: "dark",
    trace: "off",
  },
});
