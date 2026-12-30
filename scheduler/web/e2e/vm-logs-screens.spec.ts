// Review screenshots of the VM log viewer (1440x900 and 390x844, light and dark).
// Runs only on its own: NEXUS_SCREENS=vm-logs (see playwright.config.ts).
import { mkdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { test } from "@playwright/test";
import { startMockServer, type MockState } from "./mock";
import { openLogs, routeLogs } from "./vmlogs";

const state: MockState = { lending: false, cordoned: false };
let srv: Awaited<ReturnType<typeof startMockServer>>;
test.beforeAll(async () => void (srv = await startMockServer(state)));
test.afterAll(() => srv.close());

test("screenshots of the log viewer", async ({ browser }) => {
  const shots = process.env.NEXUS_SHOTS ?? resolve(process.cwd(), "e2e/screenshots");
  mkdirSync(shots, { recursive: true });
  for (const theme of ["light", "dark"] as const) {
    for (const vp of [{ n: "1440", w: 1440, h: 900 }, { n: "390", w: 390, h: 844 }]) {
      const ctx = await browser.newContext({ viewport: { width: vp.w, height: vp.h }, colorScheme: theme });
      const page = await ctx.newPage();
      await routeLogs(page, []);
      await openLogs(page, srv.url);
      await page.waitForTimeout(400);
      await page.screenshot({ path: join(shots, `vm-logs-${vp.n}-${theme}.png`) });
      await ctx.close();
    }
  }
});
