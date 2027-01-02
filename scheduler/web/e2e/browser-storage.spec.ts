// The page keeps nothing in the browser: every use of browser storage is recorded while the real
// page runs. The source is checked by TestNoBrowserStorage (internal/archtest), which allows only
// this file to name the storage.
import { expect, test, type Page } from "@playwright/test";
import { startMockServer, type MockState } from "./mock";

const state: MockState = { lending: false, cordoned: false };
let srv: Awaited<ReturnType<typeof startMockServer>>;
test.beforeAll(async () => void (srv = await startMockServer(state)));
test.afterAll(() => srv.close());

async function watchStorage(page: Page): Promise<string[]> {
  const used: string[] = [];
  await page.exposeFunction("__storageUsed", (what: string) => void used.push(what));
  await page.addInitScript(() => {
    const report = (what: string): never => {
      void (window as any).__storageUsed(what);
      throw new Error(`browser storage used: ${what}`);
    };
    for (const name of ["localStorage", "sessionStorage", "indexedDB", "caches", "cookieStore"])
      Object.defineProperty(window, name, { configurable: true, get: () => report(name) });
    Object.defineProperty(Document.prototype, "cookie", { configurable: true, get: () => report("cookie"), set: () => report("cookie") });
  });
  return used;
}

test("no screen and no theme change uses browser storage", async ({ page }) => {
  const used = await watchStorage(page);
  for (const route of ["", "machines", "submit", "states", "disk", "networks", "usage", "vms", "drives"]) {
    await page.goto(`${srv.url}/ui/#/${route}`);
    await page.reload();
    await expect(page.locator(".ls-nav")).toBeVisible();
    await page.waitForTimeout(200);
  }
  const theme = page.locator("html");
  const before = await theme.getAttribute("data-theme");
  await page.locator(".ls-nav [data-action='theme']").click();
  await expect(theme).not.toHaveAttribute("data-theme", before!);
  expect(used).toEqual([]);
  // the recorder itself works
  await page.evaluate(() => void (() => { try { void window.localStorage; } catch { /* recorded */ } })());
  await expect.poll(() => used).toEqual(["localStorage"]);
});

test("a page that stays the old build after its reload says so, and does not loop or use storage", async ({ page }) => {
  const used = await watchStorage(page);
  let loads = 0;
  page.on("domcontentloaded", () => void loads++);
  state.build = "old";
  await page.route("**/v1/queue", async (r) => {
    const res = await r.fetch();
    await r.fulfill({ response: res, json: { ...(await res.json()), ui_build: "new" } });
  });
  await page.goto(`${srv.url}/ui/?keep=1#/networks`);
  await expect(page.locator("[data-card='new-version']")).toContainText("this page still runs the old one after a reload");
  await expect(page).toHaveURL(`${srv.url}/ui/?keep=1&_reloaded=new#/networks`);
  await page.waitForTimeout(1500);
  expect(loads).toBe(2);

  // the next load brings the new build: the mark leaves the address, the rest stays
  state.build = "new";
  await page.locator("[data-card='new-version'] [data-action='reload']").click();
  await expect(page).toHaveURL(`${srv.url}/ui/?keep=1#/networks`);
  await expect(page.locator("[data-card='new-version']")).toHaveCount(0);
  expect(loads).toBe(3);
  expect(used).toEqual([]);
});
