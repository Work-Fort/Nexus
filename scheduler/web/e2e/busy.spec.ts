// Unsaved work: mounted in a host, Nexus marks the element it was given with data-wf-busy; on
// a page of its own it holds back the reload for a new build. Both use the same rule.
import { expect, test, type Page } from "@playwright/test";
import { startMockServer, type MockState } from "./mock";

const state: MockState = { lending: false, cordoned: false };
let srv: Awaited<ReturnType<typeof startMockServer>>;
test.beforeAll(async () => void (srv = await startMockServer(state)));
test.afterAll(() => srv.close());
test.beforeEach(() => void delete state.build);

const mounted = (page: Page) => page.locator("#mount-root");
const expectBusy = (page: Page) => expect(mounted(page)).toHaveAttribute("data-wf-busy", "true");
const expectIdle = (page: Page) => expect(mounted(page)).not.toHaveAttribute("data-wf-busy");
// The flag must stay off, so a look right after a step is not enough: the page polls every 500 ms.
async function expectStaysIdle(page: Page) {
  await page.waitForTimeout(700);
  await expectIdle(page);
}
async function embed(page: Page, route: string) {
  await page.goto(`${srv.url}/host-embedded.html?route=${encodeURIComponent(`/nexus#${route}`)}`);
  await expect(page.locator(".ls-app[data-embedded='true']")).toBeVisible();
}
const field = (page: Page, label: string) => page.locator("label.ls-form-field", { hasText: label }).locator("input, select");

// The page for a host is a build of its own (vite build --mode remote): nothing else loads its styles.
test("the remote brings its module and its own styles, not the standalone page's", async ({ page }) => {
  const loaded: string[] = [];
  page.on("response", (r) => void loaded.push(`${r.status()} ${new URL(r.url()).pathname}`));
  await embed(page, "/states");
  expect(await page.evaluate(() => Object.keys((window as any).nexusRemote).sort())).toEqual(expect.arrayContaining(["manifest", "mount", "unmount"]));
  const styles = loaded.filter((l) => l.endsWith(".css"));
  expect(styles).toEqual([expect.stringMatching(/^200 \/ui\/assets\/remote-[^/]+\.css$/)]);
  expect(loaded.filter((l) => /\/ui\/(index\.html|assets\/index-)/.test(l))).toEqual([]);
  // a rule of app.css is in force, so the sheet was applied and not only fetched
  await expect(page.locator(".ls-notes")).toHaveCSS("position", "sticky");
});

test("a dialog marks the mounted element while it is open", async ({ page }) => {
  await page.route("**/v1/states?*", (r) => r.fulfill({ json: { states: [], total: 0 } }));
  await embed(page, "/states");
  await page.locator("[data-action='new-state']").click();
  const form = page.locator("[data-card='state-form']");
  await expect(form.locator("void-input[data-field='name'] input")).toBeVisible();
  await expectBusy(page);
  // the dialog is an element inside the mount, also while the browser shows it above the page
  expect(await form.evaluate((el) => document.getElementById("mount-root")!.contains(el))).toBe(true);
  await form.locator("[data-action='keep-it']").click();
  await expectIdle(page);

  await page.locator("[data-action='new-state']").click();
  await expectBusy(page);
  await page.keyboard.press("Escape");
  await expectIdle(page);
});

test("an edited form marks it; a fresh page and prefilled fields do not", async ({ page }) => {
  await embed(page, "/networks");
  await expect(page.locator("main")).toContainText("agents-vpc");
  await expectStaysIdle(page);

  await page.locator("[data-action='new-network']").click();
  const cidr = field(page, "CIDR");
  await expect(cidr).toHaveValue("10.89.1.0/24");
  await cidr.focus();
  await expectStaysIdle(page); // prefilled, and looked at

  await cidr.fill("10.90.0.0/24");
  await expectBusy(page);
  await cidr.fill("10.89.1.0/24");
  await expectIdle(page); // the value it had

  const isolation = field(page, "Isolation");
  await isolation.selectOption("strict");
  await expectBusy(page);
  await isolation.selectOption("vpc");
  await expectIdle(page);

  await page.locator("void-switch").click();
  await expectBusy(page);
  await page.locator("void-switch").click();
  await expectIdle(page);

  await field(page, "Name").pressSequentially("team");
  await expectBusy(page);
  await page.locator("[data-action='new-network']").click(); // closes the form
  await expectIdle(page);
});

test("a number that is stepped, not typed, counts; leaving the screen clears it", async ({ page }) => {
  await embed(page, "/");
  await page.locator("[data-action='reserve']").click();
  const minutes = page.locator("[data-field='reserve-minutes']");
  await expect(minutes.locator("input")).toHaveValue("60");
  await expectStaysIdle(page);
  await minutes.locator(".void-number-input-btn-inc").click();
  await expect(minutes.locator("input")).toHaveValue("61");
  await expectBusy(page);
  await page.locator("a[data-action='cluster']").click();
  await expectIdle(page);
});

test("a firewall policy counts until it is saved", async ({ page }) => {
  await page.route("**/v1/networks/net-01/policy", (r) => r.fulfill({ json: {} }));
  await embed(page, "/networks");
  await page.locator("void-button", { hasText: /policy|firewall|rules/i }).first().click();
  const editor = page.locator("[data-card='vpc-policy-editor']");
  await expect(editor).toBeVisible();
  await expectStaysIdle(page);

  await field(page, "Protocol").selectOption("udp");
  await field(page, "Description").fill("a note");
  await editor.locator("void-button", { hasText: "Add rule" }).click();
  await expect(field(page, "Description")).toHaveValue("");
  await page.waitForTimeout(700);
  await expectBusy(page); // no field holds it, but the rule is not saved

  await field(page, "Isolation Mode").selectOption("strict");
  await editor.locator("void-button", { hasText: "Save policy" }).click();
  await expect(page.locator("[data-card='network-notice']")).toContainText("succeeded");
  await expectIdle(page);
  await expect(editor).toBeVisible();
});

test("a drive's draft survives the reloads of the list behind it", async ({ page }) => {
  await page.route("**/v1/drives", (r) =>
    r.fulfill({ json: [{ id: "d1", name: "vol", size_bytes: 1 << 30, mount_path: "/data", node_id: "primary-node", created_at: "2026-12-10T08:00:00Z" }] }),
  );
  await embed(page, "/cluster");
  await page.locator("void-tabs-trigger[value='drives']").click();
  await expectStaysIdle(page);
  await page.locator("[data-action='drive-menu']").click();
  await page.locator("[data-action='clone-drive']").click();
  const dialog = page.locator("[data-card='drive-clone']");
  const name = dialog.locator("input");
  await expect(name).toHaveValue("vol-clone");
  await expectBusy(page);
  await name.fill("vol-copy");
  for (let i = 0; i < 2; i++) await page.waitForResponse((r) => r.url().endsWith("/v1/drives"));
  await page.waitForTimeout(300);
  await expect(name).toHaveValue("vol-copy");
  await expectBusy(page);
  await dialog.locator("[data-action='dialog-cancel']").click();
  await expectIdle(page);
});

test("a VM console marks it while it is open", async ({ page }) => {
  await page.routeWebSocket(/\/console/, (ws) => ws.send("$ "));
  await embed(page, "/cluster");
  await page.locator("void-tabs-trigger[value='vms']").click();
  await expectStaysIdle(page);
  await page.locator("[data-action='vm-menu']").first().click();
  await page.locator("[data-action='vm-console']").first().click();
  const dialog = page.locator("[data-card='vm-console']");
  await expect(dialog.locator("[data-field='console-state']")).toHaveText("connected");
  await expectBusy(page);
  await dialog.locator("void-dialog-actions void-button", { hasText: "Close" }).click();
  await expectIdle(page);
});

test("filters and the host's own fields do not count; unmount clears the mark", async ({ page }) => {
  await embed(page, "/");
  await page.evaluate(() => {
    const input = document.createElement("input");
    input.id = "host-field";
    document.body.append(input);
  });
  await page.locator("#host-field").fill("the host's");
  await expectStaysIdle(page);
  // a view choice of Nexus: its change is stopped here, as it would show another machine
  await page.evaluate(() => {
    const pick = document.querySelector<HTMLSelectElement>("[data-field='machine-select']")!;
    pick.addEventListener("change", (e) => e.stopImmediatePropagation(), { capture: true });
    pick.value = "peer-node";
    pick.dispatchEvent(new Event("input", { bubbles: true }));
  });
  await expectStaysIdle(page);

  await page.locator("a[data-action='submit-a-job']").click();
  await page.locator("void-textarea textarea").fill("{");
  await expectBusy(page);
  await page.evaluate(() => (window as any).nexusRemote.unmount(document.getElementById("mount-root")));
  await expect(page.locator(".ls-app")).toHaveCount(0);
  await expectStaysIdle(page);
});

test("a page of its own reloads for a new build, after an edit is gone; a mounted one never does", async ({ page }) => {
  const mark = () => page.evaluate(() => void ((window as any).__same = true));
  // asked in the middle of a reload there is no page to answer: undefined, so a poll asks again
  const same = () =>
    page.evaluate(() => (window as any).__same === true).catch((e: Error) => {
      if (e.message.includes("Execution context was destroyed")) return undefined;
      throw e;
    });
  const notice = page.locator("[data-card='new-version']");

  state.build = "b1";
  await page.goto(`${srv.url}/ui/#/networks`);
  await page.locator("[data-action='new-network']").click();
  await expect(field(page, "CIDR")).toHaveValue("10.89.1.0/24");
  await mark();
  state.build = "b2";
  await expect.poll(same).toBe(false); // the untouched default does not hold it back

  await page.locator("[data-action='new-network']").click();
  await field(page, "Name").fill("team");
  await mark();
  state.build = "b3";
  await expect(notice).toContainText("New version available");
  await page.waitForTimeout(1200);
  expect(await same()).toBe(true);
  await expect(field(page, "Name")).toHaveValue("team");
  await field(page, "Name").fill("");
  await expect.poll(same).toBe(false);

  // the host's page carries the build id too here, so only the mounting decides
  await embed(page, "/networks");
  await mark();
  state.build = "b4";
  await page.waitForTimeout(4000);
  expect(await same()).toBe(true);
  await expect(notice).toHaveCount(0);
});
