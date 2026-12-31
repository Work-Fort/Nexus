// The rows of VMs, drives and drive snapshots show at most three controls; the rest is in the
// row's "More actions" menu, a destructive Delete last and asked about. No line of any screen
// holds more than four controls, wide or narrow.
import { mkdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { expect, test, type Locator, type Page } from "@playwright/test";
import { crowded } from "./crowded";
import { startMockServer, type MockState } from "./mock";

const state: MockState = { lending: false, cordoned: false, snapshotAdmin: true };
let srv: Awaited<ReturnType<typeof startMockServer>>;
test.beforeAll(async () => void (srv = await startMockServer(state)));
test.afterAll(() => srv.close());
test.beforeEach(() => void (state.snapshotAdmin = true));

const sizes = [
  { width: 1440, height: 900 },
  { width: 390, height: 844 },
];

const vm = (id: string, name: string, vmState: string, held = false) => ({ id, name, state: vmState, held, hold_generation: held ? 1 : 0, image: "debian:13", ip: "", created_at: "2026-12-10T10:00:00Z" });
const vms = [vm("run", "vm-running", "running"), vm("stop", "vm-stopped", "stopped"), vm("pause", "vm-paused", "paused"), vm("held", "vm-held", "paused", true), vm("free", "vm-free", "stopped")];
const drives = [
  { id: "shared", name: "tools", size_bytes: 2 ** 30, mount_path: "/tools", attachments: [{ vm_id: "run", read_only: false }, { vm_id: "stop", read_only: true }, { vm_id: "gone", read_only: true }] },
  { id: "spare", name: "spare", size_bytes: 2 ** 30, mount_path: "/spare", attachments: [] },
];

// openTab shows a tab over fixed rows and records what the page asks the daemon to change.
async function openTab(page: Page, route: string): Promise<string[]> {
  const calls: string[] = [];
  await page.route("**/v1/vms", (r) => r.fulfill({ json: vms }));
  if (!route.includes("drv-data")) await page.route("**/v1/drives", (r) => r.fulfill({ json: drives }));
  await page.route(/\/v1\//, async (r) => {
    const req = r.request();
    if (req.method() === "GET") return r.fallback();
    calls.push(`${req.method()} ${new URL(req.url()).pathname}${new URL(req.url()).search} ${req.postData() ?? ""}`.trim());
    await r.fulfill({ json: {} });
  });
  await page.goto(`${srv.url}/ui/${route}`);
  return calls;
}

// oneLine checks that a row's controls stand side by side, also on a phone.
async function oneLine(controls: Locator) {
  const tops = await controls.evaluateAll((els) => els.map((el) => Math.round(el.getBoundingClientRect().top)));
  expect(new Set(tops).size, `tops ${tops}`).toBe(1);
}

const vmRow = (page: Page, id: string) => page.locator(`tr[data-vm-id="${id}"]`);
const driveRow = (page: Page, name: string) => page.locator("[data-field='drives-table'] tbody tr", { hasText: name }).first();
const snapRow = (page: Page) => page.locator("tr[data-snapshot='before-upgrade']");
const more = (row: Locator) => row.getByRole("button", { name: "More actions" });
const items = (row: Locator) => row.locator("void-dropdown-menu-item");
const item = (row: Locator, name: string) => items(row).filter({ hasText: new RegExp(`^\\s*${name}\\s*$`) });
const card = (page: Page, name: string) => page.locator(`void-dialog[data-card='${name}']`);

async function pick(row: Locator, name: string) {
  await more(row).click();
  await item(row, name).click();
}

// pickByKey reaches the item with the keyboard alone: it opens the menu and steps down to it.
async function pickByKey(page: Page, row: Locator, name: string) {
  await more(row).focus();
  await page.keyboard.press("Enter");
  await expect(items(row).first()).toBeVisible();
  const focused = () => page.evaluate(() => document.activeElement?.closest("void-dropdown-menu-item")?.textContent?.trim() ?? "");
  await expect.poll(focused).not.toBe("");
  for (let i = 0; i < 8 && (await focused()) !== name; i++) await page.keyboard.press("ArrowDown");
  expect(await focused()).toBe(name);
  await page.keyboard.press("Enter");
}

for (const viewport of sizes) {
  test.describe(`${viewport.width}x${viewport.height}`, () => {
    test.use({ viewport });

    test("ClusterVMs VM rows never show more than 4 controls on one line", async ({ page }) => {
      await openTab(page, "#/vms");
      for (const [id, names] of [["run", ["Stop", "Logs", ""]], ["stop", ["Start", "Logs", ""]], ["pause", ["Resume", "Logs", ""]], ["held", ["Resume", "Logs", ""]]] as const) {
        await expect(vmRow(page, id).locator("void-button")).toHaveText([...names]);
        await oneLine(vmRow(page, id).locator("void-button"));
      }
      expect(await crowded(page)).toEqual([]);
    });

    test("ClusterVMs drive rows never show more than 4 controls on one line", async ({ page }) => {
      await openTab(page, "#/drives");
      for (const name of ["tools", "spare"]) {
        await expect(driveRow(page, name).locator(".ls-rowbar void-button")).toHaveText(["Attach…", ""]);
        await expect(driveRow(page, name).locator("input, select")).toHaveCount(0);
        await expect(more(driveRow(page, name))).toBeInViewport();
        await oneLine(driveRow(page, name).locator(".ls-rowbar void-button"));
      }
      expect(await crowded(page)).toEqual([]);
    });

    test("DriveSnapshots rows never show more than 4 controls on one line", async ({ page }) => {
      await openTab(page, "#/drives/drv-data");
      await expect(snapRow(page).locator("void-button")).toHaveText(["Restore…", ""]);
      await oneLine(snapRow(page).locator("void-button"));
      await page.locator("void-button", { hasText: "Snapshot space…" }).click();
      expect(await crowded(page)).toEqual([]);
    });

    test("no screen shows more than 4 controls on one line", async ({ page }) => {
      // the forms that open in place are opened too
      const forms: Record<string, RegExp[]> = { "#/vms": [/New VM/], "#/drives": [/New drive/], "#/networks": [/New network/, /Policy/], "#/": [/^\s*Reserve/] };
      for (const route of ["#/", "#/submit", "#/states", "#/cluster", "#/vms", "#/drives", "#/nfs", "#/networks", "#/machines", "#/disk", "#/usage"]) {
        await page.goto(`${srv.url}/ui/${route}`);
        await expect(page.locator(".ls-pagehead h1")).toBeVisible();
        for (const label of forms[route] ?? []) {
          const open = page.locator("main void-button:visible", { hasText: label }).first();
          await open.click();
        }
        await page.waitForTimeout(300);
        expect(await crowded(page), route).toEqual([]);
      }
    });

    test("every VM menu item works by click and by keyboard, Delete last and confirmed", async ({ page }) => {
      await page.routeWebSocket(/\/console/, (ws) => ws.send("$ "));
      const calls = await openTab(page, "#/vms");
      await expect(items(vmRow(page, "run"))).toHaveText(["Console", "Snapshots", "Interrupt", "Delete"]);
      await expect(items(vmRow(page, "stop"))).toHaveText(["Snapshots", "Delete"]);
      await expect(items(vmRow(page, "pause"))).toHaveText(["Snapshots", "Stop", "Delete"]);
      await expect(items(vmRow(page, "held"))).toHaveText(["Snapshots", "Stop", "Release hold", "Delete"]);
      for (const by of [pick, (row: Locator, name: string) => pickByKey(page, row, name)]) {
        await by(vmRow(page, "run"), "Console");
        await card(page, "vm-console").locator("void-dialog-actions void-button", { hasText: "Close" }).click();
        await expect(card(page, "vm-console")).toHaveCount(0);

        await by(vmRow(page, "run"), "Snapshots");
        await expect(page.locator("[data-card='vm-snapshots']")).toContainText("vm-running");
        await page.locator("[data-card='vm-snapshots'] void-button", { hasText: "Close" }).click();

        await by(vmRow(page, "run"), "Interrupt");
        await card(page, "vm-interrupt-confirm").locator("[data-action='cancel-interrupt']").click();

        await by(vmRow(page, "held"), "Release hold");
        await card(page, "vm-release-confirm").locator("[data-action='cancel-release']").click();

        expect(calls.splice(0)).toEqual([]);
        await by(vmRow(page, "pause"), "Stop");
        await expect.poll(() => calls.splice(0)).toEqual(["POST /v1/vms/pause/stop"]);
        await expect(page.locator("[data-card='cluster-notice']")).toContainText("Stop vm-paused succeeded");

        await by(vmRow(page, "run"), "Delete");
        const ask = card(page, "vm-delete-confirm");
        await expect(ask.locator("void-dialog-title")).toContainText("Delete VM");
        await expect(ask.locator("p")).toHaveText("Delete vm-running? This removes the VM and cannot be undone.");
        await ask.locator("void-button", { hasText: "Cancel" }).click();
        await expect(ask).toHaveCount(0);
        expect(calls).toEqual([]);
        await by(vmRow(page, "run"), "Delete");
        await ask.locator("void-dialog-actions void-button", { hasText: "Delete" }).click();
        await expect.poll(() => calls.splice(0)).toEqual(["DELETE /v1/vms/run"]);
        await expect(page.locator("[data-card='cluster-notice']")).toContainText("Delete vm-running succeeded");
      }
    });

    test("every drive action works by click and by keyboard, Delete last and confirmed", async ({ page }) => {
      const calls = await openTab(page, "#/drives");
      const tools = driveRow(page, "tools");
      const spare = driveRow(page, "spare");
      await expect(items(tools)).toHaveText(["Detach from vm-running", "Detach from vm-stopped", "Detach from gone", "Clone…", "Snapshots", "Delete"]);
      await expect(items(spare)).toHaveText(["Clone…", "Snapshots", "Delete"]);
      // an attached drive cannot be deleted
      await expect(item(tools, "Delete")).toHaveAttribute("disabled", /.*/);

      // Attach: the attached VMs are not offered, and a drive with a writer goes read-only
      const attach = card(page, "drive-attach");
      await tools.locator("[data-action='attach-drive']").click();
      await expect(attach.locator("option")).toHaveText(["Choose a VM", "vm-paused", "vm-held", "vm-free"]);
      await expect(attach.getByLabel("Attach read-only")).toBeChecked();
      await expect(attach.locator("[data-action='dialog-submit']")).toHaveAttribute("disabled", /.*/);
      await attach.locator("void-button", { hasText: "Cancel" }).click();
      await spare.locator("[data-action='attach-drive']").focus();
      await page.keyboard.press("Enter");
      await expect(attach.getByLabel("Attach read-only")).not.toBeChecked();
      await attach.getByRole("combobox").selectOption("free");
      await attach.locator("[data-action='dialog-submit']").click();
      await expect.poll(() => calls.length).toBe(1);
      expect(calls.splice(0)[0]).toMatch(/spare.*free|free.*spare/);
      await expect(page.locator("[data-card='cluster-notice']")).toContainText("Attach spare succeeded");

      for (const by of [pick, (row: Locator, name: string) => pickByKey(page, row, name)]) {
        await by(tools, "Detach from vm-stopped");
        await expect.poll(() => calls.length).toBe(1);
        expect(calls.splice(0)[0]).toMatch(/shared.*stop/);
        await expect(page.locator("[data-card='cluster-notice']")).toContainText("Detach tools from vm-stopped succeeded");

        await by(tools, "Clone…");
        const name = card(page, "drive-clone").getByLabel("New drive name");
        await expect(name).toHaveValue("tools-clone");
        await expect(name).toBeFocused();
        await name.fill("tools-copy");
        await page.keyboard.press("Enter");
        await expect.poll(() => calls.length).toBe(1);
        expect(calls.splice(0)[0]).toContain('"name":"tools-copy"');
        await expect(card(page, "drive-clone")).toHaveCount(0);
        await expect(page.locator("[data-card='cluster-notice']")).toContainText("Clone tools succeeded");

        await by(spare, "Snapshots");
        await expect(page.locator("[data-card='drive-snapshots']")).toContainText("Snapshots · spare");
        await page.locator("[data-card='drive-snapshots'] void-button", { hasText: "Close" }).click();

        await by(spare, "Delete");
        const ask = card(page, "drive-delete-confirm");
        await expect(ask.locator("void-dialog-title")).toContainText("Delete drive");
        await expect(ask.locator("p")).toHaveText("Delete spare? All data on this drive will be lost.");
        expect(calls).toEqual([]);
        await ask.locator("void-dialog-actions void-button", { hasText: "Delete" }).click();
        await expect.poll(() => calls.splice(0)).toEqual(["DELETE /v1/drives/spare"]);
        await expect(page.locator("[data-card='cluster-notice']")).toContainText("Delete spare succeeded");
      }
    });

    test("every snapshot action works by click and by keyboard, Delete last and confirmed", async ({ page }) => {
      const calls = await openTab(page, "#/drives/drv-data");
      const row = snapRow(page);
      const done = (text: string) => expect(page.locator("[data-card='cluster-notice']")).toContainText(`${text} succeeded`);
      await expect(items(row)).toHaveText(["Roll back", "Set expiry…", "Delete"]);

      await row.locator("[data-action='restore-snapshot']").click();
      const restore = card(page, "snapshot-restore");
      await expect(restore.locator("void-dialog-title")).toContainText("Restore snapshot");
      await expect(restore.getByLabel("New drive name")).toHaveValue("runner-data-restored");
      await restore.locator("[data-action='dialog-submit']").click();
      await expect.poll(() => calls.length).toBe(1);
      expect(calls.splice(0)[0]).toContain('"name":"runner-data-restored"');
      await done("Restore before-upgrade as runner-data-restored");

      for (const by of [pick, (r: Locator, name: string) => pickByKey(page, r, name)]) {
        await by(row, "Roll back");
        const roll = card(page, "snapshot-rollback-confirm");
        await expect(roll.locator("p")).toHaveText("Replace runner-data with snapshot before-upgrade? A backup snapshot of the current data will be saved first.");
        expect(calls).toEqual([]);
        await roll.locator("[data-action='dialog-submit']").click();
        await expect.poll(() => calls.length).toBe(1);
        expect(calls.splice(0)[0]).toMatch(/ds-2.*rollback/);
        await done("Roll back runner-data to before-upgrade");

        await by(row, "Set expiry…");
        const expiry = card(page, "snapshot-expiry");
        await expect(expiry.getByLabel("Expires")).toHaveValue("never");
        await expect(expiry).toContainText("Enter never, a duration like 30d or 12h, or an ISO timestamp.");
        await expiry.getByLabel("Expires").fill("soon");
        await expect(expiry.locator("[data-action='dialog-submit']")).toHaveAttribute("disabled", /.*/);
        await page.keyboard.press("Enter"); // an invalid value is not sent
        expect(calls).toEqual([]);
        await expiry.getByLabel("Expires").fill("30d");
        await expiry.locator("[data-action='dialog-submit']").click();
        await expect.poll(() => calls.length).toBe(1);
        expect(calls.splice(0)[0]).toContain("expires_at");
        await done("Set expiry of before-upgrade");

        await by(row, "Delete");
        const ask = card(page, "snapshot-delete-confirm");
        await expect(ask.locator("p")).toHaveText("Delete snapshot before-upgrade? This cannot be undone.");
        expect(calls).toEqual([]);
        await ask.locator("[data-action='dialog-submit']").click();
        await expect.poll(() => calls.splice(0)).toEqual(["DELETE /v1/drive-snapshots/ds-2"]);
        await done("Delete snapshot before-upgrade");
      }
    });
  });
}

test("a row's menu stays open while the lists reload, and Escape returns to its button", async ({ page }) => {
  await openTab(page, "#/vms");
  const row = vmRow(page, "run");
  await more(row).click();
  await expect(item(row, "Delete")).toBeVisible();
  for (let i = 0; i < 2; i++) await page.waitForResponse((r) => r.url().endsWith("/v1/vms"));
  await page.waitForTimeout(200);
  await expect(item(row, "Delete")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(item(row, "Delete")).toBeHidden();
  await expect(more(row)).toBeFocused();
  // a dialog opened from the menu gives the focus back too
  await pickByKey(page, row, "Delete");
  await expect(card(page, "vm-delete-confirm")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(card(page, "vm-delete-confirm")).toHaveCount(0);
  await expect(more(row)).toBeFocused();
});

test("without snapshot administration a snapshot offers Restore and Roll back only", async ({ page }) => {
  state.snapshotAdmin = false;
  await openTab(page, "#/drives/drv-data");
  await expect(snapRow(page).locator("[data-action='restore-snapshot']")).toBeVisible();
  await expect(items(snapRow(page))).toHaveText(["Roll back"]);
});

// Screenshots for review, only when NEXUS_SHOTS names a directory for them.
test("row action screenshots", async ({ browser }) => {
  test.skip(!process.env.NEXUS_SHOTS, "NEXUS_SHOTS is not set");
  const dir = resolve(process.env.NEXUS_SHOTS!);
  mkdirSync(dir, { recursive: true });
  for (const colorScheme of ["light", "dark"] as const) {
    for (const viewport of sizes) {
      const page = await browser.newPage({ viewport, colorScheme });
      await page.addInitScript((theme) => localStorage.setItem("nexus-theme", theme), colorScheme);
      const shot = (name: string) => page.waitForTimeout(250).then(() => page.screenshot({ path: join(dir, `${name}-${viewport.width}-${colorScheme}.png`) }));
      await openTab(page, "#/vms");
      await more(vmRow(page, "held")).scrollIntoViewIfNeeded();
      await more(vmRow(page, "held")).click();
      await shot("vm-menu");
      await item(vmRow(page, "held"), "Delete").click();
      await shot("vm-delete");
      await page.keyboard.press("Escape");
      await page.goto(`${srv.url}/ui/#/drives`);
      await more(driveRow(page, "tools")).click();
      await shot("drive-menu");
      await page.keyboard.press("Escape");
      await driveRow(page, "spare").locator("[data-action='attach-drive']").click();
      await shot("drive-attach");
      await page.keyboard.press("Escape");
      await page.unroute("**/v1/drives");
      await page.goto(`${srv.url}/ui/#/drives/drv-data`);
      await page.reload();
      await more(snapRow(page)).scrollIntoViewIfNeeded();
      await more(snapRow(page)).click();
      await shot("snapshot-menu");
      await item(snapRow(page), "Set expiry…").click();
      await shot("snapshot-expiry");
      await page.keyboard.press("Escape");
      await page.goto(`${srv.url}/ui/#/usage`);
      await shot("usage");
      await page.close();
    }
  }
});
