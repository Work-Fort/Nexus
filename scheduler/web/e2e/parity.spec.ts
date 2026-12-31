// What the CLI can do, the page can do too: resize a drive (nexus drive resize), hand a stopped VM
// to another owner (nexus vm set-owner), and see storage usage (nexus storage usage) and the host
// shares (nexus host-shares). No line gets more than four controls by it.
import { mkdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { expect, test, type Page } from "@playwright/test";
import { crowded } from "./crowded";
import { startMockServer, type MockState } from "./mock";

const state: MockState = { lending: false, cordoned: false, snapshotAdmin: true, vmOwnerAdmin: true };
let srv: Awaited<ReturnType<typeof startMockServer>>;
test.beforeAll(async () => void (srv = await startMockServer(state)));
test.afterAll(() => srv.close());
test.beforeEach(() => void (state.vmOwnerAdmin = true));

const sizes = [
  { width: 1440, height: 900 },
  { width: 390, height: 844 },
];

const vm = (id: string, vmState: string, owner?: string) => ({ id, name: `vm-${id}`, state: vmState, owner, held: false, image: "debian:13", ip: "", created_at: "2026-12-10T10:00:00Z" });
const vms = [vm("stopped", "stopped", "agent-a"), vm("created", "created"), vm("running", "running", "agent-a"), vm("paused", "paused", "agent-a")];

// open shows a route over fixed VMs and records what the page asks the daemon to change; answer
// replaces the daemon's answer to a change.
async function open(page: Page, route: string, answer: { status?: number; json: unknown } = { json: {} }): Promise<string[]> {
  const calls: string[] = [];
  await page.route("**/v1/vms", (r) => r.fulfill({ json: vms }));
  await page.route(/\/v1\//, async (r) => {
    const req = r.request();
    if (req.method() === "GET") return r.fallback();
    calls.push(`${req.method()} ${new URL(req.url()).pathname} ${req.postData() ?? ""}`.trim());
    await r.fulfill(answer);
  });
  await page.goto(`${srv.url}/ui/${route}`);
  return calls;
}

const card = (page: Page, name: string) => page.locator(`[data-card='${name}']`);
const notice = (page: Page) => card(page, "cluster-notice");
const fits = (page: Page) => page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth);
const usageRows = (page: Page) => card(page, "storage-usage").locator("tbody tr");

async function openResize(page: Page) {
  const row = page.locator("[data-field='drives-table'] tbody tr", { hasText: "runner-data" });
  await row.getByRole("button", { name: "More actions" }).click();
  await row.locator("void-dropdown-menu-item[data-action='resize-drive']").click();
}

async function openOwner(page: Page) {
  await card(page, "vm-detail").getByRole("button", { name: "More actions" }).click();
  await page.locator("void-dropdown-menu-item[data-action='change-vm-owner']").click();
}

for (const viewport of sizes) {
  test.describe(`${viewport.width}x${viewport.height}`, () => {
    test.use({ viewport });

    test("a drive is resized from its More actions menu", async ({ page }) => {
      const calls = await open(page, "#/drives");
      await openResize(page);
      const ask = card(page, "drive-resize");
      await expect(ask.locator("void-dialog-title")).toHaveText("Resize drive");
      await expect(ask).toContainText("Enter a larger size such as 20G or 4096M.");
      await expect(ask.locator("void-dialog-actions void-button")).toHaveText([/^\s*Cancel\s*$/, /^\s*Resize\s*$/]);
      const field = ask.getByLabel("New size");
      await expect(field).toBeFocused();
      await expect(ask.locator("[data-action='dialog-submit']")).toHaveAttribute("disabled", /.*/);
      await page.keyboard.press("Enter"); // nothing to send yet
      await field.fill(" 40G ");
      expect(await crowded(page)).toEqual([]);
      await ask.locator("void-button", { hasText: "Cancel" }).click();
      await expect(ask).toHaveCount(0);
      expect(calls).toEqual([]);

      await openResize(page);
      await expect(field).toHaveValue("");
      await field.fill(" 40G ");
      await page.keyboard.press("Enter");
      await expect.poll(() => calls.splice(0)).toEqual(['POST /v1/drives/drv-data/resize {"size":"40G"}']);
      await expect(notice(page)).toContainText("Resize runner-data succeeded");
      expect(await crowded(page)).toEqual([]);
    });

    test("an operator changes the owner of a stopped VM only", async ({ page }) => {
      const calls = await open(page, "#/vms/running");
      const detail = card(page, "vm-detail");
      for (const id of ["running", "paused"]) {
        await page.goto(`${srv.url}/ui/#/vms/${id}`);
        await expect(detail.locator("h3")).toHaveText(`vm-${id}`);
        await expect(detail.locator("[data-action='delete-vm']")).toBeVisible();
        await expect(detail.locator("[data-action='vm-menu']")).toHaveCount(0);
      }
      const ask = card(page, "vm-owner");
      for (const [id, owner] of [["stopped", "agent-a"], ["created", ""]]) {
        await page.goto(`${srv.url}/ui/#/vms/${id}`);
        await expect(detail.locator("h3")).toHaveText(`vm-${id}`);
        expect(await crowded(page)).toEqual([]);
        await openOwner(page);
        await expect(ask.locator("void-dialog-title")).toHaveText("Change VM owner");
        await expect(ask.locator("void-dialog-actions void-button")).toHaveText([/^\s*Cancel\s*$/, /^\s*Save\s*$/]);
        const field = ask.getByLabel("New owner");
        await expect(field).toHaveValue(owner);
        await expect(ask.locator("[data-action='dialog-submit']")).toHaveAttribute("disabled", /.*/); // unchanged
        await field.fill("agent-b");
        await ask.locator("[data-action='dialog-submit']").click();
        await expect.poll(() => calls.splice(0)).toEqual([`PUT /v1/vms/${id}/owner {"owner":"agent-b","expected_owner":"${owner}"}`]);
        await expect(notice(page)).toContainText(`Change owner of vm-${id} succeeded`);
      }
    });

    test("the Disk page shows storage usage by category", async ({ page }) => {
      await open(page, "#/disk");
      const usage = card(page, "storage-usage");
      await expect(usage.locator("h2")).toHaveText("Storage usage");
      await expect(usage.locator("th")).toHaveText(["Category", "Count", "Used"]);
      // both pages of the answer are added up; what the daemon does not measure is not shown as 0
      await expect(usageRows(page)).toHaveText([/Jobs\s*2\s*1 GiB/, /VMs\s*4\s*–/, /Drives\s*2\s*12 GiB/]);
      await expect(usage.locator("[data-field='storage-stale']")).toHaveCount(0);
      expect(await fits(page)).toBe(true);
    });

    test("stale quotas are said, and the drives left out are not shown as none", async ({ page }) => {
      await page.route("**/v1/storage/usage?*", (r) =>
        r.fulfill({ json: { service: "nexus", incomplete: true, incomplete_reason: "STORAGE_INCOMPLETE_REASON_STALE", buckets: [{ kind: "artifact", id: "j", live_bytes: "1024" }] } }),
      );
      await open(page, "#/disk");
      await expect(card(page, "storage-usage").locator("[data-field='storage-stale']")).toHaveText("Some drive sizes are out of date while filesystem quotas rescan.");
      await expect(usageRows(page)).toHaveText([/Jobs\s*1\s*1 KiB/, /VMs\s*4\s*–/, /Drives\s*–\s*–/]);
      expect(await fits(page)).toBe(true);
    });

    test("the Shared storage page lists the host shares the caller may attach", async ({ page }) => {
      await open(page, "#/nfs");
      const shares = card(page, "host-shares");
      await expect(shares.locator("h2")).toHaveText("Host shares");
      await expect(shares.locator("li")).toHaveText([/accounts\/team-a, accounts\/team-c\/x\s*\/run\/accounts\s+rw/, /models\s*\/models\s+ro/]);
      await expect(shares.locator("void-button, button, input")).toHaveCount(0);
      expect(await fits(page)).toBe(true);
    });
  });
}

test("without the permission a stopped VM has no Change owner", async ({ page }) => {
  state.vmOwnerAdmin = false;
  await open(page, "#/vms/stopped");
  const auth = page.waitForResponse((r) => r.url().endsWith("/v1/auth/me"));
  await auth;
  await expect(card(page, "vm-detail").locator("[data-action='delete-vm']")).toBeVisible();
  await expect(card(page, "vm-detail").locator("[data-action='vm-menu']")).toHaveCount(0);
});

test("a refused resize or owner change says why", async ({ page }) => {
  await open(page, "#/drives", { status: 400, json: { status: 400, detail: "drive uses more than 1G" } });
  await openResize(page);
  await card(page, "drive-resize").getByLabel("New size").fill("1G");
  await page.keyboard.press("Enter");
  await expect(notice(page)).toContainText("drive uses more than 1G");
  await page.goto(`${srv.url}/ui/#/vms/stopped`);
  await openOwner(page);
  await card(page, "vm-owner").getByLabel("New owner").fill("agent-b");
  await page.keyboard.press("Enter");
  await expect(card(page, "vm-owner")).toHaveCount(0);
  await expect(notice(page)).toContainText("drive uses more than 1G");
});

test("no host shares for the caller, and none said by the daemon", async ({ page }) => {
  await page.route("**/v1/host-shares", (r) => r.fulfill({ json: [{ name: "cache", container_path: "/cache", writable: true, attachable: false }] }));
  await open(page, "#/nfs");
  await expect(card(page, "host-shares")).toContainText("No host shares are available for this account.");
  await page.unroute("**/v1/host-shares");
  await page.route(/\/v1\/(host-shares|storage\/usage)/, (r) => r.fulfill({ status: 404, json: { detail: "not found" } }));
  await page.reload();
  await expect(card(page, "cluster-nfs")).toBeVisible();
  await expect(card(page, "host-shares")).toHaveCount(0);
  await page.goto(`${srv.url}/ui/#/disk`);
  await expect(page.locator("main h1")).toBeVisible();
  await expect(card(page, "storage-usage")).toHaveCount(0);
});

// Screenshots for review, only when NEXUS_SHOTS names a directory for them.
test("parity screenshots", async ({ browser }) => {
  test.skip(!process.env.NEXUS_SHOTS, "NEXUS_SHOTS is not set");
  const dir = resolve(process.env.NEXUS_SHOTS!);
  mkdirSync(dir, { recursive: true });
  for (const colorScheme of ["light", "dark"] as const) {
    for (const viewport of sizes) {
      const page = await browser.newPage({ viewport, colorScheme });
      await page.addInitScript((theme) => localStorage.setItem("nexus-theme", theme), colorScheme);
      const shot = async (name: string) => {
        await page.waitForTimeout(300);
        expect(await crowded(page), name).toEqual([]);
        await page.screenshot({ path: join(dir, `${name}-${viewport.width}-${colorScheme}.png`) });
      };
      await open(page, "#/drives");
      await page.locator("[data-field='drives-table'] tbody tr", { hasText: "runner-data" }).getByRole("button", { name: "More actions" }).click();
      await shot("drive-menu");
      await page.locator("void-dropdown-menu-item[data-action='resize-drive']:visible").click();
      await shot("drive-resize");
      await page.keyboard.press("Escape");
      await page.goto(`${srv.url}/ui/#/vms/stopped`);
      await card(page, "vm-detail").getByRole("button", { name: "More actions" }).click();
      await shot("vm-menu");
      await page.locator("void-dropdown-menu-item[data-action='change-vm-owner']").click();
      await shot("vm-owner");
      await page.keyboard.press("Escape");
      await page.goto(`${srv.url}/ui/#/nfs`);
      await card(page, "host-shares").scrollIntoViewIfNeeded();
      await shot("host-shares");
      await page.goto(`${srv.url}/ui/#/disk`);
      await expect(card(page, "storage-usage")).toBeVisible();
      await shot("storage-usage");
      await page.route("**/v1/storage/usage?*", (r) => r.fulfill({ json: { incomplete: true, incomplete_reason: "STORAGE_INCOMPLETE_REASON_STALE", buckets: [] } }));
      await page.reload();
      await expect(card(page, "storage-usage")).toBeVisible();
      await shot("storage-stale");
      await page.close();
    }
  }
});
