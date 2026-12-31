// Three rules of the WorkFort design guide, on the Jobs and the Cluster & VMs screens: names in the
// reading typeface (the names of jobs are looked at in jobs-shell.spec.ts, which has a queue), a state as a dot and a word, and a tab's count after its name, not in brackets.
// NEXUS_SHOTS=<dir> also keeps pictures at 1440x900, in Voidable's Aurora theme with no skin.
import { mkdirSync } from "node:fs";
import { expect, test, type Locator, type Page } from "@playwright/test";
import { startMockServer, type MockState } from "./mock";

const state: MockState = { lending: true, cordoned: true };
let srv: Awaited<ReturnType<typeof startMockServer>>;
test.beforeAll(async () => void (srv = await startMockServer(state)));
test.afterAll(() => srv.close());
test.use({ viewport: { width: 1440, height: 900 } });

const mounts = [
  { name: "shared-datasets", mount_point: "/mnt/nexus/datasets", mounted: true, active_transport: "rdma", source: "10.88.0.11:/exports/datasets" },
  { name: "shared-artifacts", mount_point: "/mnt/nexus/artifacts", mounted: false, source: "10.88.0.12:/exports/artifacts" },
  { name: "shared-models", mount_point: "/mnt/nexus/models", mounted: false, error: "connection refused", source: "10.88.0.13:/exports/models" },
];

const inSans = (l: Locator) => expect(l).toHaveCSS("font-family", /^"?Inter/);
const inMono = (l: Locator) => expect(l).toHaveCSS("font-family", /^"?JetBrains Mono/);

async function open(page: Page, address: string) {
  await page.route(/\/v1\/storage\/nfs$/, (r) => r.fulfill({ json: { mounts } }));
  await page.route(/\/v1\/node\/status$/, async (r) => {
    const res = await r.fetch();
    const body = await res.json();
    await r.fulfill({ response: res, json: { ...body, schedule: { ...body.schedule, ephemeral: true } } });
  });
  await page.goto(`${srv.url}/ui/${address}`);
}

async function shot(page: Page, name: string) {
  const dir = process.env.NEXUS_SHOTS;
  if (!dir) return;
  mkdirSync(dir, { recursive: true });
  await page.addStyleTag({ path: "node_modules/@voidable/theme/dist/themes/aurora.css" });
  await page.evaluate(() => document.documentElement.setAttribute("data-void-theme", "aurora"));
  for (const theme of ["dark", "light"]) {
    await page.evaluate((t) => document.documentElement.setAttribute("data-theme", t), theme);
    await page.waitForTimeout(300);
    await page.screenshot({ path: `${dir}/${name}-${theme}.png` });
  }
}

test("names are in the reading typeface, exact values stay monospace", async ({ page }) => {
  await open(page, "#/");
  await inSans(page.locator(".ls-brand"));
  await inSans(page.locator("[data-field='machine-select']"));

  await open(page, "#/machines");
  await inSans(page.locator("[data-card='machine'] h3").first());

  await open(page, "#/cluster");
  await inSans(page.locator("[data-card='cluster-node'] .ls-meta .ls-name"));
  await inSans(page.locator(".ls-umem-node-head .ls-name").first());

  await open(page, "#/nfs");
  const cells = page.locator("[data-field='nfs-table'] tbody tr").first().locator("td");
  await inSans(cells.nth(0));
  await inMono(cells.nth(1));
  await inMono(cells.nth(4));
});

test("the node's header has one state and a quiet line, no badges", async ({ page }) => {
  await open(page, "#/cluster");
  const head = page.locator("[data-card='cluster-node'] .ls-panel-head");
  await expect(head.locator("void-state")).toHaveText("cordoned");
  await expect(head.locator("void-state")).toHaveAttribute("color", "warning");
  await expect(head.locator("[data-field='node-attributes']")).toHaveText("ephemeral · lending memory · raft leader");
  await expect(head.locator("void-badge")).toHaveCount(0);
  await head.scrollIntoViewIfNeeded();
  await shot(page, "cluster-top");
  await head.evaluate((el) => el.scrollIntoView({ block: "center" }));
  await shot(page, "cluster-node");

  await page.locator("[data-action='toggle-cordon']").click();
  await expect(head.locator("void-state")).toHaveCount(0);
  await page.setViewportSize({ width: 390, height: 844 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
});

test("the memory panel says each state in a word, and lists as many VMs as the counts say", async ({ page }) => {
  await open(page, "#/cluster");
  await expect(page.locator(".ls-pagehead h1")).toHaveText("Cluster & VMs");
  await expect(page.locator(".ls-pagehead .ls-crumb")).toHaveCount(0); // it would repeat the title

  const nodes = page.locator("[data-field='umem-nodes'] [data-field='umem-node-state']");
  await expect(nodes).toHaveText(["online", "online"]);
  for (const n of await nodes.all()) await expect(n).toHaveAttribute("color", "success");
  expect(await nodes.first().evaluate((el) => el.localName)).toBe("void-state");

  const vms = page.locator("[data-card='umem-vms'] li");
  await expect(vms.locator("void-state")).toHaveText(["running", "stopped", "running"]);
  for (const [i, color] of ["success", "default", "success"].entries()) await expect(vms.nth(i).locator("void-state")).toHaveAttribute("color", color);
  // all VMs of the cluster, each once: not only the running ones, not a peer's twice
  await expect(vms).toHaveCount(3);
  await expect(page.locator("[data-field='count-vms']")).toHaveText("3");
  await expect(page.locator("a[href='#/vms']")).toContainText("3");

  const cards = (await page.locator(".ls-umem-compare").boundingBox())!;
  const line = (await page.locator("[data-field='umem-nodes']").boundingBox())!;
  expect(Math.round(line.y - cards.y - cards.height)).toBe(24);
});

test("a mount's state is a dot and a word, a failed one a triangle and a word", async ({ page }) => {
  await open(page, "#/nfs");
  const states = page.locator("[data-field='nfs-state']");
  await expect(states.locator("void-state")).toHaveText(["mounted", "unmounted"]);
  for (const [i, color] of ["success", "default"].entries()) await expect(states.nth(i).locator("void-state")).toHaveAttribute("color", color);
  await expect(states.nth(2)).toContainText("connection refused");
  await expect(states.nth(2).locator("void-state")).toHaveCount(0);
  await expect(states.nth(2).locator("[data-field='nfs-failed']")).toHaveText("unmounted");
  await expect(states.nth(2).locator("[data-field='nfs-failed'] svg")).toBeVisible();
  // nothing to show is an empty cell, not a dash
  await expect(page.locator("[data-field='nfs-table'] tbody tr").nth(1).locator("td").nth(2)).toHaveText("");
  await expect(page.locator("[data-field='nfs-table']")).not.toContainText("—");
  await expect(states.locator("void-badge")).toHaveCount(0);
  // the dot is drawn by the theme
  expect(await states.first().locator("void-state").evaluate((el) => getComputedStyle(el, "::before").width)).toBe("8px");
  await shot(page, "cluster-nfs");
});

test("a tab's count follows its name, without brackets", async ({ page }) => {
  await open(page, "#/nfs");
  await expect(page.locator("[data-field='count-nfs']")).toHaveText("3");
  const quiet = await page.locator("[data-field='count-nfs']").evaluate((el) => getComputedStyle(el).color !== getComputedStyle(el.parentElement!).color);
  expect(quiet).toBe(true);
  await expect(page.locator("void-tabs-trigger[value='nfs']")).toHaveText(/^\s*Storage \(NFS\)\s+3\s*$/);
  await expect(page.locator("void-tabs-trigger[value='vms']")).toHaveText(/^\s*MicroVMs\s+\d+\s*$/);
  await expect(page.locator("void-tabs-trigger[value='drives']")).toHaveText(/^\s*Drives\s+\d+\s*$/);
});
