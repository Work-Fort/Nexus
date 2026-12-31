// Three rules of the WorkFort design guide, on the Jobs and the Machines and Shared storage screens: names in the
// reading typeface (the names of jobs are looked at in jobs-shell.spec.ts, which has a queue), a state as a dot and a word, and the count of a page's rows in the sidebar.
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
  await expect(page.locator(".ls-pagehead h1")).toHaveText("Machines");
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
  await expect(page.locator("[data-field='nav-count-vms']")).toHaveText("3");
  await expect(page.locator("a[href='#/vms']")).toContainText("3");

  // the states share one left edge at the row's right end; the runtime is a gray tag, not a green badge
  const dots = await vms.locator("void-state").evaluateAll((all) => all.map((el) => Math.round(el.getBoundingClientRect().left)));
  expect(new Set(dots).size).toBe(1);
  for (const row of await vms.all()) expect(await row.evaluate((el) => el.lastElementChild!.localName)).toBe("void-state");
  await expect(vms.locator("void-tag")).toHaveText(["kata-clh", "containerd", "kata-clh"]);
  await expect(vms.locator("void-badge")).toHaveCount(0);

  // the free part of the bars and its key are filled with one gray
  const free = await page.locator(".ls-umem-seg-free").evaluateAll((all) => all.map((el) => getComputedStyle(el).backgroundColor));
  expect(new Set(free).size).toBe(1);
  expect(free[0]).not.toMatch(/^rgba\(0, 0, 0, 0\)$|transparent/);

  const legend = (await page.locator(".ls-umem-legend").boundingBox())!;
  const cards = (await page.locator(".ls-umem-compare").boundingBox())!;
  expect(Math.round(cards.y - legend.y - legend.height)).toBe(32);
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
  await shot(page, "shared-storage");
});

test("the node's and the mounts' buttons have Voidable's normal size", async ({ page }) => {
  await open(page, "#/machines");
  for (const action of ["toggle-lend", "toggle-cordon", "drain-node"]) await expect(page.locator(`[data-action='${action}']`)).toHaveAttribute("size", "md");
  await open(page, "#/nfs");
  await expect(page.locator("[data-card='cluster-nfs'] h2")).toContainText("NFS mounts");
  const buttons = page.locator("[data-field='nfs-table'] void-button");
  await expect(buttons).toHaveText(["Unmount", "Mount", "Mount"]);
  for (const b of await buttons.all()) await expect(b).toHaveAttribute("size", "md");
});

test("on a phone each mount is a block: name and state, the mount point, the button", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await open(page, "#/nfs");
  const rows = page.locator("[data-field='nfs-table'] tbody tr");
  await expect(rows).toHaveCount(3);
  for (const row of await rows.all()) {
    const name = (await row.locator("td").first().boundingBox())!;
    const state = (await row.locator("void-state, [data-field='nfs-failed']").boundingBox())!;
    const point = (await row.locator("[data-label='Mount point']").boundingBox())!;
    const button = (await row.locator("void-button").boundingBox())!;
    expect(state.y).toBeLessThan(name.y + name.height);
    expect(point.y).toBeGreaterThanOrEqual(name.y + name.height);
    expect(button.y).toBeGreaterThan(point.y);
    for (const b of [name, state, point, button]) expect(b.x + b.width).toBeLessThanOrEqual(390);
  }
  expect(await page.locator("[data-field='nfs-table']").evaluate((el) => el.scrollWidth <= el.clientWidth)).toBe(true);
});

test("the cluster's pages have no tabs, and the sidebar counts what each holds", async ({ page }) => {
  for (const [route, title, action, count] of [
    ["#/machines", "Machines", "machines", "2"],
    ["#/cluster", "Machines", "machines", "2"],
    ["#/nfs", "Shared storage", "storage", "3"],
    ["#/vms", "MicroVMs", "vms", "3"],
    ["#/drives", "Drives", "drives", "3"],
  ]) {
    await open(page, route);
    await expect(page.locator(".ls-pagehead h1")).toHaveText(title);
    await expect(page.locator(".ls-pagehead .ls-crumb")).toHaveCount(0);
    await expect(page.locator("main void-tabs")).toHaveCount(0);
    await expect(page.locator(".ls-navlinks a[aria-current='page']")).toHaveAttribute("data-action", action);
    await expect(page.locator(`[data-field='nav-count-${action}']`)).toHaveText(count);
  }
});

test("Machines: the cluster's sections in order, then every machine and what this one does", async ({ page }) => {
  await open(page, "#/machines");
  await expect(page.locator("[data-card='machine']")).toHaveCount(2);
  const found = await page.locator("main [data-card]").evaluateAll((all) => all.map((el) => el.getAttribute("data-card")));
  const wanted = ["unified-memory", "cluster-node", "cluster-members", "machine", "queue"];
  expect(found.filter((c, i) => wanted.includes(c!) && found.indexOf(c) === i)).toEqual(wanted);
  await expect(page.locator("[data-field='version']")).toBeVisible();
});

test("on a phone the current screen's link is in view in the strip", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await open(page, "#/nfs");
  await expect(page.locator("a[data-action='storage']")).toBeInViewport({ ratio: 1 });
  await page.evaluate(() => (location.hash = "#/"));
  await expect(page.locator("a[data-action='jobs']")).toBeInViewport({ ratio: 1 });
});

test("on a phone the current screen's link stays in view when the counts arrive late, until the reader moves the strip", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  let release = () => {};
  const held = new Promise<void>((done) => (release = done));
  // enough rows that the counts before the link are wide
  const many = Array.from({ length: 1000 }, (_, i) => ({ id: `x${i}`, name: `x${i}` }));
  for (const list of [/\/v1\/vms(\?.*)?$/, /\/v1\/drives(\?.*)?$/])
    await page.route(list, async (r) => {
      await held;
      await r.fulfill({ json: many });
    });
  await open(page, "#/nfs");
  const link = page.locator("a[data-action='storage']");
  const strip = page.locator(".ls-navlinks");
  await expect(page.locator("[data-field='nav-count-storage']")).toHaveText("3");
  await expect(link).toBeInViewport({ ratio: 1 });
  await expect(page.locator("[data-field='nav-count-vms']")).toHaveCount(0);
  const before = await strip.evaluate((el) => el.scrollLeft);
  release();
  await expect(page.locator("[data-field='nav-count-vms']")).toHaveText("1000");
  await expect(page.locator("[data-field='nav-count-drives']")).toHaveText("1000");
  await expect.poll(() => strip.evaluate((el) => el.scrollLeft)).toBeGreaterThan(before);
  await expect(link).toBeInViewport({ ratio: 1 });

  // once the reader has moved the strip, a change of width leaves it where they put it
  await strip.dispatchEvent("wheel");
  await strip.evaluate((el) => (el.scrollLeft = 0));
  await page.locator("[data-field='nav-count-vms']").evaluate((el) => (el.style.paddingInline = "20px"));
  await page.evaluate(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done))));
  expect(await strip.evaluate((el) => el.scrollLeft)).toBe(0);
});

test("pictures of Machines and Shared storage on a desktop and a phone", async ({ page }) => {
  test.skip(!process.env.NEXUS_SHOTS, "NEXUS_SHOTS is not set");
  for (const [width, height] of [[1440, 900], [390, 844]]) {
    await page.setViewportSize({ width, height });
    for (const [route, name] of [["#/machines", "machines"], ["#/nfs", "shared-storage"]]) {
      await open(page, "#/"); // the pictures' theme stays on the page until it is loaded anew
      await open(page, route);
      await page.reload();
      await expect(page.locator(".ls-panel").first()).toBeVisible();
      await expect(page.locator("[data-field='nav-count-storage']")).toHaveText("3");
      await shot(page, `${name}-${width}x${height}`);
    }
  }
});
