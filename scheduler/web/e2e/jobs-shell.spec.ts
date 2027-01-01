// The shell and the Jobs screen over a fixed queue: the three lists with the chosen job beside them,
// what a read-only peer leaves out, and the words of the paused, halted and empty states.
// NEXUS_SHOTS=<dir> also keeps pictures of each state, in Voidable's Aurora theme with no skin.
import { mkdirSync } from "node:fs";
import { expect, test, type Page } from "@playwright/test";
import { crowded } from "./crowded";
import { startMockServer } from "./mock";

let srv: Awaited<ReturnType<typeof startMockServer>>;
test.beforeAll(async () => void (srv = await startMockServer({ lending: false, cordoned: false })));
test.afterAll(() => srv.close());

const desktop = { width: 1440, height: 900 };
const phone = { width: 390, height: 844 };
const ago = (min: number, s = 0) => new Date(Date.now() - (min * 60 + s) * 1000).toISOString();

const progress = (step: number, steps: number, done: number, eta: number) => ({ step, steps, steps_done: step - 1, fraction: (step - 1 + done) / steps, report: { done: Math.round(done * 3000), total: 3000, unit: "frames" }, eta_seconds: eta });
const summary = (id: string, owner: string, state: string, extra = {}) => ({ id, owner, state, priority: 0, attempt: 1, server: "none", server_spec: "baseline", steps: 3, steps_done: 3, submitted_at: ago(90), ...extra });
const queueState = {
  seq: 1,
  installed: "baseline",
  machine: "walk-box",
  paused: false,
  no_model_server: true,
  outputs_enabled: true,
  current_job: "render-episode-14",
  current_state: "running",
  current_since: ago(15),
  progress: progress(3, 4, 0.62, 18 * 60),
  build_slots: 2,
  builds: [{ id: "app-server-main", owner: "kaz", state: "running", since: ago(3), progress: progress(1, 2, 0.56, 6 * 60) }],
  builds_pending: 2,
  builds_waiting: [
    { id: "app-server-tests", owner: "kaz", priority: 0, index: 1, steps: 2 },
    { id: "kernel-6-18", owner: "anvil", priority: 0, index: 2, steps: 2, hold: "memory: needs 24 GiB" },
  ],
  background_slots: 1,
  background: [{ id: "nightly-scrub", owner: "infrastructure", state: "running", since: ago(9), progress: progress(1, 1, 0.18, 41 * 60) }],
  memory: { capacity_gib: 64, reserved_gib: 4, usable_gib: 60, main: "render-episode-14", main_gib: 32, builds: 1, builds_gib: 8, kept_gib: 0, free_gib: 20 },
  counts: { running: 3, pending: 4, done: 9 },
};
const orderRows = [
  { ...summary("render-episode-15", "showrunner", "pending"), index: 1, restart_before: false, starts_in_seconds: 18 * 60 },
  { ...summary("voice-episode-15", "showrunner", "pending"), index: 2, restart_before: false, starts_in_seconds: 52 * 60 },
];
const recent = [
  summary("voice-episode-13", "showrunner", "failed", { error: "step_failed", started_at: ago(18), finished_at: ago(14), seconds: 218 }),
  summary("app-server-old", "kaz", "done", { lane: "build", started_at: ago(40), finished_at: ago(31), seconds: 540 }),
  summary("render-episode-13", "kaz", "cancelled", { started_at: ago(80), finished_at: ago(65), seconds: 900 }),
];
const step = (name: string, outcome?: string, from?: string, to?: string) => ({ name, tool: "fake", outcome, started_at: from, finished_at: to, spans: 0 });
const details: Record<string, { steps: { tool: string }[]; ran: ReturnType<typeof step>[] }> = {
  "render-episode-14": {
    steps: [{ tool: "fetch" }, { tool: "prepare" }, { tool: "frames" }, { tool: "encode" }],
    ran: [step("01-fetch", "ok", ago(15), ago(14, 12)), step("02-prepare", "ok", ago(14), ago(11, 50)), step("03-frames", "running", ago(11, 32))],
  },
  "voice-episode-13": {
    steps: [{ tool: "fetch" }, { tool: "mix" }, { tool: "encode" }],
    ran: [step("01-fetch", "ok", ago(18), ago(17, 29)), step("02-mix", "failed", ago(17), ago(13, 53))],
  },
};

interface Options {
  queue?: object;
  order?: object[];
  recent?: object[];
  peers?: object;
  me?: object;
}

// openJobs shows the page over that queue and records what it asks the daemon to change.
async function openJobs(page: Page, o: Options = {}, address = "#/"): Promise<string[]> {
  const calls: string[] = [];
  let q = { ...queueState, ...o.queue } as Record<string, unknown>;
  await page.route(/\/v1\//, async (r) => {
    const req = r.request();
    const url = new URL(req.url());
    const path = url.pathname.replace(/^\/v1\/peers\/[^/]+/, "");
    if (req.method() !== "GET") {
      calls.push(`${req.method()} ${path}`);
      if (path === "/v1/queue/pause" || path === "/v1/queue/resume") q = { ...q, paused: path.endsWith("pause") };
      return r.fulfill({ json: path.endsWith("/requeue") ? { id: "voice-episode-13.r2", attempt: 2 } : q });
    }
    const named = /^\/v1\/jobs\/([^/]+)$/.exec(path);
    if (path.endsWith("/log")) return r.fulfill({ contentType: "text/plain", body: [1861, 1862, 1863, 1864, 1865].map((n) => `frame ${n} of 3000 written`).join("\n") });
    if (named) {
      const id = decodeURIComponent(named[1]);
      const d = details[id] ?? { steps: [{ tool: "fetch" }, { tool: "test" }], ran: [] };
      return r.fulfill({ json: { id, owner: "kaz", priority: 0, attempt: 1, state: "running", submitted_at: ago(90), spec: { steps: d.steps }, run: { restarted: false, steps: d.ran } } });
    }
    if (path === "/v1/jobs") {
      const jobs = url.searchParams.get("state")?.includes("done") ? (o.recent ?? recent) : [summary("render-episode-14", "kaz", "running")];
      return r.fulfill({ json: { jobs, total: jobs.length } });
    }
    if (path === "/v1/auth/me" && o.me) return r.fulfill({ json: o.me });
    if (path === "/v1/changes") return; // the long poll stays open
    if (path === "/v1/vms") return r.fulfill({ json: [{ id: "vm-1", name: "ci-runner", state: "running" }, { id: "vm-2", name: "sandbox", state: "stopped" }] });
    if (path === "/v1/storage/nfs") return r.fulfill({ json: { mounts: [{ name: "datasets", mount_point: "/mnt/datasets", mounted: true, source: "10.88.0.11:/datasets" }, { name: "models", mount_point: "/mnt/models", mounted: false, source: "10.88.0.11:/models" }] } });
    if (path === "/v1/drives") return r.fulfill({ json: [{ id: "drv-1", name: "data" }] });
    if (path === "/v1/queue") return r.fulfill({ json: q });
    if (path === "/v1/queue/order") return r.fulfill({ json: { jobs: o.order ?? orderRows } });
    if (path === "/v1/peers") return r.fulfill({ json: o.peers ?? { self: "walk-box", allow_write: false, peers: [] } });
    return r.fallback();
  });
  await page.goto("about:blank"); // the same address again would not load the page anew
  await page.goto(`${srv.url}/ui/${address}`);
  await expect(page.locator(".ls-jobs-head h1")).toHaveText("Jobs");
  return calls;
}

const tab = (page: Page, name: string) => page.locator(`void-tabs-trigger[value='${name}']`);
const rows = (page: Page) => page.locator("[data-job-row]");
const row = (page: Page, id: string) => page.locator(`[data-job-row="${id}"]`);
const pane = (page: Page) => page.locator("[data-card='job-pane']");
const action = (page: Page, name: string) => page.locator(`[data-action='${name}']`);
const nav = (page: Page, name: string) => page.locator(`.ls-navlinks a[data-action='${name}']`);
const fits = (page: Page) => page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth);
const idle = { current_job: undefined, current_state: undefined, progress: undefined, builds: [], builds_waiting: [], background: [], memory: { ...queueState.memory, main_gib: 0, builds_gib: 0, free_gib: 60 } };
const peerList = { self: "walk-box", allow_write: false, peers: [{ name: "mill-box", health: "up", pending: 4 }, { name: "forge-box", health: "up", pending: 0 }] };

test("TestJobsMasterDetailTabsAndActions", async ({ page }) => {
  await page.setViewportSize(desktop);
  const calls = await openJobs(page);
  await expect(page.locator(".ls-brand")).toHaveAttribute("aria-label", "Compute");
  await expect(nav(page, "jobs")).toHaveAttribute("aria-current", "page");
  await expect(page.locator("[data-field='nav-count-jobs']")).toHaveText("7");
  await expect(page.locator("[data-field='nav-count-storage']")).toHaveText("2");
  await expect(page.locator(".ls-navlinks a[data-action='disk'] + a")).toHaveText(/^\s*Shared storage\s*2\s*$/);
  await expect(nav(page, "vms")).toBeVisible();
  await expect(nav(page, "states")).toHaveCount(0); // this node runs no model server
  await expect(page.locator("[data-card='cap-server']")).toHaveCount(0);
  await expect(page.locator("[data-card='cap-memory']")).toContainText("40 of 60 GiB");
  await expect(page.locator("[data-card='cap-builds']")).toContainText("1 of 2 slots");
  await expect(page.locator("[data-card='cap-background']")).toContainText("1 of 1 slot");

  // Running: the first job is chosen, another one can be
  await expect(rows(page)).toHaveCount(3);
  await expect(row(page, "render-episode-14")).toContainText("18 min left");
  await expect(row(page, "render-episode-14")).toContainText("main · kaz");
  await expect(pane(page).locator("h2")).toHaveText("render-episode-14");
  // the names of the jobs and of the product are read, not compared: the normal typeface
  for (const name of [page.locator(".ls-brand"), row(page, "render-episode-14").locator(".ls-job-row-name"), pane(page).locator("h2")]) await expect(name).toHaveCSS("font-family", /^"?Inter/);
  await expect(tab(page, "running")).toHaveText(/^\s*Running\s+3\s*$/);
  await expect(pane(page).locator("[data-field='job-lead']")).toHaveText("18 min left · step 3 of 4");
  await expect(pane(page).locator("[data-field='job-steps'] li")).toHaveCount(4);
  await expect(pane(page).locator("[data-field='job-steps'] li").nth(1)).toContainText("2:10");
  await expect(pane(page).locator("[data-field='job-log']")).toContainText("frame 1865 of 3000 written");
  expect(await crowded(page)).toEqual([]);
  await row(page, "nightly-scrub").click();
  await expect(pane(page).locator("h2")).toHaveText("nightly-scrub");
  await expect(row(page, "nightly-scrub")).toHaveAttribute("aria-current", "true");
  await action(page, "cancel").click();
  await expect.poll(() => calls).toContain("POST /v1/jobs/nightly-scrub/cancel");

  // the search looks at the name, the owner and the lane
  const search = page.locator("[data-field='jobs-search']");
  await search.fill("infra");
  await expect(rows(page)).toHaveCount(1);
  await search.fill("build");
  await expect(rows(page)).toHaveAttribute("data-job-row", "app-server-main");
  await search.fill("");

  await tab(page, "queued").click();
  await expect(rows(page)).toHaveCount(4);
  await expect(row(page, "render-episode-15")).toContainText("starts in 18 min");
  await expect(pane(page).locator("[data-field='job-lead']")).toHaveText("18 min until it starts");
  await action(page, "job-menu").click();
  await action(page, "down").click();
  await expect.poll(() => calls).toContain("POST /v1/jobs/render-episode-15/move");
  await row(page, "kernel-6-18").click();
  await expect(pane(page).locator("[data-field='job-lead']")).toContainText("memory: needs 24 GiB");
  expect(await crowded(page)).toEqual([]);

  await tab(page, "recent").click();
  await expect(rows(page)).toHaveCount(3);
  await expect(row(page, "voice-episode-13")).toContainText("main · showrunner · 14 min ago");
  await expect(pane(page).locator("[data-field='job-lead']")).toContainText("failed at step 2 of 3");
  await action(page, "retry").click();
  await expect.poll(() => calls).toContain("POST /v1/jobs/voice-episode-13/requeue");
  expect(await crowded(page)).toEqual([]);

  // the queue's menu: Pause, then Resume; no lane to reserve without a model server
  await action(page, "queue-menu").click();
  await expect(action(page, "reserve")).toHaveCount(0);
  await action(page, "pause-queue").click();
  await expect(page.locator("[data-card='queue-paused']")).toBeVisible();
  await action(page, "queue-menu").click();
  await action(page, "resume-queue").click();
  await expect(page.locator("[data-card='queue-paused']")).toHaveCount(0);
  expect(calls).toEqual(expect.arrayContaining(["POST /v1/queue/pause", "POST /v1/queue/resume"]));

  // a phone: the list, then the job alone, and back
  await page.setViewportSize(phone);
  await openJobs(page);
  await expect(rows(page)).toHaveCount(3);
  await expect(pane(page)).toHaveCount(0);
  expect(await crowded(page)).toEqual([]);
  expect(await fits(page)).toBe(true);
  await row(page, "render-episode-14").click();
  await expect(pane(page).locator("h2")).toHaveText("render-episode-14");
  await expect(page.locator(".ls-jobs-head")).toHaveCount(0);
  await expect(rows(page)).toHaveCount(0);
  expect(await crowded(page)).toEqual([]);
  expect(await fits(page)).toBe(true);
  await action(page, "jobs-back").click();
  await expect(rows(page)).toHaveCount(3);
  await expect(row(page, "render-episode-14")).toBeFocused();

  // the job's own page is one item away
  await row(page, "render-episode-14").click();
  await action(page, "job-menu").click();
  await action(page, "open-job").click();
  await expect(page).toHaveURL(/#\/job\/render-episode-14$/);
});

const height = (page: Page, selector: string) => page.locator(selector).first().evaluate((el) => el.getBoundingClientRect().height);
const left = (page: Page, selector: string) => page.locator(selector).first().evaluate((el) => el.getBoundingClientRect().left);

test("TestJobsCapacityCardsAndBars", async ({ page }) => {
  for (const viewport of [desktop, phone]) {
    await page.setViewportSize(viewport);
    await page.unrouteAll({ behavior: "ignoreErrors" });
    await openJobs(page);
    await expect(page.locator("void-card.ls-meter h2")).toHaveText(["Memory claimed", "Builds", "Background"]);
    await expect(rows(page)).toHaveCount(3);
    expect(await height(page, ".ls-meter .ls-bar")).toBe(8);
    expect(await height(page, ".ls-job-row .ls-bar")).toBe(4);
    expect(await page.locator(".ls-meter strong").first().evaluate((el) => getComputedStyle(el).fontSize)).toBe("26px");
    // the first tab starts where the job names do
    expect(Math.abs((await left(page, "void-tabs-trigger")) - (await left(page, ".ls-job-row-name")))).toBeLessThanOrEqual(1);
    const [memory, builds, background] = await page.locator(".ls-meter").evaluateAll((els) => els.map((el) => el.getBoundingClientRect().toJSON()));
    expect(builds.top).toBe(background.top);
    if (viewport === phone) expect(memory.right).toBe(background.right);
    else expect(memory.top).toBe(builds.top);
    expect(await fits(page)).toBe(true);
  }
});

test("TestJobsStepBarTooltips", async ({ page, browser }) => {
  await page.setViewportSize(desktop);
  await openJobs(page);
  const tips = page.locator(".ls-segments void-tooltip-content");
  await expect(tips).toHaveCount(4);
  expect(await height(page, ".ls-segments .ls-bar")).toBe(6);
  expect(await height(page, ".ls-segments void-tooltip-trigger")).toBe(24);
  // the four parts fill the width of the pane
  const widths = await page.locator(".ls-segments .ls-bar").evaluateAll((els) => els.map((el) => el.getBoundingClientRect().width));
  expect(widths.reduce((a, b) => a + b, 0)).toBeGreaterThan(0.95 * (await page.locator(".ls-job-lead").evaluate((el) => el.clientWidth)));
  // the pointer rests 10px under the middle of the bar, outside its 6px
  const bar = (await page.locator(".ls-segments .ls-bar").nth(2).boundingBox())!;
  await page.mouse.move(bar.x + bar.width / 2, bar.y + 13);
  await expect(tips.nth(2)).toBeVisible();
  await expect(tips.nth(2)).toHaveText(/^03-frames · running · 11:\d\d$/);
  const tip = (await tips.nth(2).boundingBox())!;
  expect(tip.y + tip.height).toBeLessThanOrEqual(bar.y);
  expect(Math.abs(tip.x + tip.width / 2 - (bar.x + bar.width / 2))).toBeLessThanOrEqual(2);
  await page.mouse.move(5, 5);
  await expect(tips.nth(2)).toBeHidden();
  await expect(tips.nth(3)).toHaveText("04-encode · pending"); // no time before it starts
  await expect(page.locator(".ls-segments [tabindex]")).toHaveCount(0); // no extra tab stops

  const context = await browser.newContext({ viewport: phone, hasTouch: true, isMobile: true });
  const touch = await context.newPage();
  await openJobs(touch);
  await row(touch, "render-episode-14").tap();
  const touched = touch.locator(".ls-segments void-tooltip-content");
  await touch.locator(".ls-segments void-tooltip-trigger").first().tap();
  await expect(touched.first()).toBeVisible();
  await expect(touched.first()).toHaveText("01-fetch · ok · 0:48");
  expect(await fits(touch)).toBe(true);
  await touch.locator("[data-field='job-lead']").tap();
  await expect(touched.first()).toBeHidden();
  await context.close();
});

test("TestShellNoLoginWarning", async ({ page }) => {
  for (const viewport of [desktop, phone]) {
    await page.setViewportSize(viewport);
    await page.unrouteAll({ behavior: "ignoreErrors" });
    await openJobs(page);
    const note = page.locator("[data-field='no-login-note']");
    await expect(page.locator(".ls-foot")).toHaveCount(0);
    await expect(note).toBeHidden();
    await action(page, "no-login").click();
    await expect(note).toBeVisible();
    await expect(note).toHaveText("This page has no login, and outputs.serve is on: job logs and result files can be read by anything that can reach this address.");
    const box = (await note.boundingBox())!;
    expect(box.x).toBeGreaterThanOrEqual(0);
    expect(box.x + box.width).toBeLessThanOrEqual(viewport.width);
    // it leaves its triangle uncovered
    const mark = (await action(page, "no-login").boundingBox())!;
    if (viewport === phone) expect(box.y).toBeGreaterThanOrEqual(mark.y + mark.height);
    else expect(box.y + box.height).toBeLessThanOrEqual(mark.y);
    await page.keyboard.press("Escape");
    await expect(note).toBeHidden();

    // a long machine name does not push it out of the sidebar
    await page.unrouteAll({ behavior: "ignoreErrors" });
    await openJobs(page, { peers: { ...peerList, self: "render-workstation-basement-01" } });
    await expect(page.locator("[data-field='machine-select']")).toBeVisible();
    const right = (selector: string) => page.locator(selector).evaluate((el) => el.getBoundingClientRect().right);
    expect(await right("[data-action='theme']")).toBeLessThanOrEqual(await right(".ls-nav"));

    // a short one is shown whole: the box is as wide as it would be with all the room there is
    await page.unrouteAll({ behavior: "ignoreErrors" });
    await openJobs(page, { peers: peerList });
    const cut = await page.locator("[data-field='machine-select']").evaluate((el) => {
      const free = el.cloneNode(true) as HTMLElement;
      el.parentElement!.append(free);
      free.style.cssText = "position: absolute; max-width: none; width: max-content";
      const by = free.getBoundingClientRect().width - el.getBoundingClientRect().width;
      free.remove();
      return by;
    });
    expect(cut).toBeLessThanOrEqual(0.5);

    // someone signed in: the warning would not be true
    await page.unrouteAll({ behavior: "ignoreErrors" });
    const asked = page.waitForResponse(/\/v1\/auth\/me/);
    await openJobs(page, { me: { authenticated: true, subject: "kaz", can_console: true, is_admin: true } });
    await asked;
    await expect(rows(page)).toHaveCount(3);
    await expect(action(page, "no-login")).toHaveCount(0);
  }
});

test("a machine with a model server has States, its server and the lane to reserve", async ({ page }) => {
  await openJobs(page, { queue: { no_model_server: false } });
  await expect(nav(page, "states")).toBeVisible();
  await expect(page.locator("[data-card='cap-server']")).toContainText("Baseline");
  await action(page, "queue-menu").click();
  await action(page, "reserve").click();
  await expect(page.locator("[data-card='reserve-form']")).toBeVisible();
});

test("TestJobsReadOnlyPeerHidesWriteControls", async ({ page }) => {
  for (const viewport of [desktop, phone]) {
    await page.setViewportSize(viewport);
    await page.unrouteAll({ behavior: "ignoreErrors" });
    await openJobs(page, { peers: peerList, queue: { machine: "mill-box", paused: true } }, "?machine=mill-box#/");
    const banner = page.locator("[data-card='viewing-peer']");
    await expect(banner.locator("[data-field='banner-title']")).toHaveText("Viewing mill-box");
    await expect(banner.locator("[data-field='banner-body']")).toHaveText("Read-only view. Open mill-box directly to submit, cancel, or change jobs.");
    await expect(action(page, "back-to-self")).toHaveText("Back to walk-box");
    await expect(page.locator("[data-field='nav-count-machines']")).toHaveText("3");
    for (const name of ["running", "queued", "recent"]) {
      await tab(page, name).click();
      await rows(page).first().click();
      await expect(pane(page)).toBeVisible();
      for (const write of ["submit-a-job", "queue-menu", "cancel", "retry", "resume-job", "resume-queue-banner", "clear-the-halt", "top", "priority"]) await expect(action(page, write)).toHaveCount(0);
      if (viewport === phone) await action(page, "jobs-back").click();
    }
    expect(await crowded(page)).toEqual([]);
    expect(await fits(page)).toBe(true);
  }
  await action(page, "back-to-self").click();
  await expect(page).not.toHaveURL(/machine=/);
});

test("TestJobsEmptyAndPausedStates", async ({ page }) => {
  for (const viewport of [desktop, phone]) {
    await page.setViewportSize(viewport);
    await page.unrouteAll({ behavior: "ignoreErrors" });
    const calls = await openJobs(page, { queue: { paused: true } });
    const banner = page.locator("[data-card='queue-paused']");
    await expect(banner.locator("[data-field='banner-title']")).toHaveText("Queue paused");
    await expect(banner.locator("[data-field='banner-body']")).toHaveText("Running jobs will finish. Queued jobs wait until you resume.");
    await tab(page, "queued").click();
    await row(page, "render-episode-15").click();
    await expect(pane(page).locator("[data-field='job-lead']")).toHaveText("Paused — waits for the queue to resume");
    if (viewport === phone) await action(page, "jobs-back").click();
    await expect(action(page, "resume-queue-banner")).toHaveText("Resume");
    await action(page, "resume-queue-banner").click();
    await expect(banner).toHaveCount(0);
    expect(calls).toContain("POST /v1/queue/resume");

    await page.unrouteAll({ behavior: "ignoreErrors" });
    await openJobs(page, { queue: { halted: "engine_stop_failed", halted_detail: "container app-1 is still there" } });
    const halted = page.locator("[data-card='queue-halted']");
    await expect(halted.locator("[data-field='banner-title']")).toHaveText("Queue halted");
    await expect(halted.locator("[data-field='banner-body']")).toHaveText("The queue stopped due to an error. Review the details below before resuming. engine_stop_failed: container app-1 is still there");

    await page.unrouteAll({ behavior: "ignoreErrors" });
    await openJobs(page, { queue: idle, order: [], recent: [] });
    const empty = page.locator("[data-field='jobs-empty']");
    for (const [name, title, words] of [
      ["running", "No active jobs", "Jobs you submit appear here while they run."],
      ["queued", "No queued jobs", "Jobs waiting for a slot appear here."],
      ["recent", "No recent jobs", "Finished and failed jobs appear here."],
    ]) {
      await tab(page, name).click();
      await expect(empty).toHaveCount(1);
      await expect(empty.locator("p").first()).toHaveText(title);
      await expect(empty.locator("p").last()).toHaveText(words);
    }
    await expect(page.locator("[data-field='nav-count-jobs']")).toHaveCount(0);
    expect(await fits(page)).toBe(true);
  }
});

test("pictures of the Jobs screen in the Aurora theme", async ({ browser }) => {
  const dir = process.env.NEXUS_SHOTS;
  test.skip(!dir, "NEXUS_SHOTS names no directory");
  mkdirSync(dir!, { recursive: true });
  const picture = async (name: string, o: { size?: typeof desktop; light?: boolean; data?: Options; address?: string; tab?: string; job?: string; hover?: string; press?: string } = {}) => {
    const context = await browser.newContext({ viewport: o.size ?? desktop, deviceScaleFactor: 2, colorScheme: o.light ? "light" : "dark" });
    const page = await context.newPage();
    await openJobs(page, o.data, o.address);
    await page.addStyleTag({ path: "node_modules/@voidable/theme/dist/themes/aurora.css" });
    await page.evaluate(() => document.documentElement.setAttribute("data-void-theme", "aurora"));
    if (o.tab) await tab(page, o.tab).click();
    if (o.job) await row(page, o.job).click();
    if (o.press) await action(page, o.press).click();
    if (o.hover) await page.locator(o.hover).hover();
    await page.waitForTimeout(700);
    await page.screenshot({ path: `${dir}/${name}.png` });
    await context.close();
  };
  await picture("jobs-running-dark");
  await picture("jobs-running-light", { light: true });
  await picture("jobs-step-tooltip-dark", { hover: ".ls-segments void-tooltip:nth-child(3) void-tooltip-trigger" });
  await picture("jobs-no-login-dark", { press: "no-login" });
  await picture("jobs-phone-no-login-dark", { size: phone, press: "no-login" });
  await picture("jobs-queued-dark", { tab: "queued" });
  await picture("jobs-recent-dark", { tab: "recent" });
  await picture("jobs-paused-dark", { tab: "queued", data: { queue: { paused: true } } });
  await picture("jobs-empty-dark", { data: { queue: idle, order: [], recent: [] } });
  await picture("jobs-read-only-peer-dark", { data: { peers: peerList, queue: { machine: "mill-box" } }, address: "?machine=mill-box#/" });
  await picture("jobs-phone-running-dark", { size: phone });
  await picture("jobs-phone-detail-dark", { size: phone, job: "render-episode-14" });
  await picture("jobs-phone-paused-dark", { size: phone, tab: "queued", data: { queue: { paused: true } } });
  await picture("jobs-phone-empty-light", { size: phone, light: true, data: { queue: idle, order: [], recent: [] } });
});
