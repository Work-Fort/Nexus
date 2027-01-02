// A walk through the whole page in a real browser, one step after another, against a real
// daemon over the fake machine. Every step leaves a screenshot in e2e/screenshots/.
import { appendFileSync, existsSync, mkdirSync, readFileSync, renameSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Locator, type Page } from "@playwright/test";
import { crowded } from "./crowded";
import { Daemon, RPC_SERVER, ENGINE_IMAGE, ENGINE_SERVER, ENV_ENGINE_IMAGE, ENV_ENGINE_SERVER, LONG_VARIANT, RAM16, RAM4, jobDoc, stateFixtures } from "./daemon";

let d: Daemon;
const shots = process.env.NEXUS_SHOTS ?? "e2e/screenshots";

test.describe.configure({ mode: "serial" });
test.beforeAll(async () => {
  mkdirSync(shots, { recursive: true });
  d = await Daemon.create();
});
test.afterAll(async () => {
  await d?.stop();
  await Daemon.stopAll(); // a daemon a failed test left behind
});

// shot takes the picture from the top of the page, after colour transitions have ended. Every
// screen pictured is also held to the rule of at most four controls on one line.
async function shot(page: Page, name: string) {
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.waitForTimeout(500);
  await page.screenshot({ path: `${shots}/${name}.png`, fullPage: true });
  expect.soft(await crowded(page), `more than 4 controls on one line in ${name}`).toEqual([]);
}

// A note (toast) lies over nothing that is read: no heading, no card. That is so at the top of the
// page; on a page scrolled down (to a control below the fold) the strip stays in view over it.
async function noteCoversNothing(page: Page) {
  await page.evaluate(() => window.scrollTo(0, 0));
  const covered = await page.evaluate(() => {
    const hit: string[] = [];
    for (const note of document.querySelectorAll("void-toast")) {
      const n = note.getBoundingClientRect();
      for (const el of document.querySelectorAll(".ls-pagehead, .ls-headline, h1, h2, [data-card]")) {
        const r = el.getBoundingClientRect();
        if (r.width > 0 && r.height > 0 && n.left < r.right && r.left < n.right && n.top < r.bottom && r.top < n.bottom)
          hit.push(el.getAttribute("data-card") ?? el.className ?? el.tagName);
      }
    }
    return hit;
  });
  expect(covered).toEqual([]);
}

// open shows the Machines screen unless told otherwise: it holds the machine's status, the whole order
// and the history. The Jobs screen has its own tests (jobs-shell.spec.ts).
async function open(page: Page, hash = "#/machines") {
  await page.goto(d.url + "/ui/" + hash);
  await expect(page.locator(".ls-nav")).toContainText("Compute");
}

// Selectors use attributes that are meant to stay: data-card, data-action, data-job and
// data-restart on the page's own markup, and the reflected attributes of the void-* elements.
const cards: Record<string, string> = {
  Queue: "queue", "Model server": "server", Memory: "memory", "Running now": "running", Pending: "pending", Finished: "finished",
  Job: "job", Server: "job-server", Steps: "steps", "Server log counts": "journal", Results: "results",
  "Document and server variant": "document", "Dry run": "dry-run",
};
const card = (page: Page, name: string) => page.locator(`[data-card="${cards[name]}"]`);
const button = (scope: Page | Locator, name: string) => scope.locator(`[data-action="${name.toLowerCase().replace(/[^a-z0-9]+/g, "-")}"]`);
const pending = (page: Page) => card(page, "Pending");
const pendingRow = (page: Page, id: string) => pending(page).locator(`tr[data-job="${id}"]`);
const finishedRow = (page: Page, id: string) => card(page, "Finished").locator(`tr[data-job="${id}"]`);
// A pending row's actions are in its menu: open it, then choose.
const menuItem = (page: Page, id: string, name: string) => pendingRow(page, id).locator(`void-dropdown-menu-item[data-action="${name.toLowerCase()}"]`);
async function choose(page: Page, id: string, name: string) {
  await button(pendingRow(page, id), "menu").click();
  await menuItem(page, id, name).click();
  await expect(pendingRow(page, id).locator("void-dropdown-menu[open]")).toHaveCount(0);
}
// A state's other actions are in its row's menu.
async function chooseState(row: Locator, action: string) {
  await button(row, "state-menu").click();
  await button(row, action).click();
}
const queueBadge = (page: Page) => card(page, "Queue").locator("[data-field='state']");

// order reads the pending table top to bottom; "R" stands before a job Gufo is restarted for.
async function order(page: Page): Promise<string> {
  return pending(page)
    .locator("tbody tr")
    .evaluateAll((rows) => rows.map((r) => (r.hasAttribute("data-restart-before") ? "R " : "") + (r.getAttribute("data-job") ?? "?")).join(" "));
}

// Every step also watches the browser's console and the network. Anything a step does not
// expect (an error in the console, a script error, a request that failed or was refused)
// fails that step. A long poll cut off by leaving the page is not a failure.
let problems: string[] = [];
let expected: RegExp[] = [];
const expectProblems = (...patterns: RegExp[]) => expected.push(...patterns);

test.beforeEach(async ({ page }) => {
  problems = [];
  expected = [];
  // the sidebar asks once for the VMs, which a daemon without the VM service does not have
  expectProblems(/^response 404: GET (\/v1\/peers\/[^/]+)?\/v1\/vms$/);
  page.on("console", (m) => m.type() === "error" && !m.location().url.endsWith("/v1/vms") && problems.push(`console: ${m.text()}`));
  page.on("pageerror", (e) => problems.push(`script error: ${e.message}`));
  page.on("requestfailed", (r) => {
    const why = r.failure()?.errorText ?? "";
    if (!(why.includes("ERR_ABORTED") && r.url().includes("/v1/"))) problems.push(`request failed: ${r.method()} ${new URL(r.url()).pathname} ${why}`);
  });
  page.on("response", (r) => r.status() >= 400 && problems.push(`response ${r.status()}: ${r.request().method()} ${new URL(r.url()).pathname}`));
});
test.afterEach(async () => {
  expect(problems.filter((p) => !expected.some((re) => re.test(p)))).toEqual([]);
});

const expectOrder = (page: Page, want: string) => expect.poll(() => order(page)).toBe(want);

async function fillJob(page: Page, doc: unknown | string) {
  await page.locator("void-textarea textarea").fill(typeof doc === "string" ? doc : JSON.stringify(doc, null, 1));
}

test("01 an empty queue", async ({ page }) => {
  await open(page);
  await expect(queueBadge(page)).toHaveText("idle");
  await expect(pending(page)).toContainText("No pending jobs.");
  await expect(card(page, "Running now")).toContainText("Nothing is running.");
  await expect(card(page, "Finished")).toContainText("No finished jobs yet.");
  await expect(card(page, "Model server")).toContainText("baseline");
  await expect(card(page, "Model server")).toContainText("0.34.0");
  await expect(page.locator("void-alert")).toHaveCount(0); // loopback: no open-address warning
  await shot(page, "01-empty-queue");
});

test("02 submit: validate, dry run, submit", async ({ page }) => {
  await d.api("POST", "/v1/queue/pause"); // so the submitted jobs stay where they can be looked at
  await open(page);
  await button(page.locator(".ls-nav"), "Jobs").click();
  await button(page, "Submit a job").click();
  await expect(page).toHaveURL(/#\/submit$/);
  await expect(button(page, "Submit")).toHaveAttribute("aria-disabled", "true"); // nothing pasted yet
  await fillJob(page, jobDoc("first", "baseline", 5, "--spans", "3"));

  await button(page, "Validate").click();
  await expect(page.locator("void-alert")).toContainText("The job is valid. Nothing was queued.");
  await shot(page, "02a-validated");

  await button(page, "Dry run").click();
  const dry = card(page, "Dry run");
  await expect(dry).toContainText("It would be number 1 of 1 pending jobs");
  await expect(dry).toContainText("would not be restarted");
  await expect(dry).toContainText("No changes: this job runs on the baseline.");
  expect((await d.api("GET", "/v1/queue")).counts.pending).toBe(0);
  await shot(page, "02b-dry-run");

  await fillJob(page, jobDoc("first", RAM16, 5, "--spans", "3"));
  await button(page, "Dry run").click();
  await expect(dry).toContainText("would be restarted");
  await expect(dry.locator("pre")).toContainText("--cache-ram-bytes 17179869184");
  await shot(page, "02c-dry-run-variant");

  await fillJob(page, jobDoc("first", "baseline", 5, "--spans", "3"));
  await button(page, "Submit").click();
  await expect(page).toHaveURL(/#\/job\/first$/);
  await expect(page.locator("h1")).toContainText("first");
  await expect(page.locator("h1 [data-state='pending']")).toBeVisible();
  await shot(page, "02d-submitted");
});

test("03 a rejected job", async ({ page }) => {
  expectProblems(/422/); // the daemon refuses both documents; that is the point of this step
  await open(page, "#/submit");
  await fillJob(page, { id: "bad", owner: "walk", server: { flags: { "--a": "$(id)", "--port": "1" } }, steps: [{ tool: "bash", args: ["-c", "id"] }] });
  await button(page, "Submit").click();
  const alert = page.locator("void-alert");
  await expect(alert).toContainText("The job was not accepted");
  await expect(alert).toContainText("allowlist");
  await expect(alert).toContainText("bad value for --a");
  expect(await alert.locator("li").count()).toBeGreaterThanOrEqual(3); // every problem, not only the first
  await expect(page).toHaveURL(/#\/submit$/);
  await shot(page, "03a-rejected");

  await fillJob(page, "{ this is not JSON");
  await button(page, "Validate").click();
  await expect(alert).toContainText("The job was not accepted");
  await shot(page, "03b-not-json");
  expect((await d.api("GET", "/v1/queue")).counts.pending).toBe(1);
});

test("04 run order with the restart marker", async ({ page }) => {
  for (const [id, server] of [["base2", "baseline"], ["a16", RAM16], ["b4", RAM4], ["c16", RAM16]] as const) {
    await d.submit(jobDoc(id, server, 5, "--spans", "2"));
  }
  await open(page);
  // the baseline is installed: its jobs go first; a16 and c16 share a configuration
  await expectOrder(page, "first base2 R a16 c16 R b4");
  await expect(pendingRow(page, "b4")).toContainText("--cache-ram-bytes 4294967296");
  await expect(pendingRow(page, "b4")).toContainText("volume ~/.local/share/gufo/cache-disk at /cache");
  await expect(pendingRow(page, "first")).toContainText("baseline");
  // the restarts are said once, in the section's summary; a job on the configuration of
  // the one before it says "same as above"
  await expect(pending(page).locator("header")).toContainText("5 jobs · 2 Gufo restarts");
  await expect(pending(page).locator("tbody tr")).toHaveCount(5); // no marker rows
  await expect(pendingRow(page, "base2").locator("[data-field='same']")).toHaveText("same as above");
  await expect(pendingRow(page, "c16").locator("[data-field='same']")).toHaveText("same as above");
  await expect(pendingRow(page, "a16").locator("[data-field='same']")).toHaveCount(0);
  await expect(page.locator("body")).not.toContainText(/server restart/i);
  await shot(page, "04-run-order");
});

test("05 reprioritize", async ({ page }) => {
  await open(page);
  await button(pendingRow(page, "b4"), "priority").click();
  const dialog = page.locator("void-dialog[open]");
  await expect(dialog).toContainText("b4");
  await dialog.locator("void-number-input input").fill("20");
  await dialog.locator("void-number-input input").press("Tab");
  await shot(page, "05a-priority-dialog");
  await button(dialog, "Change priority").click();
  await expect(page.locator("void-dialog[open]")).toHaveCount(0);
  await expectOrder(page, "R b4 R first base2 R a16 c16");
  await expect(button(pendingRow(page, "b4"), "priority")).toHaveText("20");
  await expect(page.locator("void-toast")).toContainText("b4 now has priority 20");
  // on a page that is scrolled down the note stays in sight
  await page.evaluate(() => window.scrollTo(0, document.body.scrollHeight));
  expect(await page.evaluate(() => window.scrollY)).toBeGreaterThan(48);
  await expect(page.locator("void-toast")).toBeInViewport({ ratio: 1 });
  await shot(page, "05b-reprioritized");

  // closing the dialog changes nothing
  await button(pendingRow(page, "a16"), "priority").click();
  await button(page.locator("void-dialog[open]"), "Keep it").click();
  await expect(page.locator("void-dialog[open]")).toHaveCount(0);
  expect((await d.api("GET", "/v1/jobs/a16")).priority).toBe(5);
});

test("06 move within a priority level", async ({ page }) => {
  await open(page);
  await expectOrder(page, "R b4 R first base2 R a16 c16");
  // b4 is alone in its level; first is at the top of its level
  for (const name of ["Top", "Up", "Down", "Bottom"]) await expect(menuItem(page, "b4", name)).toHaveAttribute("aria-disabled", "true");
  await expect(menuItem(page, "first", "Up")).toHaveAttribute("aria-disabled", "true");
  await expect(menuItem(page, "first", "Down")).not.toHaveAttribute("aria-disabled", "true");
  await button(pendingRow(page, "first"), "menu").click();
  await expect(menuItem(page, "first", "Bottom")).toBeVisible();
  await shot(page, "06-row-menu");
  await page.keyboard.press("Escape");
  await expect(menuItem(page, "first", "Bottom")).toBeHidden();

  await choose(page, "first", "Bottom");
  await expectOrder(page, "R b4 R base2 R a16 c16 R first");
  await choose(page, "c16", "Up");
  await expectOrder(page, "R b4 R base2 R c16 a16 R first");
  await choose(page, "base2", "Down");
  await expectOrder(page, "R b4 R c16 R base2 R a16 R first");
  await choose(page, "first", "Top");
  await expectOrder(page, "R b4 R first R c16 R base2 R a16");
  await shot(page, "06a-moved");

  await page.reload();
  await expectOrder(page, "R b4 R first R c16 R base2 R a16"); // the order is stored, not kept in the page

  // the same by dragging a row: down onto a16 puts it after a16, up onto first puts it before first
  await pendingRow(page, "a16").scrollIntoViewIfNeeded(); // a scroll in the middle of a drag would end it
  await pendingRow(page, "c16").dragTo(pendingRow(page, "a16"));
  await expectOrder(page, "R b4 R first base2 R a16 c16");
  await pendingRow(page, "a16").dragTo(pendingRow(page, "first"));
  await expectOrder(page, "R b4 R a16 R first base2 R c16");
  await shot(page, "06b-dragged");
  // a drop on a job of another priority does nothing; a job alone in its level cannot be dragged
  await pendingRow(page, "a16").dragTo(pendingRow(page, "b4"));
  await expect(pendingRow(page, "b4")).toHaveAttribute("draggable", "false");
  await expectOrder(page, "R b4 R a16 R first base2 R c16");
  // back to the order the later steps start from
  await choose(page, "first", "Top");
  await choose(page, "a16", "Bottom");
  await choose(page, "c16", "Up");
  await expectOrder(page, "R b4 R first R c16 R base2 R a16");
});

test("07 pause and resume", async ({ page }) => {
  await d.submit(jobDoc("long", RAM16, 50, "--spans", "400", "--sleep", "1"));
  await open(page);
  const sw = card(page, "Queue").locator("void-switch");
  await expect(queueBadge(page)).toHaveText("paused");
  await expect(sw).toHaveAttribute("aria-checked", "true");
  await expect(card(page, "Queue")).toContainText("restores the baseline Gufo and waits");
  // three priorities now (50, 20, 5): the highest is first, whatever is installed
  await expectOrder(page, "R long R b4 R first R c16 R base2 R a16");
  await expect(button(pendingRow(page, "long"), "priority")).toHaveText("50");
  await shot(page, "07a-paused");

  await sw.click(); // resume
  await expect(queueBadge(page)).toHaveText("running");
  await expect(sw).toHaveAttribute("aria-checked", "false");
  await expect(card(page, "Running now").locator("a")).toHaveText("long");
  await shot(page, "07b-resumed");

  await sw.click(); // pause again: the running job goes on, nothing new starts
  await expect(queueBadge(page)).toHaveText("paused");
  await expect(card(page, "Running now").locator("a")).toHaveText("long");
  expect((await d.api("GET", "/v1/queue")).paused).toBe(true);
  await shot(page, "07c-paused-while-running");
});

test("08 a running job updates by itself", async ({ page }) => {
  await open(page);
  const running = card(page, "Running now");
  await expect(running).toContainText("01-fake-exp1");
  await expect(card(page, "Memory")).toContainText("The step is stopped below 6 GiB.");
  await expect(running.locator("ol li[data-state='running']")).toHaveCount(1); // the steps strip
  await expect(card(page, "Model server").locator("[data-state='variant']")).toBeVisible();
  await expect(card(page, "Model server")).toContainText("--cache-ram-bytes 17179869184");
  const elapsed = running.locator("[data-field='elapsed']");
  const before = await elapsed.textContent();
  await expect.poll(() => elapsed.textContent()).not.toBe(before);
  await shot(page, "08a-running");

  await running.locator("a").click();
  await expect(page).toHaveURL(/#\/job\/long$/);
  const results = card(page, "Results");
  const count = async () => Number((await results.getAttribute("data-count")) ?? -1);
  const first = await count();
  await expect.poll(count, { timeout: 20_000 }).toBeGreaterThan(first); // new spans arrive without a reload
  await expect(card(page, "Steps")).toContainText("running");
  await shot(page, "08b-running-job-page");
});

test("09 cancel", async ({ page }) => {
  await open(page);
  await choose(page, "a16", "Cancel");
  await expect(pendingRow(page, "a16")).toHaveCount(0);
  await expect(finishedRow(page, "a16")).toContainText("cancelled");

  await button(card(page, "Running now"), "Cancel").click();
  await expect(finishedRow(page, "long")).toContainText("cancelled", { timeout: 30_000 });
  await expect(card(page, "Running now")).toContainText("Nothing is running."); // still paused
  await expect(card(page, "Model server")).toContainText("The baseline configuration is in place.", { timeout: 30_000 });
  await shot(page, "09-cancelled");

  await page.goto(d.url + "/ui/#/job/long");
  await expect(card(page, "Steps")).toContainText("cancelled");
  await expect(button(page, "Requeue")).toBeVisible();
  await expect(button(page, "Cancel")).toHaveCount(0);
});

test("10 a failed job and requeue", async ({ page }) => {
  await d.api("POST", "/v1/queue/resume");
  await d.submit(jobDoc("bad-exit", "baseline", 90, "--exit", "3"));
  await d.waitJob("bad-exit", "failed");
  await d.waitQueue("everything has run", (q) => q.counts.pending === 0 && !q.current_job);
  await open(page);
  const row = finishedRow(page, "bad-exit");
  await expect(row).toContainText("failed");
  await expect(row).toContainText("step_failed");
  await expect(row.locator("[data-field='exits']")).toHaveText("3");
  await expect(finishedRow(page, "first")).toContainText("done");
  await expect(button(finishedRow(page, "first"), "Requeue")).toHaveCount(0); // only failed and cancelled jobs
  await shot(page, "10a-failed");

  await d.api("POST", "/v1/queue/pause");
  await button(row, "Requeue").click();
  await expect(page.locator("void-toast").last()).toContainText("Queued bad-exit.r2 (attempt 2)");
  await expect(pendingRow(page, "bad-exit.r2")).toContainText("attempt 2");
  await shot(page, "10b-requeued");
  await d.api("POST", "/v1/queue/resume");
  await expect(finishedRow(page, "bad-exit.r2")).toContainText("failed", { timeout: 30_000 });
});

test("11 halt and clearing it", async ({ page }) => {
  await d.waitQueue("idle on the baseline", (q) => q.installed === "baseline" && !q.current_job && q.counts.pending === 0);
  const unit = readFileSync(d.unitPath(), "utf8");
  appendFileSync(d.unitPath(), "# changed by someone else\n"); // not the baseline, not ours
  await d.submit(jobDoc("after-halt", RAM16, 0, "--spans", "1"));
  await open(page);
  await expect(queueBadge(page)).toHaveText("halted", { timeout: 30_000 });
  const alert = page.locator("[data-card='halt']");
  await expect(alert).toContainText("foreign_unit");
  await expect(card(page, "Running now")).toContainText("Halted · the Gufo unit was changed by someone else");
  await expect(page.locator("void-alert")).toHaveCount(0); // the reason is said once, in the headline
  await expect(card(page, "Running now")).toContainText("No job runs until the halt is cleared");
  await expect(pendingRow(page, "after-halt")).toBeVisible(); // the job waits; it is not lost
  await shot(page, "11a-halted");

  writeFileSync(d.unitPath(), unit); // the operator has looked and put the unit back
  await button(alert, "Clear the halt").click();
  // the note says what the runner does first, as the daemon's answer words it
  await expect(page.locator("void-toast").first()).toContainText("Halt cleared: ", { timeout: 10_000 });
  await expect(queueBadge(page)).not.toHaveText("halted");
  await expect(finishedRow(page, "after-halt")).toContainText("done", { timeout: 40_000 });
  await expect(queueBadge(page)).toHaveText("idle", { timeout: 30_000 });
  await shot(page, "11b-halt-cleared");
});

test("12 job detail", async ({ page }) => {
  await open(page);
  await finishedRow(page, "c16").locator("a").click();
  await expect(page).toHaveURL(/#\/job\/c16$/);
  await expect(page.locator("h1")).toContainText("c16");
  await expect(card(page, "Job")).toContainText("walk");
  await expect(card(page, "Server")).toContainText("--cache-ram-bytes 17179869184");
  await expect(card(page, "Server")).toContainText("capacity_bytes=17179869184");
  const steps = card(page, "Steps");
  await expect(steps).toContainText("01-fake-exp1");
  await expect(steps.locator("tbody tr").first().locator("td").nth(1)).toHaveText("ok");
  await expect(steps.locator("tbody tr").first().locator("td").nth(2)).toHaveText("0");
  await expect(card(page, "Server log counts")).toContainText("byte_capacity");
  const results = card(page, "Results");
  await expect(results).toContainText("2 spans");
  await expect(results.locator("th", { hasText: "ttft_s" })).toBeVisible();
  await expect(results.locator("tbody tr")).toHaveCount(2);
  await expect(page.locator("body")).not.toContainText("PRIVATE"); // the fake tool writes free text; none of it is shown
  const doc = card(page, "Document and server variant");
  // the changes to the baseline are what opens first, added and removed lines marked
  await expect(doc.locator("void-tabs-content[active] pre .ls-add").first()).toContainText("--cache-ram-bytes 17179869184");
  await expect(doc.locator("void-tabs-content[active] pre .ls-del").first()).toContainText("--cache-ram-bytes 4294967296");
  await shot(page, "12a-job-detail");
  await page.context().grantPermissions(["clipboard-read", "clipboard-write"]);
  await button(doc.locator("void-tabs-content[active]"), "copy").click();
  await expect(page.locator("void-toast").last()).toContainText("Copied the changes");

  await doc.locator("void-tabs-trigger[value='unit']").click();
  await expect(doc.locator("void-tabs-content[active] pre")).toContainText("Image=");
  await expect(doc.locator("void-tabs-content[active] pre .ls-section").first()).toHaveText("[Unit]");
  await shot(page, "12c-job-unit");
  await doc.locator("void-tabs-trigger[value='document']").click();
  await expect(doc.locator("void-tabs-content[active] pre")).toContainText('"id": "c16"');
  await shot(page, "12b-job-document");

  await button(page, "Back to the queue").click();
  await expect(page).toHaveURL(/#\/$/);
  expectProblems(/404/);
  await page.goto(d.url + "/ui/#/job/no-such-job");
  await expect(page.locator("void-alert")).toContainText("no-such-job");
});

test("14 light and dark", async ({ page }) => {
  await open(page);
  const html = page.locator("html");
  await expect(html).toHaveAttribute("data-theme", "dark"); // the system setting of this browser
  const background = () => page.evaluate(() => getComputedStyle(document.body).backgroundColor);
  const dark = await background();
  await shot(page, "14a-dark");
  const sw = button(page.locator(".ls-nav"), "theme");
  await sw.click();
  await expect(html).toHaveAttribute("data-theme", "light");
  expect(await background()).not.toBe(dark);
  await shot(page, "14b-light");
  await page.goto(d.url + "/ui/#/job/c16");
  await expect(html).toHaveAttribute("data-theme", "light"); // the choice holds on every screen
  await expect(page.locator("h1")).toContainText("c16");
  await shot(page, "14c-light-job");
  await sw.click();
  await expect(html).toHaveAttribute("data-theme", "dark");
  await sw.click();
  await expect(html).toHaveAttribute("data-theme", "light");
  await page.reload(); // nothing is kept in the browser: the system setting again
  await expect(html).toHaveAttribute("data-theme", "dark");
});

test("15 a narrow window", async ({ page }) => {
  await d.api("POST", "/v1/queue/pause");
  for (const id of ["n1", "n2"]) await d.submit(jobDoc(id, id === "n2" ? RAM4 : "baseline", 5));
  await page.setViewportSize({ width: 420, height: 900 });
  await open(page);
  await expectOrder(page, "n1 R n2");
  // the page itself does not scroll sideways; wide tables scroll inside their card
  expect(await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)).toBeLessThanOrEqual(1);
  await shot(page, "15a-narrow-queue");
  await page.goto(d.url + "/ui/#/job/c16");
  await expect(page.locator("h1")).toContainText("c16");
  expect(await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)).toBeLessThanOrEqual(1);
  await shot(page, "15b-narrow-job");
  await page.goto(d.url + "/ui/#/submit");
  await expect(page.locator("void-textarea")).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)).toBeLessThanOrEqual(1);
  await shot(page, "15c-narrow-submit");
});

test("16 keyboard only", async ({ page }) => {
  await d.submit(jobDoc("n3", "baseline", 5));
  await open(page);
  await expectOrder(page, "n1 n3 R n2");
  // tabTo presses Tab until the focused element matches; the mouse is never used here.
  const tabTo = async (what: string, matches: (el: Element) => boolean, key = "Tab") => {
    for (let i = 0; i < 300; i++) {
      await page.keyboard.press(key);
      if (await page.evaluate(`(${matches.toString()})(document.activeElement)`)) return;
    }
    throw new Error("the keyboard never reached: " + what);
  };

  await tabTo("the menu in the row of n1", (el) => el.matches('tr[data-job="n1"] void-button[data-action="menu"]'));
  await page.keyboard.press("Enter"); // opens the menu
  await tabTo("Move to the bottom", (el) => el.matches('tr[data-job="n1"] [data-action="bottom"]'), "ArrowDown");
  await shot(page, "16a-keyboard-focus");
  await page.keyboard.press("Enter");
  await expectOrder(page, "n3 R n2 R n1");

  await tabTo("the pause switch", (el) => el.matches("[data-card='queue'] void-switch"));
  const sw = card(page, "Queue").locator("void-switch");
  await expect(sw).toHaveAttribute("aria-checked", "true");
  await page.keyboard.press("Space"); // resume: the jobs run
  await expect(sw).toHaveAttribute("aria-checked", "false");
  await expect(finishedRow(page, "n1")).toContainText("done", { timeout: 40_000 });
  await tabTo("the pause switch again", (el) => el.matches("[data-card='queue'] void-switch"));
  await page.keyboard.press("Enter"); // pause
  await expect(sw).toHaveAttribute("aria-checked", "true");
  await expect(queueBadge(page)).toHaveText("paused");

  await tabTo("Jobs", (el) => el.matches('.ls-nav a[data-action="jobs"]'), "Shift+Tab");
  await page.keyboard.press("Enter");
  await tabTo("Submit a job", (el) => el.matches('void-button[data-action="submit-a-job"]'));
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/#\/submit$/);
  await tabTo("the job text", (el) => el.matches("void-textarea textarea"));
  await page.keyboard.insertText(JSON.stringify(jobDoc("typed", "baseline", 1)));
  await tabTo("Validate", (el) => el.matches('void-button[data-action="validate"]'));
  await page.keyboard.press("Enter");
  await expect(page.locator("void-alert")).toContainText("The job is valid");
  await tabTo("Submit", (el) => el.matches('void-button[data-action="submit"]'));
  await page.keyboard.press("Space");
  await expect(page).toHaveURL(/#\/job\/typed$/);
  await shot(page, "16b-keyboard-submitted");
});

test("17 the daemon restarts while the page is open", async ({ page }) => {
  expectProblems(/request failed/, /ERR_CONNECTION_REFUSED/, /Failed to load resource/); // while the daemon is down
  await open(page);
  await expect(pendingRow(page, "typed")).toBeVisible();
  const before = await order(page);
  await d.stop();
  const lost = page.locator("void-alert[color='error']", { hasText: "The daemon cannot be reached" });
  await expect(lost).toBeVisible({ timeout: 40_000 });
  await shot(page, "17a-daemon-gone");
  await d.start();
  await expect(lost).toHaveCount(0, { timeout: 20_000 });
  await expectOrder(page, before); // the same jobs in the same order, without a reload
  await expect(queueBadge(page)).toHaveText("paused"); // the pause survived the restart too
  await shot(page, "17b-daemon-back");
});

test("18 contrast and names, checked with axe", async ({ page }) => {
  // WCAG 2 A and AA rules (colour contrast among them) on each screen, in both themes
  const all: string[] = [];
  const check = async (what: string) => {
    await page.waitForTimeout(400); // let the theme's colour transitions end
    const found = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa"]).analyze();
    for (const v of found.violations) for (const n of v.nodes) all.push(`${what}: ${v.id} ${n.target.join(" ")}`);
  };
  for (const theme of ["dark", "light"]) {
    await open(page);
    await page.evaluate((t) => document.documentElement.setAttribute("data-theme", t), theme);
    await expect(pendingRow(page, "typed")).toBeVisible();
    await check(`queue, ${theme}`);
    await button(pendingRow(page, "typed"), "menu").click();
    await check(`row menu, ${theme}`);
    await page.goto(d.url + "/ui/#/job/c16");
    await page.evaluate((t) => document.documentElement.setAttribute("data-theme", t), theme);
    await expect(card(page, "Results").locator("tbody tr")).toHaveCount(2);
    await check(`job, ${theme}`);
    await card(page, "Document and server variant").locator("void-tabs-trigger[value='unit']").click();
    await check(`unit, ${theme}`);
    await page.goto(d.url + "/ui/#/submit");
    await page.evaluate((t) => document.documentElement.setAttribute("data-theme", t), theme);
    await fillJob(page, "{ this is not JSON");
    expectProblems(/422/, /400/);
    await button(page, "Validate").click();
    await expect(page.locator("void-alert")).toContainText("The job was not accepted");
    await check(`submit, ${theme}`);
  }
  expect(all).toEqual([]);
});

test("19 progress of the job and of the queue", async ({ page }) => {
  await d.api("POST", "/v1/queue/resume");
  await d.waitQueue("everything queued so far has run", (q) => q.counts.pending === 0 && !q.current_job);
  await open(page);
  await expect(page.locator("[data-card='run-progress']")).toHaveCount(0); // nothing to do: no bar

  // a tool that reports how far it is, then one that does not
  await d.submit(jobDoc("says", "baseline", 5, "--spans", "40", "--sleep", "0.3", "--progress", "yes"));
  await d.submit(jobDoc("silent", "baseline", 0, "--spans", "12", "--sleep", "0.5"));
  const job = page.locator("[data-card='job-progress']");
  const words = card(page, "Running now").locator("[data-field='job-words']");
  const run = page.locator("[data-card='run-progress']");
  await expect(card(page, "Running now").locator("a")).toHaveText("says");
  await expect(job).toHaveAttribute("data-determinate", "true");
  await expect(words).toContainText(/step 1 of 1 · \d+ of 40 spans/);
  await expect(words).toContainText(/(about \d+ min|less than a minute) left/, { timeout: 15_000 }); // its own rate, once two are done
  const first = Number(await job.getAttribute("aria-valuenow"));
  await expect.poll(async () => Number(await job.getAttribute("aria-valuenow")), { timeout: 15_000 }).toBeGreaterThan(first);
  await expect(job).toHaveAttribute("aria-valuemax", "100");
  await expect(run.locator("[data-field='run-words']")).toHaveText("0 of 2 jobs · no estimate yet");
  await expect(run.locator("[role='progressbar']")).toHaveAttribute("aria-valuenow", /\d+/);
  await expect(pending(page).locator("[data-field='starts']")).toHaveCount(0); // no estimate, no start times
  await shot(page, "19a-progress-determinate");

  await expect(card(page, "Running now").locator("a")).toHaveText("silent", { timeout: 30_000 });
  await expect(job).toHaveAttribute("data-determinate", "false");
  expect(await job.getAttribute("aria-valuenow")).toBeNull(); // no made-up percentage
  await expect(words).toHaveText("step 1 of 1");
  await expect(run.locator("[data-field='run-words']")).toHaveText("1 of 2 jobs · no estimate yet");
  await shot(page, "19b-progress-indeterminate");
  await page.goto(d.url + "/ui/#/job/says");
  await expect(card(page, "Steps").locator("[data-field='progress']")).toHaveText("40 of 40 spans");
  await d.waitJob("silent", "done");

  // an estimate for the queue needs three finished runs of the same work
  const same = ["--spans", "6", "--sleep", "0.5"];
  for (const id of ["k1", "k2", "k3"]) await d.submit(jobDoc(id, "baseline", 0, ...same));
  await d.waitQueue("three runs of the same work", (q) => q.counts.pending === 0 && !q.current_job);
  for (const id of ["k4", "k5", "k6"]) await d.submit(jobDoc(id, "baseline", 0, ...same));
  await open(page);
  await expect(run.locator("[data-field='run-words']")).toContainText(/of 3 jobs · (about \d+ min|less than a minute) left/);
  await expect(pending(page).locator("[data-field='starts']").first()).toHaveText(/next|in (about|less than)/);
  await shot(page, "19c-queue-estimate");
  await d.api("POST", "/v1/queue/pause");
  await expect(run.locator("[data-field='run-words']")).toContainText("· paused"); // the bar stays, the time goes
  await d.api("POST", "/v1/queue/resume");
  await d.waitQueue("the run is over", (q) => q.counts.pending === 0 && !q.current_job);
  await expect(run).toHaveCount(0);
});

test("20 a unit changed outside Compute", async ({ page }) => {
  await d.waitQueue("idle on the baseline", (q) => q.installed === "baseline" && !q.current_job && q.counts.pending === 0);
  await d.api("POST", "/v1/queue/pause");
  await d.submit(jobDoc("held", RAM16, 0));
  const unit = readFileSync(d.unitPath(), "utf8");
  appendFileSync(d.unitPath(), "# changed by hand while the queue was paused\n");
  await open(page);
  const server = card(page, "Model server");
  await expect(server.locator("[data-state='foreign']")).toBeVisible({ timeout: 15_000 });
  await expect(server).toContainText("Changed outside Compute");
  await expect(server).toContainText("first seen");
  await expect(queueBadge(page)).toHaveText("paused"); // only looked at: no halt, the job still waits
  await expect(card(page, "Running now")).toContainText("Paused · 1 waiting");
  await expect(pendingRow(page, "held")).toBeVisible();
  expect(readFileSync(d.unitPath(), "utf8")).toContain("# changed by hand");
  await shot(page, "20-changed-outside");
  writeFileSync(d.unitPath(), unit);
  await expect(server.locator("[data-state='baseline']")).toBeVisible({ timeout: 15_000 });
  await d.api("POST", "/v1/queue/resume");
  await d.waitJob("held", "done");
});

test("21 real shapes: every job differs, and a run of the same", async ({ page }) => {
  await d.waitQueue("idle", (q) => !q.current_job && q.counts.pending === 0);
  await d.api("POST", "/v1/queue/pause");
  // three variants that all differ, as a real comparison queues them
  const variants = [
    { flags: { "--cache-ram-bytes": "17179869184" } },
    { flags: { "--cache-ram-bytes": "4294967296", "--cache-disk": "/cache", "--cache-disk-bytes": "34359738368" }, volumes: { "~/.local/share/gufo/cache-disk": "/cache" } },
    { image_tag: "0.35.0", flags: { "--cache-ram-bytes": "17179869184" } },
  ];
  const ids = ["cachecmp-ram16g", "cachecmp-ram4g-disk", "cachecmp-ram16g-gufo035"];
  for (const [i, id] of ids.entries()) await d.submit(jobDoc(id, variants[i], 5));
  await open(page);
  await expectOrder(page, "R cachecmp-ram16g R cachecmp-ram4g-disk R cachecmp-ram16g-gufo035");
  await expect(pending(page).locator("header")).toContainText("3 jobs · Gufo restarts before each");
  await expect(pending(page).locator("[data-field='same']")).toHaveCount(0);
  await expect(pending(page).locator("tbody tr")).toHaveCount(3);
  await shot(page, "21a-every-job-differs");
  await page.setViewportSize({ width: 420, height: 900 });
  await shot(page, "21b-every-job-differs-narrow");
  await page.setViewportSize({ width: 1360, height: 900 });
  for (const id of ids) await d.api("POST", `/v1/jobs/${id}/cancel`);

  // a run of the same configuration, then a baseline job
  for (const id of ["sweep-1", "sweep-2", "sweep-3", "sweep-4"]) await d.submit(jobDoc(id, RAM16, 5));
  await d.submit(jobDoc("check-baseline", "baseline", 5));
  await expectOrder(page, "check-baseline R sweep-1 sweep-2 sweep-3 sweep-4");
  await expect(pending(page).locator("header")).toContainText("5 jobs · 1 Gufo restart");
  await expect(pending(page).locator("[data-field='same']")).toHaveCount(3);
  await expect(pendingRow(page, "sweep-1").locator("[data-field='same']")).toHaveCount(0);
  await shot(page, "21c-run-of-the-same");
  for (const id of ["sweep-1", "sweep-2", "sweep-3", "sweep-4", "check-baseline"]) await d.api("POST", `/v1/jobs/${id}/cancel`);
  await expectOrder(page, "");
  await expect(pending(page).locator("header")).not.toContainText("Gufo");
  await d.api("POST", "/v1/queue/resume");
});

test("22 pause and resume a job", async ({ page }) => {
  await d.waitQueue("nothing is left from the steps before", (q) => q.counts.pending === 0 && !q.current_job);
  // long enough (80 s of spans) that it is still running at the last pause on a slow machine; it is
  // cancelled at the end, so the length costs no time (with 40 spans it had only 16 s in all)
  await d.submit(jobDoc("pz", RAM16, 5, "--spans", "200", "--sleep", "0.4", "--progress", "yes"));
  await d.submit(jobDoc("behind", "baseline", 0, "--spans", "2"));
  await open(page);
  const running = card(page, "Running now");
  const words = running.locator("[data-field='job-words']");
  const paused = page.locator("[data-card='paused-jobs']");
  await expect(running.locator("a")).toHaveText("pz");
  await expect(words).toContainText(/\d+ of 200 spans/);
  await expect(paused).toHaveCount(0); // no paused job, no section

  // graceful: the tool finishes the span it is on; the variant stays and nothing else runs
  await button(running, "pause-job").click();
  await shot(page, "22a-pause-menu");
  await running.locator("void-dropdown-menu-item[data-action='pause-unit-hold']").click();
  await expect(page.locator("void-toast-container")).toContainText("Pausing after the current unit");
  await expect(page.locator("void-toast-container")).toContainText("the main lane is held; use --yield (pause-job --yield) to let other jobs run");
  await noteCoversNothing(page);
  await expect(paused.locator("tr[data-job='pz']")).toBeVisible({ timeout: 15_000 });
  await expect(paused.locator("tr[data-job='pz']")).toHaveAttribute("data-server", "hold");
  await expect(paused.locator("tr[data-job='pz'] [data-field='server']")).toHaveText("variant kept · no other job runs");
  await expect(running.locator(".ls-headline")).toHaveText("Main lane held by paused job pz");
  await expect(running.locator(".ls-headline a")).toHaveAttribute("href", "#/job/pz");
  await expect(running.locator("[data-field='held-by']")).toBeVisible();
  await expect(running).toContainText("resume-job continues the paused job, cancel releases the lane. pause-job --yield lets other jobs run.");
  await expect(queueBadge(page)).toHaveText("job paused");
  await expect(page.locator("[data-card='run-progress'] [data-field='run-words']")).toContainText("waiting for the paused job");
  await expect(pendingRow(page, "behind")).toBeVisible(); // it waits
  await expect(pending(page).locator("[data-field='starts']")).toHaveCount(0);
  await shot(page, "22b-job-paused-hold");
  const atPause = (await d.api("GET", "/v1/jobs/pz")).run.steps[0];
  expect(atPause.outcome).toBe("paused");
  expect(atPause.progress.done).toBeLessThan(200);

  // both themes of the paused state pass the accessibility rules
  const all: string[] = [];
  for (const theme of ["light", "dark"]) {
    await page.evaluate((t) => document.documentElement.setAttribute("data-theme", t), theme);
    await page.waitForTimeout(400);
    const found = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa"]).analyze();
    for (const v of found.violations) for (const n of v.nodes) all.push(`paused, ${theme}: ${v.id} ${n.target.join(" ")}`);
  }
  expect(all).toEqual([]);

  // resume: the step runs again and continues; then "keep running" takes a pause back
  await button(paused.locator("tr[data-job='pz']"), "resume-job").click();
  await expect(running.locator("a")).toHaveText("pz");
  await expect(paused).toHaveCount(0);
  await expect(words).toContainText(/\d+ of 200 spans/);
  await button(running, "pause-job").click();
  await running.locator("void-dropdown-menu-item[data-action='pause-unit-hold']").click();
  const keep = button(running, "keep-running");
  if (await keep.isVisible().catch(() => false)) await shot(page, "22c-pausing");
  await d.waitJob("pz", "paused");
  await button(paused.locator("tr[data-job='pz']"), "resume-job").click();
  await expect(running.locator("a")).toHaveText("pz");

  // now, and yield: the unit in flight is lost, the baseline comes back, the next job runs
  await button(running, "pause-job").click();
  await running.locator("void-dropdown-menu-item[data-action='pause-now-yield']").click();
  await expect(paused.locator("tr[data-job='pz']")).toHaveAttribute("data-server", "yield", { timeout: 15_000 });
  await d.waitJob("behind", "done");
  await expect(paused.locator("tr[data-job='pz'] [data-field='server']")).toHaveText("baseline restored · other jobs run");
  await d.waitQueue("the baseline is back", (q) => q.installed === "baseline" && !q.current_job);
  await expect(running.locator(".ls-headline")).toContainText("Idle");
  await shot(page, "22d-job-paused-yield");
  await page.setViewportSize({ width: 420, height: 900 });
  await expect(page.locator("void-toast")).toHaveCount(0, { timeout: 20_000 }); // the notes have gone
  await shot(page, "22e-job-paused-narrow");
  await page.setViewportSize({ width: 1360, height: 900 });

  // a job that yielded resumes in its turn: behind a job of a higher priority, marked in the order
  await d.api("POST", "/v1/queue/pause");
  await d.submit(jobDoc("ahead", "baseline", 9, "--spans", "2"));
  await button(paused.locator("tr[data-job='pz']"), "resume-job").click();
  await expect(page.locator("void-toast-container")).toContainText("in its turn: 1 job runs before it");
  await expect(paused.locator("tr[data-job='pz'] [data-field='resuming']")).toHaveText("resumes when the queue does");
  await expectOrder(page, "ahead R pz"); // R: Gufo restarts for its variant
  await expect(pendingRow(page, "pz").locator("[data-field='resumes']")).toHaveText("resumes");
  // it counts as waiting, and it is reprioritised and moved like a pending job
  await expect(page.locator("[data-card='pending-count'] .ls-value")).toHaveText("2");
  await expect(page.locator("[data-field='resuming-count']")).toContainText("1 resuming");
  await expect(running.locator(".ls-headline")).toContainText("2 waiting (1 resuming)");
  await expect(button(pendingRow(page, "pz"), "menu")).toBeVisible();
  await d.api("PUT", "/v1/jobs/pz/priority", { priority: 20 });
  await expect.poll(async () => (await d.api("GET", "/v1/queue/order")).jobs.map((j: any) => j.id).join(" ")).toBe("pz ahead");
  await d.api("PUT", "/v1/jobs/pz/priority", { priority: 0 });
  await expect.poll(async () => (await d.api("GET", "/v1/queue/order")).jobs.map((j: any) => j.id).join(" ")).toBe("ahead pz");
  await shot(page, "22f-yielded-job-resumes-in-its-turn");
  await d.api("POST", "/v1/queue/resume");
  await d.waitJob("ahead", "done");
  await d.waitJob("pz", "running");
  await button(running, "pause-job").click();
  await running.locator("void-dropdown-menu-item[data-action='pause-now-yield']").click();
  await expect(paused.locator("tr[data-job='pz']")).toBeVisible({ timeout: 15_000 });
  await d.waitQueue("the baseline is back", (q) => q.installed === "baseline" && !q.current_job);

  // a paused job can be cancelled from its row
  await button(paused.locator("tr[data-job='pz']"), "cancel").click();
  await expect(paused).toHaveCount(0);
  await expect(finishedRow(page, "pz")).toContainText("cancelled");
  const pz = await d.api("GET", "/v1/jobs/pz");
  expect(pz.run.steps[0].resumes).toBe(3);
  expect(pz.spans.length).toBeGreaterThan(0); // its results were kept
});

test("22g release the server of a paused job", async ({ page }) => {
  await d.waitQueue("nothing is left from the steps before", (q) => q.counts.pending === 0 && !q.current_job);
  await d.submit(jobDoc("rs", RAM16, 5, "--spans", "40", "--sleep", "0.4", "--progress", "yes"));
  await d.submit(jobDoc("rs-behind", "baseline", 0, "--spans", "2"));
  await open(page);
  const running = card(page, "Running now");
  const paused = page.locator("[data-card='paused-jobs']");
  const row = paused.locator("tr[data-job='rs']");
  await expect(running.locator("a")).toHaveText("rs");
  // A pause is refused while the job is only installing its server or has no step running yet, and
  // d.api does not look at the status: the request would be lost and the job would run on. Wait
  // until its tool reports progress, as the other pause tests do.
  await d.waitQueue("rs reports progress", (q) => q.current_job === "rs" && q.progress?.report?.done > 0);
  expect((await d.api("POST", "/v1/jobs/rs/pause")).job).toBe("rs");
  await expect(row).toHaveAttribute("data-server", "hold", { timeout: 15_000 });
  await expect(pendingRow(page, "rs-behind")).toBeVisible(); // it waits for the held server

  // the button is on the row; the confirmation says what happens, and "Keep it" changes nothing
  await expect(button(row, "release-server")).toHaveText("Release the server");
  await button(row, "release-server").click();
  const confirmBox = page.locator("[data-card='release-confirm']");
  await expect(confirmBox).toContainText("Resume starts its server again");
  await shot(page, "22g-release-confirm");
  await button(confirmBox, "keep-server").click();
  await expect(confirmBox).toHaveCount(0);
  await expect(row).toHaveAttribute("data-server", "hold");
  expect((await d.api("GET", "/v1/jobs/rs")).run.pause.server).toBe("hold");

  // release: the baseline comes back, the other job runs, the job stays paused and says so
  await button(row, "release-server").click();
  await button(confirmBox, "confirm-release-server").click();
  await expect(page.locator("void-toast-container")).toContainText("releasing the server");
  await expect(row).toHaveAttribute("data-server", "yield", { timeout: 15_000 });
  await d.waitJob("rs-behind", "done");
  await expect(row.locator("[data-field='server']")).toHaveText("baseline restored · other jobs run");
  await expect(button(row, "release-server")).toHaveCount(0); // nothing is held now
  await expect(button(row, "resume-job")).toBeVisible();
  expect((await d.api("GET", "/v1/jobs/rs")).state).toBe("paused");
  await d.waitQueue("the baseline is back", (q) => q.installed === "baseline" && !q.current_job);
  await shot(page, "22h-server-released");

  // the job's own page has the button too, for a job that holds its server
  await button(row, "resume-job").click();
  await expect(running.locator("a")).toHaveText("rs", { timeout: 30_000 });
  await d.waitQueue("rs reports progress again", (q) => q.current_job === "rs" && q.progress?.report?.done > 0);
  expect((await d.api("POST", "/v1/jobs/rs/pause?now=true")).job).toBe("rs");
  await expect(row).toHaveAttribute("data-server", "hold", { timeout: 15_000 });
  await open(page, "#/job/rs");
  await expect(button(page, "release-server")).toBeVisible();
  await button(page, "release-server").click();
  await button(page.locator("[data-card='release-confirm']"), "confirm-release-server").click();
  await expect(button(page, "release-server")).toHaveCount(0, { timeout: 15_000 });
  expect((await d.api("GET", "/v1/jobs/rs")).run.pause.server).toBe("yield");
  await d.api("POST", "/v1/jobs/rs/cancel");
  await d.waitJob("rs", "cancelled");
});

test("23 states: what the machine serves while the queue is empty", async ({ page }) => {
  const installed = (name: string) => (q: any) => q.installed === "state" && q.installed_state === name && !q.current_job;
  await d.waitQueue("nothing is left from the steps before", (q) => q.counts.pending === 0 && !q.current_job && q.installed === "baseline");
  await open(page, "#/states");
  const now = page.locator("[data-card='states-now']");
  const states = page.locator("[data-card='states']");
  const row = (name: string) => states.locator(`tr[data-state-name="${name}"]`);
  const confirmBox = page.locator("[data-card='state-confirm']");
  await expect(states).toContainText("No states."); // none ship with the program
  await expect(now.locator("[data-field='default']")).toHaveText("Returns to the baseline unit");
  await expect(now.locator("[data-field='installed']")).toHaveText("the baseline unit");
  await shot(page, "23a-no-states");

  // a state made on the page; the names are this walk-through's own
  await button(page, "new-state").click();
  const form = page.locator("[data-card='state-form']");
  await form.locator("void-input[data-field='name'] input").fill("walk-wide");
  await form.locator("void-input[data-field='description'] input").fill("serving with eight slots");
  await form.locator("void-textarea[data-field='server'] textarea").fill('{"flags": {"--port": "1"}}');
  expectProblems(/422/);
  await button(form, "save-state").click();
  await expect(page.locator("void-toast-container")).toContainText("Save the state"); // refused: the rules of a job's server block
  await form.locator("void-textarea[data-field='server'] textarea").fill('{"flags": {"--sessions": "8"}}');
  await button(form, "save-state").click();
  await expect(row("walk-wide")).toBeVisible();
  await expect(row("walk-wide")).toContainText("serving with eight slots");
  await expect(row("walk-wide").locator("td").nth(3)).toHaveText("8");
  await d.api("PUT", "/v1/states/walk-narrow?by=walk", { description: "serving with two slots", server: { flags: { "--sessions": "2" } } });
  await expect(row("walk-narrow")).toBeVisible();
  await expect(states).toHaveAttribute("data-count", "2");

  // its unit: the diff against the baseline and the sha256
  await button(row("walk-wide"), "show").click();
  const detail = states.locator("tr[data-detail='walk-wide']");
  await expect(detail).toContainText("--sessions 8");
  await expect(detail).toContainText(/Unit sha256 [0-9a-f]{64}/);
  await shot(page, "23b-states-list");
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true); // the details do not widen the page

  // make it the default: the confirmation says what restarts
  // Remove stands last in the menu, after the actions that lose nothing
  await expect(row("walk-wide").locator("void-dropdown-menu-item")).toHaveText(["Make default", "Edit", "Remove"]);
  await chooseState(row("walk-wide"), "make-default");
  await expect(confirmBox.locator("[data-field='consequence']")).toContainText("The queue is idle: Gufo restarts now with walk-wide");
  await expect(confirmBox.locator("[data-field='consequence']")).toContainText("Gufo is serving the baseline unit now: every client of the model server is cut off");
  await shot(page, "23c-confirm-default");
  await button(confirmBox, "confirm").click();
  await d.waitQueue("the default state is installed", installed("walk-wide"));
  await expect(row("walk-wide")).toHaveAttribute("data-default", "true");
  await expect(row("walk-wide")).toHaveAttribute("data-installed", "true");
  await expect(now.locator("[data-field='default']")).toHaveText("Returns to walk-wide");
  await expect(now.locator("[data-field='installed']")).toContainText("walk-wide · since");

  // the queue page: serving, with no bar and no clock, and nothing in the history
  await open(page);
  const running = card(page, "Running now");
  await expect(running.locator(".ls-headline")).toContainText("Serving · walk-wide · since");
  await expect(queueBadge(page)).toHaveText("serving");
  await expect(page.locator("[data-card='job-progress']")).toHaveCount(0);
  await expect(running.locator("[data-field='elapsed']")).toHaveCount(0);
  await expect(card(page, "Model server").locator("[data-field='installed']")).toHaveText("walk-wide");
  await expect(card(page, "Model server").locator("[data-field='state-role']")).toHaveText("the default state");
  await expect(card(page, "Model server").locator("[data-field='idle-state']")).toContainText("When the queue is empty: walk-wide");
  await expect(card(page, "Finished").locator("tr[data-job='walk-wide']")).toHaveCount(0);
  await shot(page, "23d-serving");

  // another one applied by hand: it is not the default, and the page says so
  await open(page, "#/states");
  await button(row("walk-narrow"), "apply").click();
  await expect(confirmBox.locator("[data-field='consequence']")).toContainText("Gufo restarts now with walk-narrow (2 slots");
  await expect(confirmBox.locator("[data-field='consequence']")).toContainText("returns to walk-wide");
  await expect(confirmBox.locator("[data-field='consequence']")).toContainText("Gufo is serving walk-wide now: every client of the model server is cut off, and requests in flight are lost");
  await expect(confirmBox.locator("[data-field='state-description']")).toHaveText("serving with two slots");
  await expect(confirmBox.locator("[data-field='state-sizes']")).toContainText("2 slots");
  await shot(page, "23e0-confirm-apply");
  await button(confirmBox, "confirm").click();
  await d.waitQueue("the applied state is installed", installed("walk-narrow"));
  await expect(now.locator("[data-field='wanted']")).toContainText("walk-narrow · stays until the next job");
  await open(page);
  await expect(card(page, "Model server").locator("[data-field='state-role']")).toHaveText("a state applied by hand · not the default (walk-wide)");
  await shot(page, "23e-applied-not-default");

  // a job takes the machine; when the queue's work ends the default returns
  await d.submit(jobDoc("takes", RAM16, 0, "--spans", "2"));
  await d.waitJob("takes", "done");
  await d.waitQueue("back to the default", installed("walk-wide"));
  await expect(running.locator(".ls-headline")).toContainText("Serving · walk-wide");

  // while the queue works, a switch is put off until it empties
  await d.submit(jobDoc("busy", RAM16, 0, "--spans", "200", "--sleep", "0.3"));
  await d.waitJob("busy", "running");
  await open(page, "#/states");
  await button(row("walk-narrow"), "apply").click();
  await expect(confirmBox.locator("[data-field='consequence']")).toContainText("The queue is working, so nothing changes now");
  await expect(confirmBox.locator("[data-field='consequence']")).not.toContainText("cut off"); // nothing restarts now
  await expect(button(confirmBox, "confirm")).toContainText("Apply when idle");
  await button(confirmBox, "confirm").click();
  await expect(now.locator("[data-field='when-idle']")).toHaveText("walk-narrow · once");
  await shot(page, "23f-when-idle");
  await d.api("POST", "/v1/jobs/busy/cancel");
  await d.waitQueue("the state asked for when idle", installed("walk-narrow"));
  await expect(now.locator("[data-field='when-idle']")).toHaveCount(0);

  // editing the installed state restarts the model server: the page asks twice and says what it costs
  await chooseState(row("walk-narrow"), "edit");
  await form.locator("void-textarea[data-field='server'] textarea").fill('{"flags": {"--sessions": "3"}}');
  await expect(button(form, "save-state")).toHaveText("Save");
  await button(form, "save-state").click();
  await expect(form.locator("[data-field='restart-warning']")).toContainText("walk-narrow is installed");
  await expect(form.locator("[data-field='restart-warning']")).toContainText("Gufo is serving walk-narrow now: every client of the model server is cut off");
  await expect(button(form, "save-state")).toHaveText("Save and restart Gufo");
  expect((await d.api("GET", "/v1/states/walk-narrow")).slots).toBe(2); // nothing was saved yet
  await shot(page, "23f2-edit-installed-state");
  const warned: string[] = [];
  for (const theme of ["light", "dark"]) {
    await page.evaluate((t) => document.documentElement.setAttribute("data-theme", t), theme);
    await page.waitForTimeout(400);
    for (const v of (await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa"]).analyze()).violations)
      for (const n of v.nodes) warned.push(`the restart warning, ${theme}: ${v.id} ${n.target.join(" ")}`);
  }
  expect(warned).toEqual([]);
  await button(form, "save-state").click();
  await expect(page.locator("void-toast-container")).toContainText("walk-narrow is installed: Gufo restarts with the changed unit now.");
  await noteCoversNothing(page);
  await expect.poll(async () => (await d.api("GET", "/v1/states/walk-narrow")).slots).toBe(3);
  await d.waitQueue("the changed state is installed", installed("walk-narrow"));
  await expect(row("walk-narrow").locator("td").nth(3)).toHaveText("3");
  // a state that is not installed is saved at once
  await chooseState(row("walk-wide"), "edit");
  await button(form, "save-state").click();
  await expect(form).toHaveCount(0);

  // the default cannot be removed; the log says what was switched
  expectProblems(/409/);
  await chooseState(row("walk-wide"), "remove");
  await expect(confirmBox.locator("[data-field='state-description']")).toHaveText("serving with eight slots");
  await button(confirmBox, "confirm").click();
  await expect(page.locator("void-toast-container")).toContainText("the state is the default");
  await expect(row("walk-wide")).toBeVisible();
  const log = page.locator("[data-card='state-changes']");
  await expect(log.locator("tr[data-kind='installed']").first()).toBeVisible();
  await expect(log.locator("tr[data-kind='job']").first()).toContainText("job");
  await expect(page.locator("void-toast")).toHaveCount(0, { timeout: 20_000 });
  await shot(page, "23g-state-changes");

  // both themes pass the accessibility rules, with a state's details and a dialog open
  const all: string[] = [];
  await button(row("walk-narrow"), "show").click();
  for (const theme of ["light", "dark"]) {
    await page.evaluate((t) => document.documentElement.setAttribute("data-theme", t), theme);
    await page.waitForTimeout(400);
    for (const v of (await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa"]).analyze()).violations)
      for (const n of v.nodes) all.push(`states, ${theme}: ${v.id} ${n.target.join(" ")}`);
  }
  await chooseState(row("walk-narrow"), "edit");
  await page.waitForTimeout(400);
  for (const v of (await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa"]).analyze()).violations)
    for (const n of v.nodes) all.push(`state form: ${v.id} ${n.target.join(" ")}`);
  await button(page.locator("[data-card='state-form']"), "keep-it").click();
  expect(all).toEqual([]);
  await page.setViewportSize({ width: 420, height: 900 });
  await shot(page, "23h-states-narrow");
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  await page.setViewportSize({ width: 1360, height: 900 });

  // many states: the list pages
  for (let i = 0; i < 60; i++) await d.api("PUT", `/v1/states/bulk-${String(i).padStart(2, "0")}`, { server: "baseline" });
  await expect(states).toHaveAttribute("data-count", "62");
  await expect(states.locator("tr[data-state-name]")).toHaveCount(50);
  await button(states, "more-states").click();
  await expect(states.locator("tr[data-state-name]")).toHaveCount(62);
  for (let i = 0; i < 60; i++) await d.api("DELETE", `/v1/states/bulk-${String(i).padStart(2, "0")}`);

  // back to a machine without states: no default, the baseline unit, the states removed
  await button(now, "no-default").click();
  await expect(confirmBox.locator("[data-field='consequence']")).toContainText("Nothing restarts now: walk-narrow was applied by hand");
  await button(confirmBox, "confirm").click();
  await button(now, "apply-baseline").click();
  await expect(confirmBox.locator("[data-field='consequence']")).toContainText("Gufo restarts now with the baseline unit");
  await button(confirmBox, "confirm").click();
  await d.waitQueue("the baseline unit", (q) => q.installed === "baseline");
  for (const name of ["walk-wide", "walk-narrow"]) {
    await chooseState(row(name), "remove");
    await button(confirmBox, "confirm").click();
    await expect(row(name)).toHaveCount(0);
  }
  await expect(states).toContainText("No states.");
});

test("23b states with long edits: the table fits the page, the buttons are reachable", async ({ page }) => {
  await d.waitQueue("nothing is left", (q) => q.counts.pending === 0 && !q.current_job);
  for (const [name, doc] of stateFixtures()) await d.api("PUT", `/v1/states/${name}?by=walk`, doc);
  await open(page, "#/states");
  const states = page.locator("[data-card='states']");
  await expect(states.locator("tr[data-state-name]")).toHaveCount(8);
  for (const [w, h] of [[1440, 900], [1000, 800], [390, 844]]) {
    await page.setViewportSize({ width: w, height: h });
    await page.waitForTimeout(300);
    const fits = () => page.evaluate(() => document.scrollingElement!.scrollWidth <= window.innerWidth);
    expect(await fits()).toBe(true);
    for (const b of await states.locator("[data-action='apply']").all()) {
      const box = (await b.boundingBox())!;
      expect(box.x).toBeGreaterThanOrEqual(0);
      expect(box.x + box.width).toBeLessThanOrEqual(w);
    }
    // the widest state, opened: its edits and unit wrap or scroll inside their own box
    await button(states.locator("tr[data-state-name='deepseek41-4x']"), "show").click();
    await expect(states.locator("tr[data-detail='deepseek41-4x'] [data-field='edits']")).toContainText("DeepSeek-V4.1-Flash-1017-UD-IQ2_XXS-00001-of-00006.gguf");
    expect(await fits()).toBe(true);
    await button(states.locator("tr[data-state-name='deepseek41-4x']"), "show").click();
  }
  await page.setViewportSize({ width: 1360, height: 900 });
  for (const [name] of stateFixtures()) await d.api("DELETE", `/v1/states/${name}`);
});

test("24 the history shows ten, and more on request", async ({ page }) => {
  await open(page);
  const history = card(page, "Finished");
  const total = (await d.api("GET", "/v1/jobs?state=done,failed,cancelled&limit=1")).total;
  expect(total).toBeGreaterThan(30);
  await expect(history.locator("tbody tr")).toHaveCount(10);
  await expect(history.locator("header")).toContainText(`the last 10 of ${total} finished`);
  await expect(button(history, "show-fewer")).toHaveCount(0);
  await shot(page, "24a-history-ten");
  await button(history, "show-more").click();
  await expect(history.locator("tbody tr")).toHaveCount(30);
  await button(history, "show-more").click();
  await expect(history.locator("tbody tr")).toHaveCount(Math.min(50, total));
  await shot(page, "24b-history-more");
  await button(history, "show-fewer").click();
  await expect(history.locator("tbody tr")).toHaveCount(10);
  await button(history, "show-more").click();
  await expect(history.locator("tbody tr")).toHaveCount(30);
  await page.reload(); // nothing is kept in the browser: ten again
  await expect(history.locator("tbody tr")).toHaveCount(10);
});

test("25 pause and resume from the job's own page; notes cover nothing and expire", async ({ page }) => {
  await d.waitQueue("nothing is left from the steps before", (q) => q.counts.pending === 0 && !q.current_job);
  // slow units, so that "pausing after the current span" can be seen
  await d.submit(jobDoc("slowpz", RAM16, 0, "--spans", "6", "--sleep", "12", "--progress", "yes"));
  await d.waitJob("slowpz", "running");
  await d.waitQueue("the tool says how far it is", (q) => q.current_job === "slowpz" && !!q.progress?.report);
  await open(page, "#/job/slowpz");
  const head = page.locator(".ls-pagehead");
  await expect(button(head, "pause-job")).toBeVisible({ timeout: 15_000 });
  await expect(button(head, "resume-job")).toHaveCount(0);
  await button(head, "pause-job").click();
  await head.locator("void-dropdown-menu-item[data-action='pause-unit-hold']").click();
  await expect(head.locator("[data-field='pausing']")).toHaveText("pausing after the current span");
  await expect(button(head, "keep-running")).toBeVisible();
  await expect(button(head, "pause-job")).toHaveCount(0);
  await expect(page.locator("void-toast")).toContainText("Pausing after the current unit");
  // the pause says since when it waits and for which unit, and how to stop it now
  const waitLine = /^Pausing \(hold\) since \d\d:\d\d, .* · waiting for span \d+ of 6 started \d\d:\d\d · use pause-job --now to stop it now$/;
  await expect(page.locator("[data-field='pause-wait']")).toHaveText(waitLine);
  const pend = (await d.api("GET", "/v1/jobs/slowpz")).pause_pending;
  expect(pend).toMatchObject({ mode: "graceful", server: "hold", wait: "unit", total: 6, unit: "spans" });
  expect(Date.parse(pend.pause_requested_at)).toBeGreaterThan(Date.now() - 60_000);
  expect(Date.parse(pend.current_task_started_at)).toBeLessThanOrEqual(Date.now());
  expect((await d.api("GET", "/v1/queue")).pause_pending.wait).toBe("unit");
  await noteCoversNothing(page);
  await shot(page, "25a-job-page-pausing");
  const found: string[] = [];
  for (const theme of ["light", "dark"]) {
    await page.evaluate((t) => document.documentElement.setAttribute("data-theme", t), theme);
    await page.waitForTimeout(400);
    for (const v of (await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa"]).analyze()).violations)
      for (const n of v.nodes) found.push(`job page while pausing, ${theme}: ${v.id} ${n.target.join(" ")}`);
  }
  expect(found).toEqual([]);

  // the same on the queue's page
  await open(page);
  const running = card(page, "Running now");
  await expect(running.locator("[data-field='pausing']")).toContainText("pausing after the current span");
  await expect(button(running, "keep-running")).toBeVisible();
  await expect(running.locator("[data-field='pause-wait']")).toHaveText(waitLine);
  await shot(page, "25b-queue-pausing");
  await button(running, "keep-running").click(); // the pause is taken back
  await expect(running.locator("[data-field='pausing']")).toHaveCount(0);
  await expect(running.locator("[data-field='pause-wait']")).toHaveCount(0);
  expect((await d.api("GET", "/v1/jobs/slowpz")).pause_pending).toBeUndefined();
  await expect(button(running, "pause-job")).toBeVisible();
  expect((await d.api("GET", "/v1/jobs/slowpz")).state).toBe("running");

  // pause now from the job's page; the page then offers Resume and Cancel
  await open(page, "#/job/slowpz");
  await button(head, "pause-job").click();
  await head.locator("void-dropdown-menu-item[data-action='pause-now-hold']").click();
  await expect(button(head, "resume-job")).toBeVisible({ timeout: 15_000 });
  await expect(button(head, "cancel")).toBeVisible();
  await expect(head).toContainText("paused");
  await expect(page.locator("void-toast")).toHaveCount(0, { timeout: 15_000 }); // a note expires by itself
  await expect(page.locator("void-toast-container")).toBeHidden(); // and its strip goes with it
  await shot(page, "25c-job-page-paused");
  await button(head, "resume-job").click();
  await d.waitJob("slowpz", "running");
  await expect(button(head, "pause-job")).toBeVisible({ timeout: 15_000 });
  await button(head, "cancel").click();
  await d.waitJob("slowpz", "cancelled");

  // the triangle beside the machine warns of a page without a login; nothing stands at the foot
  await button(page, "no-login").click();
  await expect(page.locator("[data-field='no-login-note']")).toBeVisible();
  await expect(page.locator("[data-field='no-login-note']")).toHaveText("This page has no login.");
  await page.keyboard.press("Escape");
  await expect(page.locator(".ls-foot")).toHaveCount(0);
});

test("26 a job for another model family: [Service] settings and a stopped companion unit", async ({ page }) => {
  await d.waitQueue("nothing is left from the steps before", (q) => q.counts.pending === 0 && !q.current_job);
  const other = {
    flags: { "--sessions": 6, "--context": 102400, "--temperature": null, "--top-p": null, "--top-k": null },
    service: { MemorySwapMax: "0" },
    companions: { "side-lock.service": "stop" },
  };
  await d.submit(jobDoc("family-b", other, 0, "--spans", "6", "--sleep", "1", "--progress", "yes"));
  await d.waitQueue("the companion is stopped for the job", (q) => q.current_job === "family-b" && q.stopped_companions?.[0] === "side-lock.service");
  await open(page, "#/job/family-b");
  const server = page.locator("[data-card='job-server']");
  await expect(server).toContainText("MemorySwapMax 0");
  await expect(server).toContainText("stop side-lock.service");
  await expect(server).toContainText("remove --temperature");
  await expect(page.locator("[data-field='companions']")).toContainText("stopped while it is installed: side-lock.service");
  await expect(page.locator("void-tabs-content[value='diff']")).toContainText("MemorySwapMax=0");
  await expect(page.locator("void-tabs-content[value='diff']")).toContainText("--sessions 6 --context 102400");
  await shot(page, "26a-another-model-family");
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  const done = await d.waitJob("family-b", "done");
  expect(done.run.props.total_slots).toBe(6); // checked against the variant's own numbers
  expect(done.run.props.n_ctx).toBe(102400);
  expect(done.run.stopped_companions).toEqual(["side-lock.service"]);
  await d.waitQueue("the baseline is back and the companion runs again", (q) => q.installed === "baseline" && !q.current_job && !q.stopped_companions);
});

test("27 an image built on the machine: a build with Gufo stopped, then a job from that image", async ({ page }) => {
  await d.waitQueue("nothing is left from the steps before", (q) => q.counts.pending === 0 && !q.current_job);
  const tag = "main-0123456789ab";
  const ref = `localhost/gufo-runtime:${tag}`;
  const id = "5e".repeat(32);
  const uses = { id: "from-build", owner: "walk", server: { image_tag: tag, flags: { "--sessions": 6 } }, steps: [{ tool: "fake", args: ["exp1", "--spans", "4", "--sleep", "1"] }] };

  // the image is not built yet: the submit page says so, and does not refuse
  await open(page, "#/submit");
  await fillJob(page, uses);
  await button(page, "dry-run").click();
  const warn = page.locator("[data-card='warnings']");
  await expect(warn).toContainText(`the image ${ref} is not on the test machine now`);
  await expect(warn).toContainText("image_absent");
  await expect(page.locator("[data-card='dry-run']")).toContainText("Pull=never");
  await expect(page.locator("[data-card='dry-run'] [data-field='image-absent']")).toHaveText("image not built yet");
  await shot(page, "27a-image-not-built-yet");

  // the build runs with Gufo stopped
  await d.submit({
    id: "build-main",
    owner: "walk",
    priority: 5,
    server: "stopped",
    steps: [{ tool: "build", args: ["exp1", "--no-server", "--spans", "5", "--sleep", "1", "--progress", "yes", "--image-store", d.imagesPath(), "--image", `${ref} ${id}`] }],
  });
  await d.submit(uses);
  await d.waitQueue("Gufo is stopped for the build", (q) => q.current_job === "build-main" && q.server_stopped === true);
  await open(page);
  const server = card(page, "Model server");
  await expect(server.locator("[data-field='installed']")).toHaveText("Stopped");
  await expect(server.locator("[data-field='server-stopped']")).toContainText("Stopped for build-main");
  await expect(pendingRow(page, "from-build")).toContainText(`local image ${ref}`);
  await expect(pendingRow(page, "from-build").locator("[data-field='image-absent']")).toHaveText("image not built yet"); // queued behind its build
  await expect(server.locator(".ls-state")).toHaveAttribute("data-state", "stopped"); // a neutral dot, not the baseline's green
  expect((await d.api("GET", "/v1/queue/order")).jobs[0].image_absent).toBe(true);
  await shot(page, "27b-gufo-stopped-for-a-build");
  const all: string[] = [];
  for (const theme of ["light", "dark"]) {
    await page.evaluate((t) => document.documentElement.setAttribute("data-theme", t), theme);
    await page.waitForTimeout(400);
    for (const v of (await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa"]).analyze()).violations)
      for (const n of v.nodes) all.push(`stopped, ${theme}: ${v.id} ${n.target.join(" ")}`);
  }
  expect(all).toEqual([]);
  await open(page, "#/job/build-main");
  await expect(page.locator("[data-card='job-server']")).toContainText("stopped while the job runs");
  await expect(page.locator("[data-field='restarted']")).toHaveText("no: Gufo was stopped for this job");

  // the job behind it runs from the image the build left
  await d.waitJob("build-main", "done");
  await d.waitJob("from-build", "running");
  await open(page, "#/job/from-build");
  await expect(page.locator("[data-field='image-id']")).toHaveText(`sha256:${id}`);
  await expect(page.locator("[data-card='job-server']")).toContainText(`local image ${ref}`);
  await expect(page.locator("void-tabs-content[value='diff']")).toContainText("Pull=never");
  await shot(page, "27c-job-from-a-built-image");
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  await open(page);
  await expect(server.locator("[data-field='image-id']")).toHaveText(`(${id.slice(0, 12)})`);
  await d.waitJob("from-build", "done");

  // the tag is built again: the same job is another configuration, and its page says why Gufo restarted
  await d.submit({ ...uses, id: "from-build-2" });
  await d.waitJob("from-build-2", "running");
  writeFileSync(d.imagesPath(), `${ref} ${"6f".repeat(32)}\n`);
  await d.submit({ ...uses, id: "from-build-3" });
  await d.waitJob("from-build-3", "done", "failed");
  await open(page, "#/job/from-build-3");
  await expect(page.locator("[data-field='image-id']")).toHaveText(`sha256:${"6f".repeat(32)}`);
  await expect(page.locator("[data-field='restarted']")).toHaveText("yes: the image tag was rebuilt since Gufo was last started");
  await shot(page, "27d-tag-rebuilt");
  await d.waitQueue("the baseline is back", (q) => q.installed === "baseline" && !q.current_job && !q.server_stopped);
});

test("27b a tool that runs several things at once is asked to pause by a file", async ({ page }) => {
  await d.waitQueue("nothing is left from the steps before", (q) => q.counts.pending === 0 && !q.current_job);
  await d.submit({ id: "many", owner: "walk", steps: [{ tool: "multi", args: ["exp1", "--spans", "6", "--sleep", "5", "--progress", "yes", "--honour-pause"] }] });
  await d.waitQueue("the tool says how far it is", (q) => q.current_job === "many" && !!q.progress?.report);
  await open(page, "#/job/many");
  const head = page.locator(".ls-pagehead");
  await button(head, "pause-job").click();
  await head.locator("void-dropdown-menu-item[data-action='pause-unit-hold']").click();
  await expect(page.locator("void-toast")).toContainText("Its tool is asked to finish the tasks that are running");
  const badge = head.locator("[data-field='pausing']");
  await expect(badge).toContainText("pausing: waiting for running tasks to finish");
  await expect(badge).toContainText(/· \d+ s/, { timeout: 10_000 }); // how long it has waited
  await expect(badge).toContainText("stopped by signal after 5 min");
  await expect(button(head, "keep-running")).toBeVisible();
  await shot(page, "27e-waiting-for-running-tasks");
  const q = await d.api("GET", "/v1/queue");
  expect(q.pausing).toBe("tasks");
  expect(q.pausing_limit_seconds).toBe(300);
  expect(Date.parse(q.pausing_since)).toBeGreaterThan(Date.now() - 60_000);
  await open(page);
  await expect(card(page, "Running now").locator("[data-field='pausing']")).toContainText("pausing: waiting for running tasks to finish");
  // the tool finishes the span it is on and exits by itself: a clean pause
  const paused = await d.waitJob("many", "paused");
  expect(paused.run.steps[0].exit).toBe(75);
  expect(paused.run.steps[0].pause_forced ?? false).toBe(false);
  await d.api("POST", "/v1/jobs/many/cancel");
  await d.waitJob("many", "cancelled");
});

test("28 an open page picks up a new build of itself after a deploy", async ({ page }) => {
  expectProblems(/request failed/, /ERR_CONNECTION_REFUSED/, /Failed to load resource/); // while the daemon is down
  await d.waitQueue("nothing is left from the steps before", (q) => q.counts.pending === 0 && !q.current_job);
  const build = page.locator('meta[name="nexus-ui-build"]'); // the Machines screen shows it
  const notice = page.locator("[data-card='new-version']");
  const deploy = async (id: string) => {
    await d.stop();
    d.env.NEXUS_UI_BUILD = id; // the same binary stands for another build of the page
    await d.start();
  };
  const marked = () => page.evaluate(() => (window as any).__walk === true);

  // nothing open: the page loads itself again, on the same route
  await open(page, "#/states");
  const first = (await build.getAttribute("content"))!;
  expect(first).toMatch(/^[0-9a-f]{12}$/); // a hash of the embedded files
  expect((await d.api("GET", "/v1/queue")).ui_build).toBe(first);
  await page.evaluate(() => ((window as any).__walk = true));
  await deploy("walk-build-2");
  await expect(build).toHaveAttribute("content", "walk-build-2", { timeout: 40_000 });
  expect(await marked()).toBe(false); // a real reload: the old page's memory is gone
  await expect(page).toHaveURL(d.url + "/ui/#/states"); // the mark of the reload leaves the address
  await expect(page.locator("[data-card='states-now']")).toBeVisible();
  await expect(notice).toHaveCount(0);
  await shot(page, "28a-reloaded-by-itself");

  // a dialog with typed text is open: a notice, and the reload waits for the dialog
  await button(page, "new-state").click();
  const form = page.locator("[data-card='state-form']");
  await form.locator("void-input[data-field='name'] input").fill("typed-but-not-saved");
  await page.evaluate(() => ((window as any).__walk = true));
  await deploy("walk-build-3");
  await expect(notice).toContainText("New version available. The page reloads by itself when the dialog", { timeout: 40_000 });
  await page.waitForTimeout(1500);
  expect(await marked()).toBe(true); // not reloaded under the dialog
  await expect(form.locator("void-input[data-field='name'] input")).toHaveValue("typed-but-not-saved");
  await expect(build).toHaveAttribute("content", "walk-build-2");
  await shot(page, "28b-new-version-while-a-dialog-is-open");
  await button(form, "keep-it").click();
  await expect(build).toHaveAttribute("content", "walk-build-3", { timeout: 20_000 });
  expect(await marked()).toBe(false);
  await expect(page).toHaveURL(d.url + "/ui/#/states");

  // never a loop: a page that already reloaded for a build and still is not that build says so and stops
  await page.evaluate(() => {
    history.replaceState(null, "", "?_reloaded=walk-build-4" + location.hash);
    (window as any).__walk = true;
  });
  await deploy("walk-build-4");
  await expect(notice).toContainText("this page still runs the old one after a reload", { timeout: 40_000 });
  await page.waitForTimeout(1500);
  expect(await marked()).toBe(true);
  await shot(page, "28c-no-reload-loop");
  await button(notice, "reload").click();
  await expect(build).toHaveAttribute("content", "walk-build-4", { timeout: 20_000 });
  await expect(notice).toHaveCount(0);
  await expect(page).toHaveURL(d.url + "/ui/#/states");

  // the page file is always asked for again; the hashed files are kept
  const index = await page.request.get(d.url + "/ui/");
  expect(index.headers()["cache-control"]).toBe("no-cache");
  const src = (await index.text()).match(/<script[^>]* src="([^"]*assets\/[^"]+\.js)"/)![1];
  const asset = new URL(src, index.url()); // the page's paths are relative to it ("base" in vite.config.ts)
  expect(asset.pathname).toMatch(/^\/ui\/assets\//);
  const script = await page.request.get(asset.href);
  expect(script.status()).toBe(200);
  expect(script.headers()["cache-control"]).toContain("immutable");
});

test("29 the background lane, and a step whose progress stops", async ({ page }) => {
  // a daemon of its own: a stall limit of 3 seconds, and the fake tool allowed in the background lane (its steps ignore the model server, which the main job's install may be restarting as they start)
  const s = await Daemon.create({ stallMinutes: 0.05 });
  try {
    const hold = join(s.dir, "hold"); // while this file exists the fake tools report nothing and wait
    writeFileSync(hold, "");
    await page.goto(s.url + "/ui/#/machines");
    await expect(page.locator(".ls-nav")).toContainText("Compute");
    await expect(page.locator("[data-field='machine-name']")).toHaveText("walk-box");

    await s.submit(jobDoc("stuck", "baseline", 5, "--spans", "3", "--sleep", "0.2", "--progress", "yes", "--hold", hold));
    await s.submit({ id: "bgrun", owner: "walk", lane: "background", steps: [{ tool: "fake", args: ["exp1", "--ignore-server", "--spans", "3", "--sleep", "0.2", "--progress", "yes", "--hold", hold] }] });
    await s.submit({ id: "bgwait", owner: "walk", lane: "background", steps: [{ tool: "fake", args: ["exp1", "--ignore-server", "--spans", "1"] }] });

    // the main job's bar says it is stalled, in words
    const jobBar = page.locator("[data-card='job-progress']");
    await expect(page.locator("[data-field='job-words'] [data-field='stalled']")).toContainText(/stalled (<1|\d+) min/, { timeout: 30_000 });
    await expect(jobBar).toHaveAttribute("aria-valuetext", /stalled/);

    // the background lane: a figure for the queue, a panel with the running job's own bar, and the waiting job in the pending list
    const figure = page.locator("[data-card='background']");
    await expect(figure.locator("[data-field='background-running']")).toContainText("1 of 1");
    await expect(figure.locator("[data-field='background-pending']")).toContainText("1 pending");
    const bgRow = page.locator("[data-card='background-runs'] tr[data-job='bgrun']");
    await expect(bgRow).toBeVisible();
    await expect(bgRow.locator("[role='progressbar']")).toHaveAttribute("aria-label", "Progress of background job bgrun");
    await expect(bgRow.locator("[data-field='stalled']")).toContainText(/stalled (<1|\d+) min/, { timeout: 30_000 });
    const waitRow = page.locator("[data-card='pending'] tr[data-job='bgwait']");
    await expect(waitRow.locator("[data-field='lane']")).toHaveText("background");
    await shot(page, "29a-background-and-stalled");

    const found = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa"]).analyze();
    expect(found.violations.map((v) => `${v.id} ${v.nodes.map((n) => n.target.join(" ")).join(";")}`)).toEqual([]);

    // the tools go on: the flags clear, and each lane's job finishes
    unlinkSync(hold);
    await expect(page.locator("[data-field='job-words'] [data-field='stalled']")).toHaveCount(0, { timeout: 30_000 });
    await expect(bgRow.locator("[data-field='stalled']")).toHaveCount(0);
    await expect(waitRow).toHaveCount(0);
    await s.waitJob("stuck", "done");
    await s.waitJob("bgrun", "done");
    await s.waitJob("bgwait", "done");
    const posts = readFileSync(join(s.dir, "ntfy.jsonl"), "utf8");
    expect(posts).toContain("nexus step stalled stuck/");
    expect(posts).toContain("nexus step resumed progress stuck/");
    expect(posts).toContain("nexus step stalled bgrun/");
    expect(posts).toContain('machine\\":\\"walk-box');
  } finally {
    await page.goto("about:blank"); // the page must not poll a daemon that is going away
    await s.stop();
  }
});

test("30 GPU clocks: the row, a pinned step, and the job's settings and summary", async ({ page }) => {
  const s = await Daemon.create({ gpu: true });
  try {
    await page.goto(s.url + "/ui/#/machines");
    await expect(page.locator(".ls-nav")).toContainText("Compute");
    const row = page.locator("[data-card='gpu-clocks']");
    await expect(row).toBeVisible();
    await expect(row.locator("[data-field='gpu-level']")).toHaveText("auto");
    await expect(row.locator("[data-field='gpu-mclk']")).toContainText("400");
    await expect(row.locator("[data-field='gpu-pinned']")).toHaveCount(0);
    await shot(page, "30b-gpu-idle");

    const steps = [
      { tool: "fake", args: ["exp1", "--spans", "12", "--sleep", "0.5"], gpu_clocks: { mclk: 1000, fclk: 1600 } },
      { tool: "fake", args: ["exp1", "--spans", "2", "--sleep", "0.2"], gpu_clocks: "auto" },
    ];
    await s.submit({ id: "ab", owner: "walk", server: "baseline", steps });
    await expect(row.locator("[data-field='gpu-pinned']")).toBeVisible({ timeout: 30_000 });
    await expect(row.locator("[data-field='gpu-level']")).toHaveText("manual");
    await expect(row.locator("[data-field='gpu-mclk']")).toContainText("1000");
    await expect(row.locator("[data-field='gpu-fclk']")).toContainText("1600");
    await expect(row.locator("[data-field='gpu-requested']")).toContainText("mclk 1000");
    await shot(page, "30a-gpu-pinned");
    const found = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa"]).analyze();
    expect(found.violations.map((v) => `${v.id} ${v.nodes.map((n) => n.target.join(" ")).join(";")}`)).toEqual([]);

    await s.waitJob("ab", "done");
    await expect(row.locator("[data-field='gpu-pinned']")).toHaveCount(0, { timeout: 15_000 });
    await expect(row.locator("[data-field='gpu-level']")).toHaveText("auto");
    await page.goto(s.url + "/ui/#/job/ab");
    const panel = page.locator("[data-card='gpu-clocks']");
    await expect(panel).toBeVisible();
    const pinned = panel.locator("tr[data-step]").nth(0);
    const auto = panel.locator("tr[data-step]").nth(1);
    await expect(pinned.locator("[data-field='gpu-requested']")).toHaveText("mclk 1000 · fclk 1600");
    await expect(pinned.locator("[data-field='gpu-mclk']")).toHaveText("1000");
    await expect(pinned.locator("[data-field='gpu-fclk']")).toHaveText("1600");
    await expect(auto.locator("[data-field='gpu-requested']")).toHaveText("auto");
    await expect(auto.locator("[data-field='gpu-mclk']")).toHaveText("400");
    await shot(page, "30c-gpu-job");
    const found2 = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa"]).analyze();
    expect(found2.violations.map((v) => `${v.id} ${v.nodes.map((n) => n.target.join(" ")).join(";")}`)).toEqual([]);

    // a narrow window: nothing runs past the edge, and the settings are still readable
    await page.setViewportSize({ width: 390, height: 844 });
    await expect(pinned.locator("[data-field='gpu-requested']")).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
    await shot(page, "30d-gpu-job-narrow");
    await page.goto(s.url + "/ui/#/machines");
    await expect(row).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
    await shot(page, "30e-gpu-idle-narrow");
  } finally {
    await page.goto("about:blank");
    await s.stop();
  }
});

test("31 without gpu_clocks the page has no GPU row", async ({ page }) => {
  await open(page);
  await expect(page.locator("[data-card='gpu-clocks']")).toHaveCount(0);
});

const noAxeViolations = async (page: Page) => {
  const found = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa"]).analyze();
  expect(found.violations.map((v) => `${v.id} ${v.nodes.map((n) => n.target.join(" ")).join(";")}`)).toEqual([]);
};

// first seen: when (ms since the navigation began) each card first existed in the page, and
// what had arrived by then: the bytes received (the page and every finished request), the
// part of them that was API answers, and the API requests that had finished. A paint is judged by what it waited for, not by the clock,
// so a slow machine does not fail it.
type Seen = { at: number; bytes: number; apiBytes: number; api: string[] };
const watchCards = (page: Page) =>
  page.addInitScript(() => {
    const seen: Record<string, { at: number; bytes: number; apiBytes: number; api: string[] }> = {};
    (window as any).__seen = seen;
    new MutationObserver(() => {
      for (const k of ["queue", "finished-count", "pending", "finished"]) {
        if (seen[k] || !document.querySelector(`[data-card='${k}']`)) continue;
        const now = performance.now();
        const nav = performance.getEntriesByType("navigation")[0] as PerformanceNavigationTiming | undefined;
        const done = (performance.getEntriesByType("resource") as PerformanceResourceTiming[]).filter((r) => r.responseEnd > 0 && r.responseEnd <= now);
        const api = done.filter((r) => new URL(r.name).pathname.startsWith("/v1/"));
        seen[k] = {
          at: Math.round(now),
          bytes: (nav?.transferSize ?? 0) + done.reduce((n, r) => n + r.transferSize, 0),
          apiBytes: api.reduce((n, r) => n + r.transferSize, 0),
          api: api.map((r) => new URL(r.name).pathname + new URL(r.name).search),
        };
      }
    }).observe(document, { childList: true, subtree: true });
  });
const firstSeen = (page: Page, card: string) => page.evaluate((k) => (window as any).__seen?.[k] as Seen | undefined, card);

// holdAnswers keeps the answers to the requests that match until the returned release is called, so a
// test can show that the page did not wait for them, however fast or slow the machine is.
const holdAnswers = async (page: Page, ...urls: string[]) => {
  let release!: () => void;
  const released = new Promise<void>((r) => (release = r));
  const wait = async (route: import("@playwright/test").Route) => {
    await released;
    await route.continue().catch(() => undefined);
  };
  for (const u of urls) await page.route(u, wait);
  return async () => {
    release();
    for (const u of urls) await page.unroute(u, wait);
  };
};

test("32 the queue paints at once on a long history, on a slow link, and when the lists are slow", async ({ page }) => {
  test.setTimeout(120_000);
  const s = await Daemon.create();
  try {
    // a queue that has been used: 125 finished jobs of 40 spans, one job running, one waiting
    await s.submit(jobDoc("template", "baseline", 0, "--spans", "3"));
    await s.waitJob("template", "done");
    await s.seedFinished(125);
    const hold = join(s.dir, "hold");
    writeFileSync(hold, "");
    await s.submit({ id: "run-now", owner: "walk", server: "baseline", steps: [{ tool: "fake", args: ["exp1", "--spans", "3", "--sleep", "0.2", "--progress", "yes", "--hold", hold] }] });
    await s.submit(jobDoc("next-up", "baseline", 0, "--spans", "2"));
    await s.waitQueue("running", (q) => q.current_job === "run-now");

    // (a) a slow link (about 100 KiB/s and 100 ms): what travels first is the page itself and the
    // small queue state, and the figures are painted from them. That is measured in bytes over the
    // emulated link, not in milliseconds: a slower machine adds its own time to the same bytes (a
    // 4-CPU container took 3029 ms against a 3000 ms budget). That the figures never wait for the
    // lists is shown in (b).
    await watchCards(page);
    const cdp = await page.context().newCDPSession(page);
    const link = 100 * 1024; // bytes per second
    await cdp.send("Network.emulateNetworkConditions", { offline: false, latency: 100, downloadThroughput: link, uploadThroughput: 1024 * 1024 });
    await page.goto(s.url + "/ui/#/machines");
    await expect(page.locator("[data-card='finished-count']")).toBeVisible();
    await expect(page.locator("[data-card='finished-count'] .ls-value")).toHaveText("126");
    const slowLink = (await firstSeen(page, "finished-count"))!;
    console.log(`first render on a 100 KiB/s link: ${slowLink.at} ms, after ${slowLink.bytes} bytes (${(slowLink.bytes / link).toFixed(1)} s of the link), ${slowLink.apiBytes} of them API answers: ${slowLink.api.join(" ")}`);
    expect(slowLink.api).toContain("/v1/queue"); // painted from the queue state
    // the API answers the first paint needs are small on a long history: a few KiB, not the
    // 125 jobs and their 5000 spans (the three answers come to about 2.3 KiB today)
    expect(slowLink.apiBytes).toBeLessThan(32 * 1024);
    // everything before the first paint, mostly the page's own code (about 270 KB, 2.6 s of this
    // link today), fits in 4 s of the link: room to grow, but a page that doubles is caught
    expect(slowLink.bytes).toBeLessThan(4 * link);
    await cdp.send("Network.emulateNetworkConditions", { offline: false, latency: 0, downloadThroughput: -1, uploadThroughput: -1 });
    await expect(page.locator("[data-card='finished'] tbody tr")).toHaveCount(10);

    // (b) the pending order and the history do not answer: the figures must not wait for them.
    // Both are held until the figures are shown, so no clock decides the outcome.
    await page.goto("about:blank");
    const release = await holdAnswers(page, "**/v1/queue/order", "**/v1/jobs?state=done*");
    await page.goto(s.url + "/ui/#/machines");
    await expect(page.locator("[data-card='finished-count'] .ls-value")).toHaveText("126");
    await expect(page.locator("[data-card='pending'] [data-field='loading']")).toContainText("Loading the pending jobs");
    await expect(page.locator("[data-card='finished'] [data-field='loading']")).toContainText("Loading the history");
    await release();
    await expect(page.locator("[data-card='pending'] [data-field='loading']")).toHaveCount(0, { timeout: 15_000 });
    await expect(page.locator("[data-card='pending'] tr[data-job='next-up']")).toBeVisible();
    await expect(page.locator("[data-card='finished'] tbody tr")).toHaveCount(10);
    await shot(page, "32a-long-history");
    await noAxeViolations(page);
    unlinkSync(hold);
    await s.waitJob("run-now", "done");
  } finally {
    await page.goto("about:blank");
    await s.stop();
  }
});

test("33 the background row says when there is no usable progress, and shows sizes", async ({ page }) => {
  const s = await Daemon.create();
  try {
    await page.goto(s.url + "/ui/#/machines");
    await expect(page.locator(".ls-nav")).toContainText("Compute");
    const hold = join(s.dir, "hold");
    writeFileSync(hold, "");
    // a tool whose report is not usable (more done than total): the row says so, and still shows the time
    await s.submit({ id: "bg-bad", owner: "walk", lane: "background", steps: [{ tool: "fake", args: ["exp1", "--spans", "3", "--sleep", "0.2", "--progress", "bad", "--ignore-server", "--hold", hold] }] });
    const row = page.locator("[data-card='background-runs'] tr[data-job='bg-bad']");
    await expect(row).toBeVisible();
    await expect(row.locator("[data-field='background-words']")).toHaveText("no progress reported");
    await expect(row.locator("[data-field='background-words']")).toHaveClass(/ls-muted/);
    await expect(row.locator("[data-field='background-elapsed']")).toHaveText(/^\d+:\d\d$/);
    await expect(row.locator("[role='progressbar']")).toHaveAttribute("aria-valuetext", /no progress reported, running \d+:\d\d/);
    await shot(page, "33a-background-no-progress");
    await noAxeViolations(page);
    unlinkSync(hold);
    await s.waitJob("bg-bad", "done");

    // a download counted in bytes, over the old cap of ten million: shown as a size, with the time
    await s.submit({ id: "bg-bytes", owner: "walk", lane: "background", steps: [{ tool: "fake", args: ["exp1", "--spans", "4", "--sleep", "1.5", "--progress", "yes", "--ignore-server", "--unit", "bytes", "--scale", "1500000000"] }] });
    const bytes = page.locator("[data-card='background-runs'] tr[data-job='bg-bytes']");
    await expect(bytes.locator("[data-field='background-words']")).toHaveText(/^\d+(\.\d+)? (MiB|GiB) of 5\.59 GiB$/, { timeout: 30_000 });
    await expect(bytes.locator("[data-field='background-elapsed']")).toHaveText(/^\d+:\d\d$/);
    await expect(bytes.locator("[role='progressbar']")).toHaveAttribute("data-determinate", "true");
    await shot(page, "33b-background-bytes");
    await noAxeViolations(page);
    await s.waitJob("bg-bytes", "done");
    expect((await s.api("GET", "/v1/jobs/bg-bytes")).run.steps[0].progress.unit).toBe("bytes");

    // a count of tasks, and a tool that says "spans": shown as the word the tool reported
    await s.submit({ id: "bg-tasks", owner: "walk", lane: "background", steps: [{ tool: "fake", args: ["exp1", "--spans", "16", "--sleep", "0.5", "--progress", "yes", "--ignore-server", "--unit", "tasks"] }] });
    await expect(page.locator("[data-card='background-runs'] tr[data-job='bg-tasks'] [data-field='background-words']")).toHaveText(/^\d+ of 16 tasks$/, { timeout: 30_000 });
    await s.waitJob("bg-tasks", "done");
    await s.submit({ id: "bg-spans", owner: "walk", lane: "background", steps: [{ tool: "fake", args: ["exp1", "--spans", "16", "--sleep", "0.5", "--progress", "yes", "--ignore-server"] }] });
    await expect(page.locator("[data-card='background-runs'] tr[data-job='bg-spans'] [data-field='background-words']")).toHaveText(/^\d+ of 16 spans$/, { timeout: 30_000 });
    await s.waitJob("bg-spans", "done");
  } finally {
    await page.goto("about:blank");
    await s.stop();
  }
});

test("34 the GPU row shows the clocks while a job without clocks runs, and says so when they cannot be read", async ({ page }) => {
  const s = await Daemon.create({ gpu: true });
  try {
    const dev = join(s.dir, "machine", "gpu", "device.json");
    const text = readFileSync(dev, "utf8");
    const state = JSON.parse(text);
    state.level = "auto";
    state.clocks = { sclk: 1500, mclk: 800, fclk: 1000, socclk: 900 };
    writeFileSync(dev, JSON.stringify(state));
    const hold = join(s.dir, "hold");
    writeFileSync(hold, "");
    await s.submit({ id: "plain", owner: "walk", server: "baseline", steps: [{ tool: "fake", args: ["exp1", "--spans", "3", "--sleep", "0.2", "--progress", "yes", "--hold", hold] }] });
    await s.waitQueue("running", (q) => q.current_job === "plain");
    await page.goto(s.url + "/ui/#/machines");
    const row = page.locator("[data-card='gpu-clocks']");
    // nothing pinned, nothing sampled: the values are read from the device, not left as dashes
    await expect(row.locator("[data-field='gpu-level']")).toHaveText("auto");
    await expect(row.locator("[data-field='gpu-sclk']")).toContainText("1500");
    await expect(row.locator("[data-field='gpu-mclk']")).toContainText("800");
    await expect(row.locator("[data-field='gpu-pinned']")).toHaveCount(0);
    expect((await s.api("GET", "/v1/queue")).gpu_clocks).toMatchObject({ available: true, pinned: false, level: "auto", clocks: { sclk: 1500 } });
    await shot(page, "34a-gpu-idle-values");
    await noAxeViolations(page);

    // the device cannot be read: words, never a row of dashes
    renameSync(dev, dev + ".gone");
    await expect(row.locator("[data-field='gpu-unreadable']")).toHaveText("clocks unreadable", { timeout: 15_000 });
    await expect(row).not.toContainText("–");
    expect((await s.api("GET", "/v1/queue")).gpu_clocks).toMatchObject({ available: true, reason: "clocks_unreadable" });
    await shot(page, "34b-gpu-unreadable");
    await noAxeViolations(page);
    renameSync(dev + ".gone", dev);
    await expect(row.locator("[data-field='gpu-sclk']")).toContainText("1500", { timeout: 15_000 });
    unlinkSync(hold);
    await s.waitJob("plain", "done");
  } finally {
    await page.goto("about:blank");
    await s.stop();
  }
});

test("35 the Gufo figure is compact: the variant's changes are behind a disclosure", async ({ page }) => {
  const s = await Daemon.create();
  try {
    const hold = join(s.dir, "hold");
    writeFileSync(hold, "");
    await s.submit({ id: "long-variant-job", owner: "walk", server: LONG_VARIANT, steps: [{ tool: "fake", args: ["exp1", "--spans", "3", "--sleep", "0.2", "--hold", hold] }] });
    await s.waitQueue("running on the variant", (q) => q.current_job === "long-variant-job" && q.installed === "variant");
    await page.goto(s.url + "/ui/#/machines");
    const figure = page.locator("[data-card='server']");
    await expect(figure.locator("[data-field='installed']")).toHaveText("Variant");
    const details = figure.locator("details.ls-disclosure");
    await expect(details.locator("summary")).toContainText("10 changes");
    await expect(details).not.toHaveAttribute("open", "");
    await expect(figure.locator(".ls-kv").first()).toBeHidden();
    const closed = (await figure.boundingBox())!.height;
    expect(closed).toBeLessThan(300); // it was more than 600 px with every flag on its own line
    // the figures start at the same height, and none is stretched by the others' content
    const tops = await page.locator(".ls-figures > .ls-figure").evaluateAll((els) => els.map((e) => Math.round(e.getBoundingClientRect().top)));
    expect(new Set(tops).size).toBe(1);
    await shot(page, "35a-gufo-collapsed");
    await noAxeViolations(page);

    await details.locator("summary").click();
    await expect(details).toHaveAttribute("open", "");
    await expect(figure.locator(".ls-kv").first()).toBeVisible();
    await expect(figure).toContainText("--served-model-name");
    await expect(figure).toContainText("remove --dflash-model");
    // long values wrap: nothing runs past the figure's edge
    const over = await figure.evaluate((el) => {
      const box = el.getBoundingClientRect();
      return [...el.querySelectorAll(".ls-kv")].filter((k) => k.getBoundingClientRect().right > box.right + 1).map((k) => `${k.textContent} right ${Math.round(k.getBoundingClientRect().right)} > ${Math.round(box.right)}`);
    });
    expect(over).toEqual([]);
    await shot(page, "35b-gufo-expanded");
    await noAxeViolations(page);

    // keyboard: the summary takes the focus and Enter closes it again
    await details.locator("summary").focus();
    await page.keyboard.press("Enter");
    await expect(details).not.toHaveAttribute("open", "");

    await page.setViewportSize({ width: 390, height: 844 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
    await details.locator("summary").click();
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
    await shot(page, "35c-gufo-expanded-narrow");
    await noAxeViolations(page);
    unlinkSync(hold);
    await s.waitJob("long-variant-job", "done");
  } finally {
    await page.goto("about:blank");
    await s.stop();
  }
});

test("36 a slow change poll does not hold the first paint, and a hidden tab lets go of its poll", async ({ page }) => {
  const s = await Daemon.create();
  try {
    // the change long poll never answers: the page must be shown from the three loads before it
    // (the poll is never answered, so the figures being shown at all proves they did not wait)
    await page.route("**/v1/changes*", () => undefined); // held open, never answered
    await watchCards(page);
    await page.goto(s.url + "/ui/#/machines");
    await expect(page.locator("[data-card='finished-count']")).toBeVisible();
    expect((await firstSeen(page, "finished-count"))!.api.filter((u) => u.startsWith("/v1/changes"))).toEqual([]);
    await page.unroute("**/v1/changes*");
    await page.goto("about:blank");

    // a hidden tab aborts its poll (frees the connection), and loads again when it is shown
    let polls = 0;
    let aborted = 0;
    page.on("request", (r) => r.url().includes("/v1/changes") && polls++);
    page.on("requestfailed", (r) => r.url().includes("/v1/changes") && r.failure()?.errorText.includes("ERR_ABORTED") && aborted++);
    expectProblems(/ERR_ABORTED/);
    await page.goto(s.url + "/ui/#/machines");
    await expect(page.locator("[data-card='finished-count']")).toBeVisible();
    await expect.poll(() => polls).toBe(1);
    const setHidden = (hidden: boolean) =>
      page.evaluate((h) => {
        Object.defineProperty(document, "hidden", { configurable: true, get: () => h });
        document.dispatchEvent(new Event("visibilitychange"));
      }, hidden);
    await setHidden(true);
    await expect.poll(() => aborted).toBe(1);
    await page.waitForTimeout(1000);
    expect(polls).toBe(1); // nothing new while it is hidden
    await setHidden(false);
    await expect.poll(() => polls).toBe(2);
  } finally {
    await page.goto("about:blank");
    await s.stop();
  }
});

test("37 a tool that asks to be run again: the yielded job, and what a pause says in each lane", async ({ page }) => {
  const s = await Daemon.create();
  try {
    const go = async (hash = "#/machines") => {
      await page.goto(s.url + "/ui/" + hash);
      await expect(page.locator(".ls-nav")).toContainText("Compute");
    };
    // a background job paused: its slot is freed, the main lane carries on; nothing is held
    await s.submit({ id: "bgx", owner: "walk", lane: "background", steps: [{ tool: "fake", args: ["exp1", "--spans", "40", "--sleep", "0.3", "--progress", "yes", "--ignore-server"] }] });
    await s.waitQueue("bgx reports progress", (q) => (q.background ?? []).some((b: any) => b.id === "bgx" && b.progress?.report?.done > 0));
    const reply = await s.api("POST", "/v1/jobs/bgx/pause?server=hold");
    expect(reply.message).toBe("this job's background slot is freed while it is paused (resume-job takes a slot again when one is free); the main lane continues");
    expect(reply.lane).toBe("background");
    await s.waitJob("bgx", "paused");
    await go();
    const paused = page.locator("[data-card='paused-jobs']");
    await expect(paused.locator("tr[data-job='bgx'] [data-field='server']")).toHaveText("background slot freed · main lane continues");
    await expect(page.locator("[data-card='running'] .ls-headline")).not.toContainText("Main lane held");
    await expect(page.locator("[data-card='running']")).not.toContainText("no other job runs");
    await shot(page, "37a-background-job-paused");
    await s.api("POST", "/v1/jobs/bgx/cancel");

    // a yield: the step is parked, not failed; the next job runs; the row and the job view say why
    await s.submit({ id: "yj", owner: "walk", priority: 5, server: RAM16, steps: [
      { tool: "fake", args: ["exp1", "--spans", "2"] },
      { tool: "yielder", args: ["exp1", "--spans", "3", "--sleep", "0.1", "--exit-first", "75"] } ] });
    await s.submit(jobDoc("after-yield", "baseline", 0, "--spans", "2"));
    await s.waitJob("yj", "paused");
    await s.waitJob("after-yield", "done");
    await s.waitQueue("the baseline is back", (q) => q.installed === "baseline" && !q.current_job);
    await go();
    const words = "yielded: the tool exited 75 (temporary failure); resume-job reruns step 02 with its results kept";
    await expect(paused.locator("tr[data-job='yj']")).toHaveAttribute("data-server", "yield");
    await expect(paused.locator("tr[data-job='yj'] [data-field='yielded']")).toHaveText(words);
    await expect(paused.locator("tr[data-job='yj'] [data-field='server']")).toHaveText("baseline restored · other jobs run");
    await expect(page.locator("[data-card='running'] .ls-headline")).toContainText("Idle");
    await shot(page, "37b-yielded-job-row");
    await go("#/job/yj");
    await expect(page.locator("[data-field='yielded-note']")).toHaveText(words);
    await expect(page.locator(".ls-pagehead [data-field='yielded']")).toHaveText("yielded");
    const rows = page.locator("[data-card='steps'] tbody tr");
    await expect(rows.nth(1).locator("[data-field='outcome']")).toContainText("yielded");
    await expect(rows.nth(1).locator("[data-field='outcome'] [data-field='yielded']")).toHaveText("temporary failure");
    await expect(rows.nth(1).locator("[data-field='exit']")).toHaveText("75");
    await expect(rows.nth(1).locator("[data-field='step-error']")).toHaveCount(0);
    await shot(page, "37c-yielded-job-view");
    await page.setViewportSize({ width: 390, height: 844 });
    await expect(page.locator("[data-field='yielded-note']")).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
    await shot(page, "37d-yielded-job-view-narrow");
    await page.setViewportSize({ width: 1360, height: 900 });

    // resumed: it runs again with its results kept and finishes; the notes are gone
    await button(page, "resume-job").click();
    await s.waitJob("yj", "done");
    await expect(page.locator("[data-field='yielded-note']")).toHaveCount(0);
    await expect(rows.nth(1).locator("[data-field='outcome']")).toContainText("ok");

    // a held main lane says so, with a link to the job and the way out
    await s.submit(jobDoc("holder", RAM16, 5, "--spans", "40", "--sleep", "0.3", "--progress", "yes"));
    await s.waitQueue("holder reports progress", (q) => q.current_job === "holder" && q.progress?.report?.done > 0);
    const held = await s.api("POST", "/v1/jobs/holder/pause");
    expect(held.message).toContain("the main lane is held; use --yield (pause-job --yield) to let other jobs run");
    await s.waitJob("holder", "paused");
    await go();
    const running = page.locator("[data-card='running']");
    await expect(running.locator(".ls-headline")).toHaveText("Main lane held by paused job holder");
    await expect(running.locator(".ls-headline a")).toHaveAttribute("href", "#/job/holder");
    await expect(running).toContainText("resume-job continues the paused job, cancel releases the lane. pause-job --yield lets other jobs run.");
    await shot(page, "37e-main-lane-held");
    await page.setViewportSize({ width: 390, height: 844 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
    await shot(page, "37f-main-lane-held-narrow");
    await s.api("POST", "/v1/jobs/holder/cancel");
  } finally {
    await page.goto("about:blank");
    await s.stop();
  }
});

test("38 a job stopped by its time limit says why, and the time it ran", async ({ page }) => {
  test.setTimeout(180_000);
  const s = await Daemon.create();
  try {
    // the smallest limit (a minute) against a step that would run for minutes
    const sent = await s.submit({ id: "too-long", owner: "walk", server: "baseline", guards: { job_timeout_min: 1 }, steps: [{ tool: "fake", args: ["exp1", "--spans", "200", "--sleep", "1"] }] });
    expect(sent.id).toBe("too-long");
    await s.waitJobLong("too-long", 120_000, "failed");
    await page.goto(s.url + "/ui/#/job/too-long");
    await expect(page.locator(".ls-nav")).toContainText("Compute");
    const facts = page.locator("[data-card='job']");
    await expect(facts.locator(".ls-error")).toHaveText("timeout");
    await expect(facts.locator("[data-field='error-detail']")).toContainText("job time limit 1 min reached");
    await expect(facts.locator("[data-field='error-detail']")).toContainText("not counting");
    await expect(facts.locator("[data-field='ran-seconds']")).toHaveText(/^\d+ s$|^\d+ min \d+ s$/);
    await shot(page, "38a-timeout-detail");
    await page.setViewportSize({ width: 390, height: 844 });
    await expect(facts.locator("[data-field='error-detail']")).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
    await shot(page, "38b-timeout-detail-narrow");
    // the history row of the same job: the detail is the tooltip of the error cell and a muted second line
    await page.goto(s.url + "/ui/#/machines");
    const histRow = page.locator("[data-card='finished'] tr[data-job='too-long']");
    await expect(histRow.locator("[data-label='Error']")).toHaveAttribute("title", /job time limit 1 min reached/);
    await expect(histRow.locator("[data-field='history-error-detail']")).toContainText("job time limit 1 min reached");
    await expect(histRow.locator("[data-label='Error']")).toContainText("timeout");
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
    await shot(page, "38c-history-error-detail-narrow");
  } finally {
    await page.goto("about:blank");
    await s.stop();
  }
});

test("39 GPU clocks the machine cannot set are badged as fixed", async ({ page }) => {
  const s = await Daemon.create({ gpu: true, fixed: ["sclk", "mclk"] });
  try {
    await s.waitQueue("fixed clocks reported", (q) => (q.gpu_clocks?.fixed ?? []).join() === "sclk,mclk");
    await page.goto(s.url + "/ui/#/machines");
    const row = page.locator("[data-card='gpu-clocks']");
    await expect(row).toBeVisible();
    for (const c of ["sclk", "mclk"]) {
      const dom = row.locator(`[data-domain='${c}']`);
      await expect(dom.locator("[data-field='gpu-fixed']")).toHaveText("fixed");
      await expect(dom.locator("[data-field='gpu-fixed']")).toHaveAttribute("title", "this machine's driver does not allow setting this clock");
      await expect(dom.locator(`[data-field='gpu-${c}']`)).toContainText("MHz"); // the value is still shown
    }
    for (const c of ["fclk", "socclk"]) await expect(row.locator(`[data-domain='${c}'] [data-field='gpu-fixed']`)).toHaveCount(0);
    // the job's clock table marks them too, and the job pins only the others
    await s.submit({ id: "pin-free", owner: "walk", server: "baseline", steps: [{ tool: "fake", args: ["exp1", "--spans", "2", "--sleep", "0.2"], gpu_clocks: { fclk: 1000 } }] });
    await s.waitJob("pin-free", "done");
    await page.goto(s.url + "/ui/#/job/pin-free");
    const panel = page.locator("[data-card='gpu-clocks']");
    await expect(panel).toBeVisible();
    await expect(panel.locator("th [data-field='gpu-fixed']")).toHaveCount(2);
    await expect(panel.locator("th", { hasText: "fclk" }).locator("[data-field='gpu-fixed']")).toHaveCount(0);
    // a narrow window has no table header: the cell says it
    await page.setViewportSize({ width: 390, height: 844 });
    await expect(panel.locator("td[data-field='gpu-sclk'] [data-field='gpu-fixed']")).toBeVisible();
    await expect(panel.locator("td[data-field='gpu-fclk'] [data-field='gpu-fixed']")).toHaveCount(0);
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
    // a job asking to pin a fixed clock is refused: it is never offered
    const refused = await s.submit({ id: "pin-fixed", owner: "walk", server: "baseline", steps: [{ tool: "fake", args: ["exp1", "--spans", "1"], gpu_clocks: { sclk: 1500 } }] });
    expect(JSON.stringify(refused)).toContain("sclk");
    await expect(page.locator("[data-job='pin-fixed']")).toHaveCount(0);
  } finally {
    await page.goto("about:blank");
    await s.stop();
  }
});

test("40 a reservation of the main lane: the form, the banner, the waiting note, the grace countdown and the cancel", async ({ page }) => {
  const s = await Daemon.create();
  try {
    const hold = join(s.dir, "hold");
    writeFileSync(hold, "");
    await page.goto(s.url + "/ui/#/machines");
    await expect(page.locator(".ls-nav")).toContainText("Compute");
    await expect(page.locator("[data-card='reservation']")).toHaveCount(0);
    // the form sits beside Pause; nothing is sent until Reserve is pressed
    await button(page, "reserve").click();
    const form = page.locator("[data-card='reserve-form']");
    await expect(form).toBeVisible();
    // the note spans the form's width
    const formBox = (await form.boundingBox())!;
    const noteBox = (await form.locator("void-input[data-field='reserve-note']").boundingBox())!;
    expect(noteBox.width).toBeGreaterThan(formBox.width * 0.95);
    await form.locator("void-input[data-field='reserve-owner'] input").fill("alice");
    await form.locator("void-number-input[data-field='reserve-minutes'] input").fill("30");
    await form.locator("void-number-input[data-field='reserve-minutes'] input").press("Tab");
    await form.locator("void-number-input[data-field='reserve-grace'] input").fill("1");
    await form.locator("void-number-input[data-field='reserve-grace'] input").press("Tab");
    await form.locator("void-input[data-field='reserve-note'] input").fill("smoke test, then the comparisons");
    await form.locator("void-switch[data-field='reserve-hold']").click();
    await shot(page, "40a-reserve-form");
    await expect(page.locator("[data-card='reservation']")).toHaveCount(0);
    await button(form, "reserve-submit").click();
    const banner = page.locator("[data-card='reservation']");
    await expect(banner).toBeVisible();
    await expect(banner.locator("[data-field='reserve-owner-name']")).toContainText("alice");
    await expect(banner.locator("[data-field='reserve-left']")).toContainText(/until \d\d:\d\d · (29|30) min left/);
    await expect(banner.locator("[data-field='reserve-background']")).toHaveText("holds background");
    await expect(banner.locator("[data-field='reserve-note-text']")).toHaveText("smoke test, then the comparisons");
    await expect(banner.locator("[data-field='reserve-grace-state']")).toContainText("Waiting for the first job of alice");
    await expect(page.locator("[data-card='reserve-form']")).toHaveCount(0);
    await expect(button(page, "reserve")).toHaveCount(0); // one at a time
    expect((await s.api("GET", "/v1/queue/reservation")).reservation.owner).toBe("alice");

    // alice's job runs; bob's job waits and says why
    await s.submit({ id: "alice-run", owner: "alice", server: "baseline", steps: [{ tool: "fake", args: ["exp1", "--spans", "2", "--sleep", "0.1", "--hold", hold] }] });
    await s.submit({ id: "bob-wait", owner: "bob", server: "baseline", steps: [{ tool: "fake", args: ["exp1", "--spans", "1"] }] });
    await s.waitQueue("alice's job runs", (q) => q.current_job === "alice-run");
    await expect(pendingRow(page, "bob-wait").locator("[data-field='reserved-wait']")).toHaveText("waiting: reserved for alice");
    await expect(banner.locator("[data-field='reserve-grace-state']")).toContainText("A job of alice is in the lane");
    await shot(page, "40b-reservation-running");
    await page.setViewportSize({ width: 390, height: 844 });
    await expect(banner).toBeVisible();
    await expect(pendingRow(page, "bob-wait").locator("[data-field='reserved-wait']")).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
    await shot(page, "40c-reservation-narrow");
    await page.setViewportSize({ width: 1360, height: 900 });

    // the grace countdown: alice's job is done and she has no other
    unlinkSync(hold);
    await s.waitJob("alice-run", "done");
    await expect(banner.locator("[data-field='reserve-grace-left']")).toHaveText(/^0?\d:\d\d$|^\d+:\d\d$/);
    await expect(banner.locator("[data-field='reserve-grace-state']")).toContainText("Grace period:");
    // nothing runs and bob's job waits: the page says why
    await expect(card(page, "Running now")).toContainText(/main lane reserved for alice until \d\d:\d\d/);
    await expect(card(page, "Running now")).not.toContainText("The next pending job starts by itself");
    await shot(page, "40d-reservation-grace");

    // cancel with a confirmation: "Keep it" changes nothing, the other button ends it and bob's job runs
    await button(banner, "cancel-reservation").click();
    const dialog = page.locator("void-dialog[open]");
    await expect(dialog).toContainText("alice");
    await button(dialog, "keep-reservation").click();
    await expect(page.locator("void-dialog[open]")).toHaveCount(0);
    await expect(banner).toBeVisible();
    await button(banner, "cancel-reservation").click();
    await button(page.locator("void-dialog[open]"), "confirm-cancel-reservation").click();
    await expect(page.locator("[data-card='reservation']")).toHaveCount(0);
    await expect(button(page, "reserve")).toBeVisible();
    await s.waitJob("bob-wait", "done");
    expect((await s.api("GET", "/v1/queue/reservation")).reservation).toBeNull();
    // a refusal comes back as a note: no owner
    expectProblems(/response 422: POST \/v1\/queue\/reservation/, /status of 422/);
    await button(page, "reserve").click();
    await button(page.locator("[data-card='reserve-form']"), "reserve-submit").click();
    await expect(page.locator("void-toast").first()).toContainText("owner is required");
  } finally {
    await page.goto("about:blank");
    await s.stop();
  }
});

test("41 the Disk tab: the volumes with a low one, the models, the partials, Rescan, and the queue page's disk line", async ({ page }) => {
  const s = await Daemon.create({ disk: true });
  try {
    await page.goto(s.url + "/ui/#/machines");
    await expect(page.locator(".ls-nav")).toContainText("Compute");
    // the compact line on the queue page: each volume's free space, the low one flagged in words too
    const line = page.locator("[data-card='disk-line']");
    await expect(line).toBeVisible();
    await expect(line).toHaveAttribute("data-low", "true");
    await expect(line.locator("[data-volume='root']")).toHaveAttribute("data-status", "low");
    await expect(line.locator("[data-volume='root'] [data-field='disk-free']")).toHaveText("44 GiB free");
    await expect(line.locator("[data-volume='root'] [data-field='disk-low']")).toHaveText("low · minimum 60 GiB");
    await expect(line.locator("[data-volume='cold']")).toHaveAttribute("data-status", "ok");
    await expect(line.locator("[data-volume='cold'] [data-field='disk-free']")).toHaveText("2.1 TiB free");
    await expect(line.locator("[data-volume='cold'] [data-field='disk-low']")).toHaveCount(0);
    await shot(page, "41a-queue-disk-line");
    await page.setViewportSize({ width: 390, height: 844 });
    await expect(line).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
    await shot(page, "41b-queue-disk-line-narrow");
    await page.setViewportSize({ width: 1360, height: 900 });

    // it links to the tab, which has its own place in the top bar
    await line.click();
    await expect(page).toHaveURL(/#\/disk$/);
    await expect(page.locator(".ls-nav [data-action='disk']")).toHaveAttribute("aria-current", "page");
    const rootCard = page.locator("[data-card='disk-volume'][data-volume='root']");
    const coldCard = page.locator("[data-card='disk-volume'][data-volume='cold']");
    await expect(rootCard).toHaveAttribute("data-status", "low");
    await expect(rootCard.locator("[data-field='volume-status']")).toHaveText("low");
    await expect(rootCard.locator("[data-field='volume-free']")).toHaveText("44 GiB");
    await expect(rootCard.locator("[data-field='volume-min']")).toContainText("minimum free 60 GiB");
    await expect(rootCard.locator("[data-field='volume-short']")).toHaveText("16 GiB below it");
    await expect(rootCard.locator(".ls-usage-min")).toHaveCount(1);
    await expect(coldCard).toHaveAttribute("data-status", "ok");
    await expect(coldCard.locator("[data-field='volume-short']")).toHaveCount(0);
    // the bar: used is almost all of the root; the minimum is marked just before the end
    const bar = (await rootCard.locator(".ls-usage").boundingBox())!;
    const fill = (await rootCard.locator(".ls-usage-fill").boundingBox())!;
    const mark = (await rootCard.locator(".ls-usage-min").boundingBox())!;
    expect(fill.width / bar.width).toBeGreaterThan(0.95);
    expect(mark.x - bar.x).toBeLessThan(fill.width);
    expect(await page.evaluate(() => getComputedStyle(document.querySelector("[data-volume='root'] .ls-usage-fill")!).backgroundColor)).not.toBe(
      await page.evaluate(() => getComputedStyle(document.querySelector("[data-volume='cold'] .ls-usage-fill")!).backgroundColor),
    );

    // the models: largest first; a row opens to its variants
    const models = page.locator("[data-card='disk-root'] [data-root='models']");
    const names = await models.locator("tbody tr[data-model]").evaluateAll((rows) => rows.map((r) => r.getAttribute("data-model")));
    expect(names).toEqual(["DeepSeek-V4.1-Flash", "Llama-4.1-Scout-17B-16E-Instruct-Original-Release", "Qwen3.5-27B-Instruct", "Mistral-Small-3.3-24B-Instruct-2506", "gemma-4-12b-it-qat", "bge-m3"]);
    await expect(models.locator("tr[data-model='DeepSeek-V4.1-Flash'] [data-field='model-size']")).toHaveText("400 GiB");
    await expect(models.locator("tr[data-model='bge-m3'] [data-field='model-size']")).toHaveText("4.3 GiB");
    await expect(models.locator("tr[data-variant]")).toHaveCount(0);
    await models.locator("tr[data-model='Qwen3.5-27B-Instruct'] [data-action='show-variants']").click();
    await expect(models.locator("tr[data-variant]")).toHaveCount(4);
    await expect(models.locator("tr[data-variant='BF16-safetensors'] [data-field='variant-size']")).toHaveText("54 GiB");
    await models.locator("tr[data-model='Qwen3.5-27B-Instruct'] [data-action='show-variants']").click();
    await expect(models.locator("tr[data-variant]")).toHaveCount(0);
    // sizes line up on the right edge
    const rights = await models.locator("td[data-field='model-size']").evaluateAll((cells) => cells.map((c) => Math.round(c.getBoundingClientRect().right)));
    expect(new Set(rights).size).toBe(1);

    // partials: none under the first root (no highlight), 256 GiB under the second (highlighted, opens to the list)
    const clean = page.locator("[data-card='disk-partials'][data-root='models']");
    await expect(clean).toHaveAttribute("data-heavy", "false");
    await expect(clean.locator("[data-field='partials-count']")).toHaveText("0 files");
    await expect(clean.locator("[data-action='show-partials']")).toHaveCount(0);
    const heavy = page.locator("[data-card='disk-partials'][data-root='cold-models']");
    await expect(heavy).toHaveAttribute("data-heavy", "true");
    await expect(heavy.locator("[data-field='partials-count']")).toHaveText("8 files");
    await expect(heavy.locator("[data-field='partials-bytes']")).toHaveText("256 GiB");
    await expect(heavy.locator("[data-field='partials-cache']")).toHaveText("257 GiB");
    await expect(heavy.locator("[data-field='partials-warning']")).toContainText("Nothing on this page deletes them");
    await expect(heavy.locator("[data-field='partials-list']")).toHaveCount(0);
    await heavy.locator("[data-action='show-partials']").click();
    await expect(heavy.locator("tr[data-partial]")).toHaveCount(8);
    await expect(heavy.locator("tr[data-partial]").first()).toContainText("Qwen3-235B-A22B-Instruct-2507/.cache/huggingface/download/Q4_K_M/");
    await expect(heavy.locator("tr[data-partial]").first()).toContainText("49.6 GiB");
    // the tab deletes nothing: there is no such action anywhere on it
    await expect(page.locator("[data-action*='delete'], [data-action*='remove'], [data-action*='clean']")).toHaveCount(0);
    await expect(page.locator("[data-field='scan-time']")).toContainText(/last scan .* · took \d+ s/);
    await shot(page, "41c-disk-tab");
    await page.setViewportSize({ width: 390, height: 844 });
    await shot(page, "41d-disk-tab-narrow");
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
    await page.setViewportSize({ width: 1360, height: 900 });

    // Rescan: the button waits while the scan runs, and the scan is counted on the machine
    const scans = () => readFileSync(join(s.dir, "machine", "scans"), "utf8").split("\n").filter(Boolean).length;
    await expect.poll(scans).toBe(1); // the first scan, at the daemon's start
    writeFileSync(join(s.dir, "machine", "hold.scan"), "");
    await button(page, "rescan").click();
    await expect(button(page, "rescan")).toHaveText("Scanning…");
    await expect(button(page, "rescan")).toHaveAttribute("disabled", "");
    await expect(page.locator("[data-field='scan-time']")).toHaveText("scanning…");
    await expect.poll(scans).toBe(2);
    unlinkSync(join(s.dir, "machine", "hold.scan"));
    await expect(button(page, "rescan")).toHaveText("Rescan");
    await expect(button(page, "rescan")).not.toHaveAttribute("disabled", "");
    await expect(page.locator("[data-field='scan-time']")).toContainText("last scan just now");
    expect(scans()).toBe(2);
    // a scan that fails says so and keeps the numbers
    writeFileSync(join(s.dir, "machine", "disk_scan.json"), "not json");
    await button(page, "rescan").click();
    await expect(page.locator("[data-field='scan-error']")).toContainText("The last scan failed");
    await expect(models.locator("tr[data-model]")).toHaveCount(6);
    // the free space follows the machine: root recovers, the warning goes
    s.setDiskFree(200, 2150);
    await expect(rootCard).toHaveAttribute("data-status", "ok");
    await expect(rootCard.locator("[data-field='volume-short']")).toHaveCount(0);
    await page.goto(s.url + "/ui/#/machines");
    await expect(page.locator("[data-card='disk-line']")).toHaveAttribute("data-low", "false");
    await expect(page.locator("[data-card='disk-line'] [data-field='disk-low']")).toHaveCount(0);
    s.setDiskFree(30, 2150);
    await expect(page.locator("[data-card='disk-line']")).toHaveAttribute("data-low", "true");

    // no contrast or naming problems, in both themes, wide and narrow
    await page.goto(s.url + "/ui/#/disk");
    await heavy.locator("[data-action='show-partials']").click();
    const found: string[] = [];
    for (const [w, h] of [[1360, 900], [420, 900]]) {
      await page.setViewportSize({ width: w, height: h });
      for (const theme of ["light", "dark"]) {
        await page.evaluate((t) => document.documentElement.setAttribute("data-theme", t), theme);
        await page.waitForTimeout(400);
        for (const v of (await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa"]).analyze()).violations)
          for (const n of v.nodes) found.push(`disk tab ${w}, ${theme}: ${v.id} ${n.target.join(" ")}`);
      }
    }
    expect(found).toEqual([]);
  } finally {
    await page.goto("about:blank");
    await s.stop();
  }
});

test("42 without disk settings the tab says so and the queue page has no disk line", async ({ page }) => {
  await page.goto(d.url + "/ui/#/machines");
  await expect(page.locator(".ls-nav")).toContainText("Compute");
  await expect(page.locator("[data-card='disk-line']")).toHaveCount(0);
  await page.locator(".ls-nav [data-action='disk']").click();
  await expect(page.locator("main")).toContainText("No disk is watched.");
  await expect(button(page, "rescan")).toHaveCount(0);
  await expect(page.locator("[data-card='disk-volume']")).toHaveCount(0);
});

test("43 a volume that is not mounted: muted on the page, no free space, its root not shown, and back when mounted", async ({ page }) => {
  const s = await Daemon.create({ disk: true });
  try {
    s.setDiskFree(200, 2150, false); // the removable disk is out; root has room
    await page.goto(s.url + "/ui/#/disk");
    const coldCard = page.locator("[data-card='disk-volume'][data-volume='cold']");
    await expect(coldCard).toHaveAttribute("data-status", "not_mounted");
    await expect(coldCard.locator("[data-field='volume-status']")).toHaveText("not mounted");
    await expect(coldCard.locator("[data-field='volume-unmounted']")).toContainText("Not mounted");
    await expect(coldCard.locator("[data-field='volume-free']")).toHaveCount(0);
    await expect(coldCard.locator(".ls-usage")).toHaveCount(0);
    await expect(coldCard.locator("[data-field='volume-short']")).toHaveCount(0);
    // not the warning colour: the root card is not low either, and the cold card has no warning style
    await expect(page.locator("[data-card='disk-volume'][data-volume='root']")).toHaveAttribute("data-status", "ok");
    const root = page.locator("[data-card='disk-root'] [data-field='root-unmounted']");
    await expect(root).toHaveText("not mounted (volume cold)");
    await expect(page.locator("[data-card='disk-partials'][data-root='cold-models']")).toHaveCount(0);
    await expect(page.locator("[data-root='cold-models'] tr[data-model]")).toHaveCount(0);
    await expect(root).toHaveClass(/ls-muted/);
    await expect(root).not.toHaveClass(/ls-low/);
    await expect(coldCard.locator("[data-field='volume-status']")).toHaveAttribute("data-state", "unknown"); // not the failed (warning) state
    // the queue page's line: "cold: not mounted", muted, and not counted as low
    await page.goto(s.url + "/ui/#/machines");
    const line = page.locator("[data-card='disk-line']");
    await expect(line).toHaveAttribute("data-low", "false");
    await expect(line.locator("[data-volume='cold']")).toHaveAttribute("data-status", "not_mounted");
    await expect(line.locator("[data-volume='cold']")).toHaveText("cold: not mounted");
    await expect(line.locator("[data-volume='cold'] [data-field='disk-low']")).toHaveCount(0);
    // mounted again: the next poll shows the numbers and its root
    s.setDiskFree(200, 2150, true);
    await expect(line.locator("[data-volume='cold'] [data-field='disk-free']")).toHaveText("2.1 TiB free");
    await page.goto(s.url + "/ui/#/disk");
    await expect(page.locator("[data-card='disk-volume'][data-volume='cold'] [data-field='volume-free']")).toHaveText("2.1 TiB");
    await expect(page.locator("[data-card='disk-partials'][data-root='cold-models']")).toHaveCount(1, { timeout: 30000 });
    // no contrast or naming problems with the muted state, in both themes
    s.setDiskFree(200, 2150, false);
    await expect(page.locator("[data-card='disk-volume'][data-volume='cold']")).toHaveAttribute("data-status", "not_mounted");
    const found: string[] = [];
    for (const [w, h] of [[1360, 900], [420, 900]]) {
      await page.setViewportSize({ width: w, height: h });
      for (const theme of ["light", "dark"]) {
        await page.evaluate((t) => document.documentElement.setAttribute("data-theme", t), theme);
        await page.waitForTimeout(400);
        for (const v of (await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa"]).analyze()).violations)
          for (const n of v.nodes) found.push(`not mounted ${w}, ${theme}: ${v.id} ${n.target.join(" ")}`);
      }
    }
    expect(found).toEqual([]);
  } finally {
    await page.goto("about:blank");
    await s.stop();
  }
});

test("44 a job on the llama-server engine: the submit help, the queue card with its health, the job view, and the end of the job", async ({ page }) => {
  // the help and the example are offered only where the daemon is configured for the engine
  await open(page, "#/submit");
  await expect(page.locator("[data-field='engine-help']")).toHaveCount(0);
  const s = await Daemon.create({ engine: true });
  try {
    await page.goto(s.url + "/ui/#/submit");
    await expect(page.locator("[data-field='engine-help']")).toHaveCount(2); // one for each configured engine
    await expect(page.locator("[data-field='engine-help'][data-engine='llama-server']")).toContainText("llama-server");
    await page.locator("[data-action='engine-example'][data-engine='llama-server']").click();
    await expect(page.locator("void-textarea textarea")).toHaveValue(/"engine": "llama-server"/);
    await expect(page.locator("void-textarea textarea")).toHaveValue(/"image_tag": "TAG"/);

    const hold = join(s.dir, "hold");
    writeFileSync(hold, "");
    await s.submit({ id: "eng1", owner: "walk", priority: 5, server: ENGINE_SERVER, steps: [{ tool: "fake", args: ["exp1", "--spans", "3", "--sleep", "0.2", "--progress", "yes", "--hold", hold] }] });
    await s.submit({ id: "eng2", owner: "walk", priority: 1, server: ENGINE_SERVER, steps: [{ tool: "fake", args: ["exp1", "--spans", "2"] }] });
    await s.waitQueue("the engine runs for eng1 and answers", (q) => q.current_job === "eng1" && q.engine?.healthy === true);

    // the queue page: Gufo is stopped, the engine runs for the job, with its tag and a health dot
    await page.goto(s.url + "/ui/#/machines");
    const server = page.locator("[data-card='server']");
    await expect(server).toContainText("Gufo stopped");
    const engine = server.locator("[data-field='engine']");
    await expect(engine).toContainText("llama-server running for job eng1");
    await expect(engine).toContainText("12d47ba-r2");
    await expect(engine).toHaveAttribute("data-health", "ok");
    await expect(engine.locator("[data-field='engine-health']")).toHaveAttribute("data-state", "ok");
    await expect(server.locator("[data-field='installed']")).toHaveText("Stopped");
    await expect(engine.locator("a")).toHaveAttribute("href", "#/job/eng1");
    // the pending row shows the engine and its flags, the model paths relative
    const row = pendingRow(page, "eng2");
    await expect(row).toContainText("llama-server 12d47ba-r2");
    await expect(row).toContainText("--model example-model-mini/Example-Model-Mini-Q4_K_M.gguf");
    await expect(row).not.toContainText("/path/to");
    await shot(page, "44a-engine-queue");

    // the job view while it runs: Engine, not Gufo, and the flags as the Gufo edits are shown
    await page.goto(s.url + "/ui/#/job/eng1");
    const facts = page.locator("[data-card='job-server']");
    await expect(facts.locator("dt").first()).toHaveText("Engine");
    await expect(facts.locator("[data-field='server-config']")).toContainText("llama-server 12d47ba-r2");
    await expect(facts.locator("[data-field='server-config']")).toContainText("memory 100 GiB");
    await expect(facts.locator("[data-field='server-config']")).toContainText("-md example-model-mini/draft-Q8_0.gguf");
    await expect(facts.locator("[data-field='server-config']")).not.toContainText("/path/to");
    await expect(facts.locator("[data-field='restarted']")).toHaveText("no: Gufo was stopped for this job, and llama-server ran in its place");
    await expect(facts.locator("[data-field='engine-image']")).toHaveText(ENGINE_IMAGE);
    await expect(page.locator("[data-card='document']")).toContainText("Engine and document");
    await expect(page.locator("[data-field='engine-command']")).toContainText("llama-server --host 0.0.0.0 --port 8080 --no-webui");
    await expect(page.locator("[data-field='engine-command']")).not.toContainText("/path/to");
    await shot(page, "44b-engine-job");

    // contrast and names, wide and narrow, both themes: the queue card with the engine and the job view
    const found: string[] = [];
    for (const hash of ["#/machines", "#/job/eng1"]) {
      await page.goto(s.url + "/ui/" + hash);
      await expect(page.locator(".ls-nav")).toContainText("Compute");
      for (const [w, h] of [[1360, 900], [420, 900]]) {
        await page.setViewportSize({ width: w, height: h });
        for (const theme of ["light", "dark"]) {
          await page.evaluate((t) => document.documentElement.setAttribute("data-theme", t), theme);
          await page.waitForTimeout(400);
          for (const v of (await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa"]).analyze()).violations)
            for (const n of v.nodes) found.push(`engine ${hash || "queue"} ${w}, ${theme}: ${v.id} ${n.target.join(" ")}`);
        }
      }
    }
    expect(found).toEqual([]);
    await page.setViewportSize({ width: 1360, height: 900 });

    // the end: the engine is gone from the card, the baseline is back, the finished row shows the engine
    unlinkSync(hold);
    await s.waitJob("eng1", "done");
    await s.waitJob("eng2", "done");
    await s.waitQueue("the baseline is back", (q) => q.current_job === undefined && q.installed === "baseline" && !q.server_stopped && !q.engine);
    await page.goto(s.url + "/ui/#/machines");
    await expect(page.locator("[data-field='engine']")).toHaveCount(0);
    await expect(page.locator("[data-card='server'] [data-field='installed']")).toHaveText("Baseline");
    // the finished job's view keeps the engine and its image
    await page.goto(s.url + "/ui/#/job/eng1");
    await expect(page.locator("[data-card='job-server'] [data-field='server-config']")).toContainText("llama-server 12d47ba-r2");
    await expect(page.locator("[data-card='job-server'] [data-field='engine-image']")).toHaveText(ENGINE_IMAGE);
  } finally {
    await page.goto("about:blank");
    await s.stop();
  }
});

test("45 a job on the env engine: its help and dry run, the queue card, the settings as NAME=value, the mounts, the served model, and the server wording", async ({ page }) => {
  expectProblems(/422/); // the forbidden variable is refused: that is the point
  const s = await Daemon.create({ engine: true });
  try {
    // the help and the example for each configured engine, built from what the daemon says of it
    await page.goto(s.url + "/ui/#/submit");
    const help = page.locator("[data-field='engine-help'][data-engine='env-engine']");
    await expect(help).toContainText("EXAMPLE_CTX");
    await expect(help).toContainText("models_dir");
    await expect(help).toContainText("never EXAMPLE_FETCH_URL, EXAMPLE_DOWNLOAD*");
    await expect(help).toContainText("/tokenizer");
    await page.locator("[data-action='engine-example'][data-engine='env-engine']").click();
    const box = page.locator("void-textarea textarea");
    await expect(box).toHaveValue(/"engine": "env-engine"/);
    await expect(box).toHaveValue(/"models_dir": "family\/variant"/);
    await expect(box).toHaveValue(/"EXAMPLE_CTX": "1024"/);
    await expect(box).not.toHaveValue(/"flags"/);

    // a dry run shows the settings and the read-only mounts, and a forbidden variable is refused
    await fillJob(page, { id: "env-dry", owner: "walk", server: ENV_ENGINE_SERVER, steps: [{ tool: "fake", args: ["exp1"] }] });
    await button(page, "Dry run").click();
    const dry = card(page, "Dry run");
    await expect(dry).toContainText("Gufo would be stopped for it and started again afterwards; env-engine would run in its place");
    await expect(dry.locator("[data-field='engine-command']")).toContainText("EXAMPLE_CTX=65536");
    await expect(dry.locator("[data-field='engine-command']")).toContainText("EXAMPLE_MODEL_FILE=/models/weights/model.bin");
    await expect(dry.locator("[data-mount='/models']")).toContainText("family/variant");
    await expect(dry.locator("[data-mount='/tokenizer']")).toContainText("family/variant/tokenizer");
    await expect(dry).not.toContainText("/path/to");
    await shot(page, "45a-env-dry-run");
    await fillJob(page, { id: "env-bad", owner: "walk", server: { ...ENV_ENGINE_SERVER, env: { EXAMPLE_FETCH_URL: "http://example.invalid" } }, steps: [{ tool: "fake", args: ["exp1"] }] });
    await button(page, "Validate").click();
    await expect(page.locator("void-alert")).toContainText("EXAMPLE_FETCH_URL is forbidden on this engine");
    await fillJob(page, { id: "env-bad", owner: "walk", server: { ...ENV_ENGINE_SERVER, models_dir: "family/missing" }, steps: [{ tool: "fake", args: ["exp1"] }] });
    await button(page, "Validate").click();
    await expect(page.locator("void-alert")).toContainText("family/missing is not a directory under the models root");

    // two jobs: the first runs on the engine, the second waits; the wording says server changes, not Gufo restarts
    const hold = join(s.dir, "hold");
    writeFileSync(hold, "");
    await s.submit({ id: "env1", owner: "walk", priority: 5, server: ENV_ENGINE_SERVER, steps: [{ tool: "fake", args: ["exp1", "--spans", "3", "--sleep", "0.2", "--progress", "yes", "--hold", hold] }] });
    await s.submit({ id: "env2", owner: "walk", priority: 1, server: { ...ENV_ENGINE_SERVER, env: { EXAMPLE_CTX: "4096" } }, steps: [{ tool: "fake", args: ["exp1", "--spans", "2"] }] });
    await s.waitQueue("the env engine runs and answers", (q) => q.current_job === "env1" && q.engine?.name === "env-engine" && q.engine?.healthy === true);
    await page.goto(s.url + "/ui/#/machines");
    const engine = page.locator("[data-card='server'] [data-field='engine']");
    await expect(engine).toContainText("env-engine running for job env1");
    await expect(engine).toContainText("v1");
    await expect(page.locator("[data-card='pending-count']")).toContainText("server change ahead");
    await expect(page.locator("[data-card='pending-count']")).not.toContainText("Gufo restart");
    await expect(pending(page).locator("header")).toContainText("server change");
    const row = pendingRow(page, "env2");
    await expect(row).toContainText("env-engine v1");
    await expect(row).toContainText("EXAMPLE_CTX=4096");
    await expect(row).toContainText("models_dir family/variant");
    await expect(row.locator("[data-label='Server configuration']")).toHaveCount(1); // the card layout's label, at every width
    await expect(row).not.toContainText("/path/to");
    await shot(page, "45b-env-queue");

    // the job view: Engine, the variables as NAME=value, the directory, the mounts (read-only) and the served model
    await page.goto(s.url + "/ui/#/job/env1");
    const facts = page.locator("[data-card='job-server']");
    await expect(facts.locator("dt").first()).toHaveText("Engine");
    const config = facts.locator("[data-field='server-config']");
    await expect(config).toContainText("env-engine v1");
    await expect(config).toContainText("memory 64 GiB");
    await expect(config).toContainText("models_dir family/variant");
    await expect(config).toContainText("EXAMPLE_CTX=65536");
    await expect(config).toContainText("EXAMPLE_MODEL_FILE=weights/model.bin");
    await expect(config).not.toContainText("/path/to");
    const mounts = facts.locator("[data-field='engine-mounts']");
    await expect(mounts.locator("[data-mount='/models']")).toContainText("family/variant");
    await expect(mounts.locator("[data-mount='/tokenizer']")).toContainText("family/variant/tokenizer");
    await expect(mounts.locator("[data-mount]")).toHaveCount(2);
    await expect(mounts).toContainText("read-only");
    await expect(facts.locator("[data-field='served-models']")).toHaveText("example-model");
    await expect(facts.locator("[data-field='engine-image']")).toHaveText(ENV_ENGINE_IMAGE);
    await expect(page.locator("[data-field='engine-command']")).toContainText("EXAMPLE_MODEL_FILE=/models/weights/model.bin");
    await expect(page.locator("[data-field='engine-command']")).not.toContainText("/path/to");
    await expect(page.locator("[data-card='document']")).toContainText("Engine and document");
    await expect(page.locator("[data-card='document'] void-tabs-content[value='unit']")).toHaveCount(0);
    await shot(page, "45c-env-job");

    // contrast and names, both themes, wide and narrow
    const found: string[] = [];
    for (const hash of ["#/submit", "#/machines", "#/job/env1"]) {
      await page.goto(s.url + "/ui/" + hash);
      await expect(page.locator(".ls-nav")).toContainText("Compute");
      for (const [w, h] of [[1360, 900], [420, 900]]) {
        await page.setViewportSize({ width: w, height: h });
        for (const theme of ["light", "dark"]) {
          await page.evaluate((t) => document.documentElement.setAttribute("data-theme", t), theme);
          await page.waitForTimeout(400);
          for (const v of (await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa"]).analyze()).violations)
            for (const n of v.nodes) found.push(`env engine ${hash || "queue"} ${w}, ${theme}: ${v.id} ${n.target.join(" ")}`);
        }
      }
    }
    expect(found).toEqual([]);
    await page.setViewportSize({ width: 1360, height: 900 });

    // the end: the engine is gone, the baseline is back, and the finished job still shows the served model
    unlinkSync(hold);
    await s.waitJob("env1", "done");
    await s.waitJob("env2", "done");
    await s.waitQueue("the baseline is back", (q) => q.current_job === undefined && q.installed === "baseline" && !q.server_stopped && !q.engine);
    await page.goto(s.url + "/ui/#/job/env1");
    await expect(page.locator("[data-card='job-server'] [data-field='served-models']")).toHaveText("example-model");
  } finally {
    await page.goto("about:blank");
    await s.stop();
  }
});

test("46 the example for an env engine validates as given: no placeholder value, the daemon accepts it", async ({ page }) => {
  const s = await Daemon.create({ engine: true });
  try {
    await page.goto(s.url + "/ui/#/submit");
    await page.locator("[data-action='engine-example'][data-engine='env-engine']").click();
    const box = page.locator("void-textarea textarea");
    await expect(box).toHaveValue(/"engine": "env-engine"/);
    await expect(box).not.toHaveValue(/VALUE/);
    await button(page, "Validate").click();
    await expect(page.locator("void-alert[color='success']")).toContainText("The job is valid. Nothing was queued.");
  } finally {
    await page.goto("about:blank");
    await s.stop();
  }
});

test("46 an engine's container that outlives its unit: the job says how it stopped, the halt names the container, clearing it removes it first, and the queue lists the removal", async ({ page }) => {
  const s = await Daemon.create({ engine: true });
  try {
    const machine = join(s.dir, "machine");
    const doc = (id: string) => ({ id, owner: "walk", priority: 5, server: ENV_ENGINE_SERVER, steps: [{ tool: "fake", args: ["exp1", "--spans", "2", "--sleep", "0.2"] }] });
    const switches = ["container_survives_unit", "container_survives_stop", "container_survives_all"];

    // the container outlives the unit: the queue stops it by name and the record says so
    writeFileSync(join(machine, switches[0]), "");
    await s.submit(doc("leak1"));
    await s.waitJob("leak1", "done");
    await s.waitQueue("the baseline is back", (q) => q.current_job === undefined && q.installed === "baseline" && !q.server_stopped && !q.engine);
    await page.goto(s.url + "/ui/#/job/leak1");
    const stop = page.locator("[data-card='job-server'] [data-field='engine-stop']");
    await expect(stop).toHaveAttribute("data-how", "stopped");
    await expect(stop).toContainText("the container outlived its unit and was stopped by name");
    await expect(stop).toContainText("nexus-engine-leak1");
    await shot(page, "46a-stopped-by-name");

    // nothing removes it: the queue halts, names the container, and does not start Gufo
    for (const sw of switches.slice(1)) writeFileSync(join(machine, sw), "");
    await s.submit(doc("leak2"));
    await s.waitQueue("the halt", (q) => q.halted === "engine_stop_failed");
    await page.goto(s.url + "/ui/#/machines");
    const halt = page.locator("[data-card='halt']");
    await expect(halt).toContainText("engine_stop_failed");
    await expect(page.locator("[data-field='halt-detail']")).toContainText("container nexus-engine-leak2 could not be removed");
    await expect(page.locator("[data-field='halt-help']")).toContainText("Gufo was not started");
    await shot(page, "46b-halt");
    await page.goto(s.url + "/ui/#/job/leak2");
    await expect(page.locator("[data-field='engine-stop']")).toHaveAttribute("data-how", "failed");
    await expect(page.locator("[data-field='engine-stop']")).toContainText("the queue halted and Gufo was not started");
    await shot(page, "46c-failed-job");

    // contrast and names on the halt and the job, both themes, wide and narrow
    const found: string[] = [];
    for (const hash of ["#/machines", "#/job/leak2"]) {
      await page.goto(s.url + "/ui/" + hash);
      await expect(page.locator(".ls-nav")).toContainText("Compute");
      for (const [w, h] of [[1360, 900], [420, 900]]) {
        await page.setViewportSize({ width: w, height: h });
        for (const theme of ["light", "dark"]) {
          await page.evaluate((t) => document.documentElement.setAttribute("data-theme", t), theme);
          await page.waitForTimeout(400);
          for (const v of (await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa"]).analyze()).violations)
            for (const n of v.nodes) found.push(`engine stop ${hash || "queue"} ${w}, ${theme}: ${v.id} ${n.target.join(" ")}`);
        }
      }
    }
    expect(found).toEqual([]);
    await page.setViewportSize({ width: 1360, height: 900 });

    // the operator clears the cause and the halt: the container goes first, the queue lists it
    for (const sw of switches) unlinkSync(join(machine, sw));
    await page.goto(s.url + "/ui/#/machines");
    await button(page, "Clear the halt").click();
    await expect(page.locator("void-toast-container")).toContainText("containers are stopped and removed first");
    await s.waitQueue("the baseline is back", (q) => q.current_job === undefined && q.installed === "baseline" && !q.server_stopped && !q.engine && !q.halted);
    const sweeps = page.locator("[data-field='engine-sweeps']");
    await expect(sweeps).toContainText("Removed container nexus-engine-leak2");
    await expect(sweeps).toContainText("no job owned it");
    await shot(page, "46d-removal-listed");
  } finally {
    await page.goto("about:blank");
    await s.stop();
  }
});

test("47 a tool that requires a resource: the job waits while it is woken, the panel shows it, a yield resumes by itself, and a resource that does not come up fails the job", async ({ page }) => {
  test.setTimeout(240_000);
  const s = await Daemon.create({ resources: true });
  try {
    const doc = (id: string, ...args: string[]) => ({ id, owner: "walk", priority: 5, server: "baseline", steps: [{ tool: "needy", args: ["exp1", "--spans", "2", "--sleep", "0.1", ...args] }] });
    const panel = () => page.locator("[data-card='resources']");
    const harness = () => page.locator("[data-card='resource'][data-resource='harness']");

    // the panel is there as soon as a resource is configured, before any job needs it
    await page.goto(s.url + "/ui/#/machines");
    await expect(page.locator(".ls-nav")).toContainText("Compute");
    await expect(harness().locator("[data-field='resource-state']")).toHaveText("unknown");
    await expect(harness().locator("[data-field='resource-keepalive']")).toContainText("idle: no job needs it");
    await expect(harness().locator("[data-field='resource-tools']")).toHaveText("needy");

    // the submit page says which tools need which resource
    await page.goto(s.url + "/ui/#/submit");
    await expect(page.locator("[data-field='resource-help'] [data-tool='needy']")).toContainText("requires harness");

    // a job whose resource is down waits before its first step: the wake is run once
    s.setResource("down");
    await s.submit(doc("w1"));
    await page.goto(s.url + "/ui/#/machines");
    await expect(harness().locator("[data-field='resource-state']")).toHaveText("waking", { timeout: 20_000 });
    await expect(page.locator("[data-field='job-words'] [data-field='waiting-for']")).toContainText("waiting for harness");
    await expect(harness().locator("[data-field='resource-waiting'] li")).toHaveCount(1);
    await expect(harness().locator("[data-field='resource-waiting'] li")).toContainText("w1");
    await expect(harness().locator("[data-field='resource-keepalive']")).toContainText("running: a job needs it");
    await expect(harness().locator("[data-field='resource-wake']")).toContainText("ok");
    await shot(page, "47a-waiting-queue");
    await page.goto(s.url + "/ui/#/job/w1");
    await expect(page.locator("[data-field='waiting-note']")).toContainText("waiting for harness");
    await expect(page.locator("[data-field='waiting-note']")).toContainText("not running time");
    await shot(page, "47b-waiting-job");

    // the host comes up: the job runs and its record keeps the wait
    s.setResource("up");
    const w1 = await s.waitJobLong("w1", 60_000, "done", "failed");
    expect(w1.state).toBe("done");
    await expect(page.locator("[data-field='resource-waits']")).toContainText("harness ready after", { timeout: 20_000 });
    await expect(page.locator("[data-field='resource-waits']")).toContainText("1 wake");
    await expect(page.locator("[data-field='waiting-note']")).toHaveCount(0);
    await shot(page, "47c-waited-job");
    await page.goto(s.url + "/ui/#/machines");
    await expect(harness().locator("[data-field='resource-state']")).toHaveText("ready");
    await expect(harness().locator("[data-field='resource-waiting']")).toHaveCount(0);
    await expect(harness().locator("[data-field='resource-keepalive']")).toContainText("idle: no job needs it");
    await shot(page, "47d-ready-panel");

    // a yield: the host goes away during the step (status 69); the job is parked as waiting for it,
    // the baseline is back, and when the host is up again the job goes on by itself
    const ready = s.resourceFile("ready");
    await s.submit(doc("y1", "--needs", ready, "--lose", ready, "--exit-first", "69"));
    await s.waitJob("y1", "paused");
    s.setResource("down");
    await page.goto(s.url + "/ui/#/machines");
    const row = page.locator("[data-card='paused-jobs'] tr[data-job='y1']");
    await expect(row.locator("[data-field='waiting-for']")).toContainText("waiting for harness");
    await expect(row.locator("[data-field='yielded']")).toContainText("Compute wakes harness and puts the job back in line by itself");
    await expect(row.locator("[data-action='resume-job']")).toHaveCount(1);
    await expect(harness().locator("[data-field='resource-waiting'] li[data-why='yielded']")).toContainText("y1");
    await shot(page, "47e-yielded-waiting");
    await page.goto(s.url + "/ui/#/job/y1");
    await expect(page.locator("[data-field='yielded-note']")).toContainText("because harness went away");
    await shot(page, "47f-yielded-job");
    s.setResource("up");
    const y1 = await s.waitJobLong("y1", 60_000, "done", "failed");
    expect(y1.state).toBe("done");
    expect(y1.run.yields).toBe(1);
    expect(y1.run.resource_waits.map((w: any) => w.why)).toContain("yield");
    await page.goto(s.url + "/ui/#/job/y1");
    await expect(page.locator("[data-field='resource-waits']")).toContainText("after a yield");
    await shot(page, "47g-resumed-job");

    // a host that does not come up: after the wait the job fails with resource_unavailable and the queue goes on
    s.setResource("never");
    await s.submit(doc("f1"));
    await s.submit(jobDoc("after-f1", "baseline", 0, "--spans", "1"));
    const f1 = await s.waitJobLong("f1", 120_000, "failed", "done");
    expect(f1.state).toBe("failed");
    expect(f1.error).toBe("resource_unavailable");
    expect(f1.run.error_detail).toContain("harness");
    expect(f1.run.error_detail).toContain("was not ready after waiting");
    s.setResource("up");
    await s.waitJob("after-f1", "done");
    expect((await s.api("GET", "/v1/queue")).halted).toBeUndefined();
    await page.goto(s.url + "/ui/#/job/f1");
    await expect(page.locator("[data-field='error-detail']")).toContainText("harness");
    await expect(page.locator("[data-field='resource-waits']")).toContainText("not ready after");
    await shot(page, "47h-unavailable-job");
    await page.goto(s.url + "/ui/#/machines");
    await expect(page.locator("[data-card='resources']")).toBeVisible();
    await expect(page.locator("tr[data-job='f1'] [data-field='history-error-detail']")).toContainText("harness");
    await shot(page, "47i-unavailable-queue");

    // contrast and names, both themes, wide and narrow
    const found: string[] = [];
    for (const hash of ["#/machines", "#/job/y1", "#/job/f1", "#/submit"]) {
      await page.goto(s.url + "/ui/" + hash);
      await expect(page.locator(".ls-nav")).toContainText("Compute");
      for (const [w, h] of [[1360, 900], [420, 900]]) {
        await page.setViewportSize({ width: w, height: h });
        for (const theme of ["light", "dark"]) {
          await page.evaluate((t) => document.documentElement.setAttribute("data-theme", t), theme);
          await page.waitForTimeout(400);
          for (const v of (await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa"]).analyze()).violations)
            for (const n of v.nodes) found.push(`resources ${hash || "queue"} ${w}, ${theme}: ${v.id} ${n.target.join(" ")}`);
        }
      }
    }
    expect(found).toEqual([]);
  } finally {
    await page.goto("about:blank");
    await s.stop();
  }
});

test("48 usage: the report from the ledger, and the kind of a job", async ({ page }) => {
  await d.submit({ id: "u1", owner: "kaz", server: "baseline", kind: "verify", steps: [{ tool: "fake", args: ["exp1", "--spans", "2", "--sleep", "0.3"] }] });
  await d.submit({ id: "u2", owner: "kaz", server: "baseline", steps: [{ tool: "fake", args: ["exp1", "--spans", "1"] }] });
  await d.waitJob("u1", "done");
  await d.waitJob("u2", "done");

  // the kind is shown with the job in the history and in its own view
  await open(page);
  await expect(finishedRow(page, "u1").locator("[data-field='job-kind']")).toHaveText("verify");
  await expect(finishedRow(page, "u2").locator("[data-field='job-kind']")).toHaveCount(0);
  await open(page, "#/job/u1");
  await expect(page.locator("[data-field='job-kind-fact']")).toContainText("verify");

  // the submit page edits the document's kind
  await open(page, "#/submit");
  await fillJob(page, { owner: "kaz", server: "baseline", steps: [{ tool: "fake", args: ["exp1"] }] });
  await expect(page.locator("[data-field='kind-select'] option")).toContainText(["none: each tool's own kind", "other", "verify"]);
  await page.locator("[data-field='kind-select']").selectOption("verify");
  await expect(page.locator("void-textarea textarea")).toHaveValue(/"kind": "verify"/);
  await page.locator("[data-field='kind-select']").selectOption("");
  await expect(page.locator("void-textarea textarea")).not.toHaveValue(/"kind"/);
  await page.locator("void-textarea textarea").fill("not json");
  await expect(page.locator("[data-field='kind-select']")).toBeDisabled();
  await shot(page, "48a-submit-kind");

  // the Usage tab: today's row, the tiles, the owner and kind tables
  await open(page);
  await page.locator("[data-action='usage']").click();
  await expect(page.locator("[data-action='usage']")).toHaveAttribute("aria-current", "page");
  await expect(page.locator("[data-card='usage-tiles']")).toBeVisible();
  await expect(page.locator("[data-field='total-utilization']")).toContainText("%");
  await expect(page.locator("[data-card='usage-main'] tbody tr")).toHaveCount(7);
  const today = page.locator("[data-card='usage-main'] tbody tr").last();
  await expect(today.locator("[data-field='day-busy']")).not.toHaveText(/^0\.00/);
  await expect(page.locator("[data-card='usage-kinds'] tr[data-name='verify']")).toBeVisible();
  await expect(page.locator("[data-card='usage-owners'] tr[data-name='kaz']")).toBeVisible();
  await expect(page.locator("[data-field='usage-energy-note']")).toContainText("background slots share");
  await expect(page.locator("[data-card='usage-main'] th", { hasText: "kWh" })).toHaveCount(0); // no probe configured
  await shot(page, "48b-usage-week");

  // the idle list hides stretches under a minute by default; the filter changes that
  await expect(page.locator("[data-field='idle-min']")).toHaveValue("60");
  await page.locator("[data-field='idle-min']").selectOption("0");
  await expect(page.locator("[data-field='idle-hidden']")).toHaveCount(0);
  await page.locator("[data-field='idle-min']").selectOption("3600");
  await expect(page.locator("[data-card='usage-idle']")).toBeVisible();

  // the range
  await page.locator("[data-action='usage-30']").click();
  await expect(page.locator("[data-card='usage-main'] tbody tr")).toHaveCount(30);
  await page.locator("[data-action='usage-7']").click();
  await expect(page.locator("[data-card='usage-main'] tbody tr")).toHaveCount(7);

  // the CSV links give the report and the intervals
  const csv = await page.request.get(d.url + (await page.locator("[data-action='usage-csv']").getAttribute("href")));
  expect(csv.headers()["content-type"]).toContain("text/csv");
  expect(await csv.text()).toContain("table,start,end,machine,lane");
  const ivs = await page.request.get(d.url + (await page.locator("[data-action='usage-intervals-csv']").getAttribute("href")));
  expect(await ivs.text()).toContain("class,kind,job_id");

  // contrast and names
  const found: string[] = [];
  for (const [w, h] of [[1360, 900], [420, 900]]) {
    await page.setViewportSize({ width: w, height: h });
    for (const theme of ["light", "dark"]) {
      await page.evaluate((t) => document.documentElement.setAttribute("data-theme", t), theme);
      await page.waitForTimeout(400);
      for (const v of (await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa"]).analyze()).violations)
        for (const n of v.nodes) found.push(`usage ${w}, ${theme}: ${v.id} ${n.target.join(" ")}`);
    }
  }
  expect(found).toEqual([]);
});

// The Output panel of the job view reads a job's logs and files, and exists only while the
// daemon serves outputs: the shared daemon does not, a second one does.
test("49 job output: step log, follow, files, engine log", async ({ page }) => {
  test.setTimeout(240_000);
  // off: no word about it on the page
  await d.submit(jobDoc("off1", "baseline", 0, "--spans", "2"));
  await d.waitJob("off1", "done");
  await open(page, "#/job/off1");
  await expect(card(page, "Steps")).toContainText("01-fake-exp1");
  await expect(page.locator("[data-card='outputs']")).toHaveCount(0);
  await expect(page.locator("body")).not.toContainText("Step log");

  const o = await Daemon.create({ outputs: true, engine: true });
  try {
    const go = async (hash: string) => {
      await page.goto(o.url + "/ui/" + hash);
      await expect(page.locator(".ls-nav")).toContainText("Compute");
    };
    const outputs = page.locator("[data-card='outputs']");
    const tab = (name: string) => outputs.locator(`void-tabs-trigger[value='${name}']`);

    await o.submit(jobDoc("out1", "baseline", 0, "--spans", "2"));
    await o.waitJob("out1", "done");
    writeFileSync(join(o.dir, "results", "out1", "blob.bin"), Buffer.from([97, 0, 98]));
    writeFileSync(join(o.dir, "results", "secret.txt"), "TOPSECRET");
    symlinkSync(join(o.dir, "results", "secret.txt"), join(o.dir, "results", "out1", "escape.txt"));

    // the step log of a finished job, from the end
    await go("#/job/out1");
    await expect(outputs).toBeVisible();
    await expect(outputs.locator("[data-field='step-log']")).toContainText("PRIVATE tool output stays in the step log");
    await expect(outputs.locator("[data-field='log-step']")).toHaveValue("01-fake-exp1");
    await expect(outputs.locator("[data-field='log-note']")).toContainText("log");
    // the results table still holds numbers only, and the log is in its own panel
    await expect(card(page, "Results")).not.toContainText("PRIVATE");
    await shot(page, "49a-job-output-log");

    // files: the directory, a step directory, a text file, a file that is not text, a link
    await tab("files").click();
    const list = outputs.locator("[data-field='files-list']");
    await expect(list.locator("tr[data-entry='01-fake-exp1.log']")).toBeVisible();
    await expect(list.locator("tr[data-entry='01-fake-exp1'] button")).toBeVisible();
    await expect(list.locator("tr[data-entry='escape.txt']")).toHaveAttribute("data-kind", "link");
    await expect(list.locator("tr[data-entry='escape.txt'] button")).toHaveCount(0);
    await list.locator("tr[data-entry='01-fake-exp1'] button").click();
    await expect(outputs.locator("[data-field='files-path']")).toContainText("01-fake-exp1");
    await list.locator("tr[data-entry='invocations'] button").click();
    await expect(outputs.locator("[data-field='file-view']")).not.toBeEmpty();
    await expect(outputs.locator("[data-field='file-view-path']")).toHaveText("01-fake-exp1/invocations");
    await shot(page, "49b-job-output-file");
    await outputs.locator("[data-action='files-root']").click();
    expectProblems(/415/);
    await list.locator("tr[data-entry='blob.bin'] button").click();
    await expect(outputs.locator("[data-field='file-binary']")).toContainText("not text");
    await expect(outputs.locator("[data-action='file-raw']")).toHaveAttribute("href", /raw=1/);
    const raw = await page.request.get(o.url + (await outputs.locator("[data-action='file-raw']").getAttribute("href"))!);
    expect((await raw.body()).length).toBe(3);
    await shot(page, "49c-job-output-binary");
    await outputs.locator("[data-action='file-close']").click();
    await expect(outputs.locator("[data-field='file-view-card']")).toHaveCount(0);

    // follow: a running step's log grows, and the follow ends with the step
    const hold = join(o.dir, "hold-out");
    writeFileSync(hold, "");
    await o.submit(jobDoc("out2", "baseline", 0, "--spans", "3", "--sleep", "0.2", "--hold", hold));
    await o.waitJob("out2", "running");
    const logFile = join(o.dir, "results", "out2", "01-fake-exp1.log");
    // wait for the log itself, not a fixed 5 s: on a slow machine the step may open it later
    await expect.poll(() => existsSync(logFile), { timeout: 30_000 }).toBe(true);
    await go("#/job/out2");
    await expect(outputs.locator("[data-field='step-log']")).toBeVisible();
    await outputs.locator("[data-action='log-follow']").click();
    await expect(outputs.locator("[data-field='step-log']")).toHaveAttribute("data-following", "true");
    appendFileSync(logFile, "grown line one\n");
    await expect(outputs.locator("[data-field='step-log']")).toContainText("grown line one");
    appendFileSync(logFile, "grown line two\n");
    await expect(outputs.locator("[data-field='step-log']")).toContainText("grown line two");
    await shot(page, "49d-job-output-following");
    unlinkSync(hold);
    await o.waitJob("out2", "done");
    await expect(outputs.locator("[data-action='log-follow']")).toBeVisible(); // the stream ended with the step
    await expect(outputs.locator("[data-field='log-note']")).toContainText("follow ended");
    await expect(outputs.locator("[data-field='step-log']")).toHaveAttribute("data-following", "false");

    // the engine's journal, while the engine runs for a job
    writeFileSync(join(o.dir, "machine", "engine_log"), "engine: loading\nengine: ready\n");
    const hold2 = join(o.dir, "hold-eng");
    writeFileSync(hold2, "");
    await o.submit({ id: "out3", owner: "walk", priority: 5, server: ENGINE_SERVER, steps: [{ tool: "fake", args: ["exp1", "--spans", "3", "--sleep", "0.2", "--hold", hold2] }] });
    // the step has started too: the page asks for its log, which a slow machine may not have yet
    await o.waitQueue("the engine runs for out3 and its step started", (q) => q.engine?.job === "out3" && q.engine?.healthy === true && q.current_job === "out3" && !!q.current_step);
    await go("#/job/out3");
    await tab("engine").click();
    await expect(outputs.locator("[data-field='engine-log']")).toContainText("engine: ready");
    await shot(page, "49e-job-output-engine");
    // leave the job before its engine is stopped: a page that shows the job while the engine goes
    // asks for the journal of an engine that is just ending, and is rightly told it is not running
    await go("#/job/out1");
    await expect(tab("files")).toBeVisible();
    unlinkSync(hold2);
    await o.waitJob("out3", "done");
    const gone = await o.waitQueue("the engine is gone", (q) => !q.engine);
    expect(gone.engine).toBeUndefined();
    await go("#/job/out3");
    await expect(tab("engine")).toHaveCount(0); // its engine no longer runs

    // names and contrast
    await go("#/job/out1");
    await tab("files").click();
    await expect(outputs.locator("[data-field='files-list']")).toBeVisible();
    const found: string[] = [];
    for (const [w, h] of [[1360, 900], [420, 900]]) {
      await page.setViewportSize({ width: w, height: h });
      for (const theme of ["light", "dark"]) {
        await page.evaluate((t) => document.documentElement.setAttribute("data-theme", t), theme);
        await page.waitForTimeout(400);
        for (const v of (await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa"]).analyze()).violations)
          for (const n of v.nodes) found.push(`output ${w}, ${theme}: ${v.id} ${n.target.join(" ")}`);
      }
    }
    expect(found).toEqual([]);
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
  } finally {
    await page.goto("about:blank"); // the page must not poll a daemon that is going away
    await o.stop();
  }
});

test("50 engine states: made, verified, picked on the submit page with overrides, kept in the job, and removed", async ({ page }) => {
  expectProblems(/422/); // a refused state and a refused override are the point
  const s = await Daemon.create({ engine: true });
  const goto = async (hash: string) => {
    await page.goto(s.url + "/ui/" + hash);
    await expect(page.locator(".ls-nav")).toContainText("Compute");
  };
  try {
    // the States page says what an engine state is, and that none runs while the queue is idle
    await goto("#/states");
    const panel = page.locator("[data-card='engine-states']");
    await expect(panel.locator("[data-field='engine-states-note']")).toContainText("Engine states are for jobs");
    await expect(panel.locator("[data-field='engine-states-note']")).toContainText("never runs an engine state while the queue is idle");
    await expect(panel).toContainText("No engine states.");
    await shot(page, "50a-engine-states-none");

    // made in the page: a bad document is refused with the rule, a good one is stored and checked
    const form = page.locator("[data-card='engine-state-form']");
    await button(panel, "new-engine-state").click();
    await expect(form.locator("void-textarea[data-field='server'] textarea")).toHaveValue(/"engine": "env-engine"/);
    await form.locator("void-input[data-field='name'] input").fill("env-fast");
    await form.locator("void-input[data-field='description'] input").fill("fast mode, 64k");
    await form.locator("void-textarea[data-field='server'] textarea").fill(JSON.stringify({ ...ENV_ENGINE_SERVER, env: { ...ENV_ENGINE_SERVER.env, EXAMPLE_CTX: "1" } }));
    await button(form, "save-engine-state").click();
    await expect(page.locator("void-toast-container")).toContainText("EXAMPLE_CTX");
    // the note lies over the open dialog and can be pressed there
    const note = page.locator("void-toast").first();
    const onTop = () =>
      note.evaluate((el) => {
        const r = el.getBoundingClientRect();
        return document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2)?.closest("void-toast") === el;
      });
    await expect.poll(onTop).toBe(true);
    await note.locator("void-toast-close button").click({ timeout: 5_000 });
    await expect(page.locator("void-toast")).toHaveCount(0);
    await expect(form).toBeVisible();
    // a note that outlives the dialog goes back into the page's flow
    await form.locator("void-textarea[data-field='server'] textarea").fill("{");
    await button(form, "save-engine-state").click();
    await expect(note).toContainText("not JSON");
    await expect.poll(onTop).toBe(true);
    await form.locator("void-textarea[data-field='server'] textarea").fill(JSON.stringify(ENV_ENGINE_SERVER));
    await button(form, "save-engine-state").click();
    await expect(form).toHaveCount(0);
    await expect(note).toContainText("not JSON");
    expect(await page.locator("void-toast-container").evaluate((el) => !el.matches(":popover-open") && el.closest(".ls-main") !== null)).toBe(true);
    await noteCoversNothing(page);
    const row = (name: string) => panel.locator(`tr[data-engine-state="${name}"]`);
    await expect(row("env-fast")).toBeVisible();
    await expect(row("env-fast").locator("[data-field='check-mark']")).toHaveText("verified"); // the check ran in the background
    await expect(row("env-fast").locator("[data-field='engine-line']")).toContainText("env-engine v1");

    // the editor shows the settings without the daemon's own image_name, and saving them again is accepted
    await button(row("env-fast"), "edit-engine-state").click();
    await expect(form.locator("void-textarea[data-field='server'] textarea")).toHaveValue(/"engine": "env-engine"/);
    await expect(form.locator("void-textarea[data-field='server'] textarea")).not.toHaveValue(/image_name/);
    await button(form, "save-engine-state").click();
    await expect(form).toHaveCount(0);
    await expect(row("env-fast").locator("[data-field='check-mark']")).toHaveText("verified");

    // a state whose image is not on the machine shows a problem, with the reason, after Verify
    await s.api("PUT", "/v1/engine-states/llama-missing", { description: "an image that is not there", server: { ...ENGINE_SERVER, image_tag: "nope-1" } });
    await expect(row("llama-missing")).toBeVisible();
    // while the check is asked for, the mark reads "not verified"; the result clears it
    let release: () => void = () => undefined;
    const held = new Promise<void>((r) => (release = r));
    await page.route("**/v1/engine-states/llama-missing/verify", async (route) => {
      await held;
      await route.continue();
    });
    await button(row("llama-missing"), "verify-engine-state").click();
    await expect(row("llama-missing").locator("[data-field='check-mark']")).toHaveText("not verified");
    await expect(row("env-fast").locator("[data-field='check-mark']")).toHaveText("verified");
    release();
    await expect(row("llama-missing").locator("[data-field='check-mark']")).toHaveText("problem");
    await page.unroute("**/v1/engine-states/llama-missing/verify");
    await expect(row("llama-missing").locator("[data-field='check-mark']")).toHaveText("problem");
    await button(row("llama-missing"), "show-engine-state").click();
    await expect(panel.locator("[data-field='engine-state-problems']")).toContainText("is not on the test machine");
    await expect(panel.locator("[data-field='engine-state-hash']")).toHaveText(/^[0-9a-f]{12}$/);
    await s.api("PUT", "/v1/engine-states/llama-ok", { description: "flags engine", server: ENGINE_SERVER });
    await expect(row("llama-ok").locator("[data-field='check-mark']")).toHaveText("verified");
    await shot(page, "50b-engine-states-list");

    // the submit page: pick the state, see what the job gets, override one variable
    await goto("#/submit");
    const pick = page.locator("[data-field='engine-state-select']");
    await expect(pick).toBeVisible();
    await pick.selectOption("env-fast");
    const resolved = page.locator("[data-card='engine-state-resolved']");
    await expect(page.locator("void-textarea textarea")).toHaveValue(/"engine_state": "env-fast"/);
    await expect(resolved.locator("[data-field='resolved-settings']")).toContainText("EXAMPLE_CTX=65536");
    await expect(resolved.locator("[data-field='resolved-command']")).toContainText("localhost/example-engine:v1");
    await expect(resolved).not.toContainText("/path/to");
    await fillJob(page, { id: "es-job", owner: "walk", priority: 5, server: { engine_state: "env-fast", env: { EXAMPLE_CTX: "4096" }, memory_gib: 32 }, steps: [{ tool: "fake", args: ["exp1", "--spans", "2", "--sleep", "0.2"] }] });
    await expect(resolved.locator("[data-field='resolved-settings']")).toContainText("EXAMPLE_CTX=4096");
    await expect(resolved.locator("[data-field='resolved-settings']")).toContainText("EXAMPLE_MODE=fast");
    await expect(resolved.locator("[data-field='overridden']")).toHaveText("env, memory_gib");
    await shot(page, "50c-submit-engine-state");
    await fillJob(page, { id: "es-bad", owner: "walk", server: { engine_state: "env-fast", env: { EXAMPLE_FETCH_URL: "x" } }, steps: [{ tool: "fake", args: ["exp1"] }] });
    await expect(resolved.locator("[data-field='resolve-problems']")).toContainText("EXAMPLE_FETCH_URL is forbidden");
    await button(page, "Validate").click();
    await expect(page.locator("void-alert").last()).toContainText("EXAMPLE_FETCH_URL");
    await fillJob(page, { id: "es-job", owner: "walk", priority: 5, server: { engine_state: "env-fast", env: { EXAMPLE_CTX: "4096" }, memory_gib: 32 }, steps: [{ tool: "fake", args: ["exp1", "--spans", "2", "--sleep", "0.2"] }] });
    await expect(resolved.locator("[data-field='resolve-problems']")).toHaveCount(0);
    await button(page, "Submit").click();
    await expect(page).toHaveURL(/#\/job\/es-job/);

    // the job keeps the resolved settings, the state's name and version, and the overrides
    const done = await s.waitJob("es-job", "done");
    const ref = done.spec.engine_state;
    expect(ref.name).toBe("env-fast");
    expect(done.spec.server.env.EXAMPLE_CTX).toBe("4096");
    expect(done.spec.server.env.EXAMPLE_MODE).toBe("fast");
    const jobServer = page.locator("[data-card='job-server']");
    await expect(jobServer.locator("[data-field='engine-state']")).toContainText("env-fast");
    await expect(jobServer.locator("[data-field='engine-state-version']")).toHaveText(ref.hash.slice(0, 12));
    await expect(jobServer.locator("[data-field='engine-state-overrides']")).toContainText("EXAMPLE_CTX=4096");
    await expect(jobServer.locator("[data-field='server-config']")).toContainText("EXAMPLE_CTX=4096");
    await shot(page, "50d-job-engine-state");

    // a queued job: the state changes after it was queued, and the job says so and keeps its settings
    const hold = join(s.dir, "hold-es");
    writeFileSync(hold, "");
    await s.submit({ id: "es-run", owner: "walk", priority: 9, server: ENGINE_SERVER, steps: [{ tool: "fake", args: ["exp1", "--spans", "3", "--sleep", "0.2", "--hold", hold] }] });
    await s.waitQueue("the engine runs", (q) => q.current_job === "es-run");
    await s.submit({ id: "es-wait", owner: "walk", priority: 1, server: { engine_state: "env-fast" }, steps: [{ tool: "fake", args: ["exp1"] }] });
    await s.api("PUT", "/v1/engine-states/env-fast", { description: "fast mode, 4k", server: { ...ENV_ENGINE_SERVER, env: { ...ENV_ENGINE_SERVER.env, EXAMPLE_CTX: "4096" } } });
    await goto("#/job/es-wait");
    await expect(page.locator("[data-field='engine-state-stale']")).toContainText("changed after this job was queued");
    expect((await s.api("GET", "/v1/jobs/es-wait")).spec.server.env.EXAMPLE_CTX).toBe("65536");
    await goto("#/states");
    await expect(row("env-fast").locator("td[data-label='Queued jobs']")).toHaveText("1");
    await expect(row("env-fast").locator("[data-field='check-mark']")).toHaveText(/verified|not verified/);

    // removal says what happens to the queued job
    const confirm = page.locator("[data-card='engine-state-confirm']");
    await button(row("env-fast"), "remove-engine-state").click();
    await expect(confirm.locator("[data-field='consequence']")).toContainText("1 queued job was made from it and keeps the settings it was given");
    await expect(confirm.locator("[data-field='consequence']")).toContainText("Nothing restarts");
    await shot(page, "50e-engine-state-remove");
    await button(confirm, "keep-it").click();
    await expect(row("env-fast")).toBeVisible();
    await button(row("env-fast"), "remove-engine-state").click();
    await button(confirm, "confirm").click();
    await expect(row("env-fast")).toHaveCount(0);
    await goto("#/job/es-wait");
    await expect(page.locator("[data-field='engine-state-stale']")).toContainText("was removed after this job was queued");
    unlinkSync(hold);
    await s.waitJob("es-wait", "done");
    await goto("#/machines");
    await expect(finishedRow(page, "es-job").locator("[data-field='history-engine-state']")).toHaveText("engine state env-fast");

    // a name that is gone is refused by the submit page's daemon, and both pages pass the accessibility rules
    expect((await s.api("POST", "/v1/jobs", { owner: "walk", server: { engine_state: "env-fast" }, steps: [{ tool: "fake", args: ["exp1"] }] })).detail).toBe("invalid job");
    const found: string[] = [];
    for (const hash of ["#/states", "#/submit"]) {
      await goto(hash);
      if (hash === "#/submit") await page.locator("[data-field='engine-state-select']").selectOption("llama-ok");
      for (const [w, h] of [[1360, 900], [420, 900]]) {
        await page.setViewportSize({ width: w, height: h });
        for (const theme of ["light", "dark"]) {
          await page.evaluate((t) => document.documentElement.setAttribute("data-theme", t), theme);
          await page.waitForTimeout(400);
          for (const v of (await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa"]).analyze()).violations)
            for (const n of v.nodes) found.push(`${hash} ${w}, ${theme}: ${v.id} ${n.target.join(" ")}`);
        }
        expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
      }
    }
    expect(found).toEqual([]);
  } finally {
    await page.goto("about:blank");
    await s.stop();
  }
});

test("51 two machines: the selector and the Machines screen, a peer's queue read through this daemon, read-only, and a peer that is down", async ({ page }) => {
  expectProblems(/403/, /502/); // a write refused by the read-only proxy and a peer that is down are the point
  const periph = await Daemon.create({ name: "periph-box", labels: { role: "peripheral", link: "usb4" } });
  const head = await Daemon.create({ name: "head-box", labels: { role: "head" }, peers: [{ name: "periph", url: periph.url }] });
  const alone = await Daemon.create({ name: "alone-box", labels: { role: "solo", rack: "a1" } });
  const writer = await Daemon.create({ name: "writer-box", peers: [{ name: "periph", url: periph.url }], peerWrite: true });
  const goto = async (url: string) => {
    await page.goto(url);
    await expect(page.locator(".ls-nav")).toContainText("Compute");
  };
  try {
    // a daemon with no peers shows no selector
    await goto(alone.url + "/ui/#/machines");
    await expect(page.locator("[data-field='machine-select']")).toHaveCount(0);
    await expect(page.locator("[data-field='machine-name']")).toHaveText("alone-box");
    await expect(page.locator("[data-field='machine-labels']")).toHaveText("rack=a1 role=solo");

    // the head's page offers both machines
    const hold = join(periph.dir, "hold");
    writeFileSync(hold, "");
    await periph.submit({ id: "far-run", owner: "walk", server: "baseline", steps: [{ tool: "fake", args: ["exp1", "--spans", "3", "--sleep", "0.2", "--hold", hold] }] });
    await periph.submit(jobDoc("far-next", "baseline", 0, "--spans", "1"));
    await periph.waitQueue("far-run running", (q) => q.current_job === "far-run");
    await goto(head.url + "/ui/#/machines");
    const select = page.locator("[data-field='machine-select']");
    await expect(select.locator("option")).toHaveText(["head-box", "periph"]);
    await expect(select).toHaveValue("");
    const cardOf = (name: string) => page.locator(`[data-card='machine'][data-machine='${name}']`);
    await expect(cardOf("head-box")).toContainText("shown now");
    await expect(cardOf("periph").locator("[data-field='machine-state']")).toContainText("running");
    await expect(cardOf("periph").locator("[data-field='machine-job']")).toContainText("far-run");
    await expect(cardOf("periph").locator("[data-field='machine-pending']")).toHaveText("1");
    await expect(cardOf("head-box").locator("[data-label]")).toHaveText(["role=head"]);
    await expect(cardOf("periph").locator("[data-label]")).toHaveText(["link=usb4", "role=peripheral"]);
    await shot(page, "51a-machines");

    // the peer's queue, read through the head: its job, its machine name, a read-only note
    await select.selectOption("periph");
    await expect(page).toHaveURL(/\?machine=periph/);
    await expect(page.locator("[data-card='viewing-peer']")).toContainText("Read-only view.");
    await expect(page.locator("[data-job-row='far-run']")).toBeVisible();
    await page.locator("[data-action='machines']").click();
    await expect(page.locator("[data-card='running']")).toContainText("far-run");
    await expect(page.locator("[data-card='pending']")).toContainText("far-next");
    await shot(page, "51b-peer-queue");
    // read-only: no control that changes the peer is on the page (each could only answer 403)
    const writes = () =>
      page.evaluate(() => {
        const sel = ["cancel", "cancel-background", "requeue", "clear-the-halt", "priority", "resume-job", "reserve", "new-job", "submit-a-job", "pause-job", "menu"].map((a) => `[data-action="${a}"]`);
        sel.push("void-switch", ".ls-grip", "tr[draggable='true']");
        return [...document.querySelectorAll(sel.join(","))].filter((e) => (e as HTMLElement).getClientRects().length > 0).map((e) => e.getAttribute("data-action") ?? e.tagName);
      });
    expect(await writes()).toEqual([]);
    await page.goto(head.url + "/ui/?machine=periph#/job/far-run");
    await expect(page.locator(".ls-pagehead h1")).toContainText("far-run");
    await expect(page.locator("[data-card='job']")).toContainText("walk");
    expect(await writes()).toEqual([]);
    await expect(page.locator("[data-action='back-to-the-queue']")).toBeVisible();
    await page.goto(head.url + "/ui/?machine=periph#/submit");
    await expect(page.locator("[data-field='submit-read-only']")).toContainText("read-only");
    await expect(page.locator("[data-action='submit']")).toHaveCount(0);
    await page.goto(head.url + "/ui/?machine=periph#/job/far-run");

    // a daemon that lets writes through shows the controls on the peer's page
    await page.goto(writer.url + "/ui/?machine=periph#/machines");
    await expect(page.locator("[data-card='viewing-peer']")).toContainText("Changes made here go to that machine");
    await expect(page.locator("[data-card='running'] [data-action='cancel']")).toBeVisible();
    await page.locator(".ls-nav [data-action='jobs']").click();
    await expect(page.locator("[data-action='submit-a-job']")).toBeVisible();
    await goto(head.url + "/ui/?machine=periph#/job/far-run");

    // a write is refused by the proxy, with its reason, and the peer's job is untouched
    const refused = await page.evaluate(async () => {
      const r = await fetch("/v1/peers/periph/v1/jobs/far-next/cancel", { method: "POST" });
      return { status: r.status, body: await r.text() };
    });
    expect(refused.status).toBe(403);
    expect(refused.body).toContain("read-only");
    expect((await periph.api("GET", "/v1/jobs/far-next")).state).toBe("pending");

    // back to the head's own queue
    await goto(head.url + "/ui/#/machines");
    await page.locator("[data-field='machine-select']").selectOption("periph");
    await page.locator("[data-field='machine-select']").selectOption("");
    await expect(page).not.toHaveURL(/machine=/);
    await expect(page.locator("[data-card='viewing-peer']")).toHaveCount(0);

    // the peer goes down: its card says so, and the selector still offers it
    unlinkSync(hold);
    await periph.waitJob("far-next", "done");
    await periph.stop();
    await goto(head.url + "/ui/#/machines");
    await expect(cardOf("periph").locator("[data-field='machine-state']")).toContainText("down");
    await expect(cardOf("periph").locator("[data-field='machine-down']")).toContainText("not reachable");
    await expect(cardOf("periph").locator("[data-action='show-machine']")).toBeDisabled();
    await shot(page, "51c-peer-down");

    // the pages pass the accessibility rules at two sizes in both themes
    const found: string[] = [];
    for (const hash of ["#/machines", "#/"]) {
      await goto(head.url + "/ui/" + hash);
      for (const [w, h] of [[1360, 900], [420, 900]]) {
        await page.setViewportSize({ width: w, height: h });
        for (const theme of ["light", "dark"]) {
          await page.evaluate((t) => document.documentElement.setAttribute("data-theme", t), theme);
          await page.waitForTimeout(400);
          for (const v of (await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa"]).analyze()).violations)
            for (const n of v.nodes) found.push(`${hash} ${w}, ${theme}: ${v.id} ${n.target.join(" ")}`);
        }
        const fits = await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1);
        if (!fits) found.push(`${hash} ${w}: the page scrolls sideways`);
      }
    }
    expect(found).toEqual([]);
  } finally {
    await page.goto("about:blank");
    await alone.stop();
    await writer.stop();
    await head.stop();
    await periph.stop().catch(() => undefined);
  }
});

test("52 a job on two machines: it waits for the peripheral's lane, the worker is up while it runs, the peripheral's queue shows the lease, and the job keeps the peripheral's account", async ({ page }) => {
  const periph = await Daemon.create({ name: "periph-box", rpcPeriph: true });
  const head = await Daemon.create({ name: "head-box", rpcHead: periph });
  const goto = async (url: string) => {
    await page.goto(url);
    await expect(page.locator(".ls-nav")).toContainText("Compute");
  };
  const found: string[] = [];
  const axe = async (label: string, url: string) => {
    await goto(url);
    for (const [w, h] of [[1360, 900], [420, 900]]) {
      await page.setViewportSize({ width: w, height: h });
      for (const theme of ["light", "dark"]) {
        await page.evaluate((t) => document.documentElement.setAttribute("data-theme", t), theme);
        await page.waitForTimeout(400);
        for (const v of (await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa"]).analyze()).violations)
          for (const n of v.nodes) found.push(`${label} ${w}, ${theme}: ${v.id} ${n.target.join(" ")}`);
      }
      if (!(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1))) found.push(`${label} ${w}: the page scrolls sideways`);
    }
    await page.setViewportSize({ width: 1360, height: 900 });
  };
  try {
    const hold = join(periph.dir, "hold");
    const holdHead = join(head.dir, "hold");
    writeFileSync(hold, "");
    writeFileSync(holdHead, "");
    // the peripheral is busy with a job of its own
    await periph.submit({ id: "far-busy", owner: "walk", server: "baseline", steps: [{ tool: "fake", args: ["exp1", "--spans", "3", "--sleep", "0.2", "--hold", hold] }] });
    await periph.waitQueue("far-busy running", (q) => q.current_job === "far-busy");
    const doc = { id: "split-job", owner: "walk", priority: 5, server: RPC_SERVER, steps: [{ tool: "fake", args: ["exp1", "--spans", "3", "--sleep", "0.2", "--hold", holdHead] }] };
    const dry = await head.api("POST", "/v1/jobs/render", doc);
    expect(JSON.stringify(dry)).toContain("<periph>");
    await head.submit(doc);

    // waiting: the job is pending, the head's lane is free, the page says whose lane it waits for
    await head.waitQueue("the lease is queued", (q) => (q.pending ?? q.counts?.pending ?? 0) >= 0 && q.current_job === undefined);
    for (let i = 0; i < 100; i++) {
      const j = await head.api("GET", "/v1/jobs/split-job");
      if (j.run?.worker?.state === "waiting" && j.run.worker.lease) break;
      await page.waitForTimeout(100);
    }
    await goto(head.url + "/ui/#/job/split-job");
    await expect(page.locator("[data-field='worker-waiting-note']")).toContainText("waiting for periph's lane");
    await expect(page.locator("[data-field='worker']")).toContainText("periph");
    await expect(page.locator("[data-field='worker-state']")).toHaveText("waiting");
    await shot(page, "52a-worker-waiting-job");
    await goto(head.url + "/ui/#/machines");
    await expect(pendingRow(page, "split-job").locator("[data-field='worker-wait']")).toContainText("waiting for periph's lane");
    await shot(page, "52b-worker-waiting-queue");
    // the peripheral's queue lists the lease as a pending row of its own
    await goto(periph.url + "/ui/#/machines");
    await expect(pendingRow(page, "split-job.w").locator("[data-field='lease']")).toContainText("lease for head-box/split-job");

    // the peripheral's job ends: the lease is taken at the boundary, the worker comes up, the job runs
    unlinkSync(hold);
    await periph.waitQueue("the lease holds the lane", (q) => q.lease?.up === true);
    await goto(periph.url + "/ui/#/machines");
    await expect(page.locator("[data-card='lease']")).toContainText("head-box/split-job");
    await expect(page.locator("[data-card='lease'] [data-field='lease-state']")).toContainText("worker up");
    await shot(page, "52c-lease-banner");
    await axe("peripheral queue with a lease", periph.url + "/ui/#/machines");
    await head.waitQueue("the job runs", (q) => q.current_job === "split-job");
    await goto(head.url + "/ui/#/machines");
    await expect(page.locator("[data-card='worker']")).toContainText("worker up on periph");
    await expect(page.locator("[data-card='worker'] [data-field='worker-link']")).toBeVisible();
    await shot(page, "52d-worker-running-queue");
    await goto(head.url + "/ui/#/job/split-job");
    await expect(page.locator("[data-field='worker-state']")).toHaveText("granted");
    await expect(page.locator("[data-field='worker-address']")).toHaveText(`127.0.0.1:${periph.mock}`);
    await expect(page.locator("[data-field='worker-holder']")).toContainText("head-box/split-job");
    await expect(page.locator("[data-field='worker-acquired']")).toContainText("acquired");
    await expect(page.locator("[data-field='worker-duration']")).toContainText("ttl");
    await expect(page.locator("[data-field='server-config']")).toContainText("worker");
    await expect(page.locator("[data-field='engine-command']")).toContainText("--rpc");
    await shot(page, "52e-worker-running-job");

    // the lease's own job page on the peripheral
    await goto(periph.url + "/ui/#/job/split-job.w");
    await expect(page.locator("[data-field='lease-note']")).toContainText("head-box/split-job");
    await shot(page, "52f-lease-job");

    // the job ends: the lease is released, and the job keeps the peripheral's account
    unlinkSync(holdHead);
    await head.waitJob("split-job", "done");
    await goto(head.url + "/ui/#/job/split-job");
    await expect(page.locator("[data-field='worker-state']")).toHaveText("released");
    await expect(page.locator("[data-field='worker-final']")).toContainText("held the peer's lane");
    await shot(page, "52g-worker-final");
    expect((await periph.waitJob("split-job.w", "done")).state).toBe("done");
    await axe("head job with its worker's account", head.url + "/ui/#/job/split-job");
    await axe("lease job", periph.url + "/ui/#/job/split-job.w");
    expect(found).toEqual([]);
  } finally {
    await page.goto("about:blank");
    await head.stop();
    await periph.stop();
  }
});

test("53 CEL gates: a job waits for its start_when without blocking the jobs behind it, and a step's gates show their results", async ({ page }) => {
  test.setTimeout(180_000);
  const s = await Daemon.create();
  try {
    const mem = join(s.dir, "machine", "mem_available_gib");
    writeFileSync(mem, "8");
    // the daemon reads the memory in the background: a probe job that starts only on the low reading says it has
    await s.submit({ id: "probe", owner: "kaz", server: "baseline", start_when: "machine.memory_available_gib < 10.0", steps: [{ tool: "fake", args: ["exp1", "--spans", "1"] }] });
    await s.waitJobLong("probe", 30_000, "done");
    const waits = { owner: "kaz", server: "baseline", start_when: "machine.memory_available_gib > 20.0" };
    await s.submit({ id: "needs-memory", ...waits, steps: [{ tool: "fake", args: ["exp1", "--spans", "1"] }] });
    // a later job without a gate is not held up by it
    await s.submit({
      id: "gated-steps", owner: "kaz", server: "baseline",
      steps: [
        { tool: "fake", args: ["exp1", "--spans", "2"], skip_when: "machine.name == 'nowhere'", pass_when: "result.spans == 2 && result.max.tokens >= 43.0" },
        { tool: "fake", args: ["exp1", "--spans", "1"], skip_when: "steps['01-fake-exp1'].exit_code == 0" },
        { tool: "fake", args: ["exp3", "--spans", "1"], pass_when: "result.max.tokens > 1000.0" },
      ],
    });
    const failed = await s.waitJob("gated-steps", "failed");
    expect(failed.error).toBe("step_failed");
    expect(failed.run.steps[2].error).toBe("pass_when_false");
    expect(failed.run.error_detail).toContain("result.max.tokens > 1000.0");
    expect(failed.run.steps.map((x: any) => x.outcome)).toEqual(["ok", "skipped", "failed"]);
    await expect.poll(async () => (await s.api("GET", "/v1/jobs/needs-memory")).start_wait?.since, { timeout: 30_000 }).toBeTruthy();
    expect((await s.api("GET", "/v1/jobs/needs-memory")).state).toBe("pending");

    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto(s.url + "/ui/#/job/needs-memory");
    await expect(page.locator("[data-field='start-wait-note']")).toContainText("its start_when is false");
    await expect(page.locator("[data-card='gates'] [data-gate='start_when']")).toContainText("machine.memory_available_gib > 20.0");
    await shot(page, "53a-start-when-waiting");

    await page.goto(s.url + "/ui/#/job/gated-steps");
    await expect(page.locator("[data-card='gates'] [data-gate='pass_when'][data-step='03-fake-exp3'] [data-field='gate-result']")).toContainText("false");
    await expect(page.locator("[data-card='gates'] [data-gate='skip_when'][data-step='02-fake-exp1'] [data-field='gate-result']")).toContainText("true");
    await expect(page.locator("[data-field='error-detail']")).toContainText("result.max.tokens > 1000.0");
    await shot(page, "53b-step-gates");

    // the submit form: the start_when field writes the job document
    await page.goto(s.url + "/ui/#/submit");
    await fillJob(page, { owner: "kaz", steps: [{ tool: "fake", args: ["exp1"] }] });
    await page.locator("[data-field='start-when-input']").fill("machine.queue == 'idle'");
    await page.locator("[data-field='start-when-input']").dispatchEvent("change");
    await expect(page.locator("void-textarea textarea")).toHaveValue(/start_when/);
    await page.locator("[data-action='validate']").click();
    await shot(page, "53c-submit-start-when");

    // the reading changes: the waiting job starts by itself
    writeFileSync(mem, "64");
    expect((await s.waitJobLong("needs-memory", 30_000, "done")).state).toBe("done");
  } finally {
    await page.goto("about:blank");
    await s.stop();
  }
});

test("54 start_after: a job waits for the jobs it names, the pending list and the job page say which, a failed dependency cancels it, and the submit form writes the list", async ({ page }) => {
  test.setTimeout(180_000);
  const s = await Daemon.create();
  try {
    const mem = join(s.dir, "machine", "mem_available_gib");
    writeFileSync(mem, "8");
    await s.submit({ id: "probe", owner: "kaz", server: "baseline", start_when: "machine.memory_available_gib < 10.0", steps: [{ tool: "fake", args: ["exp1", "--spans", "1"] }] });
    await s.waitJobLong("probe", 30_000, "done"); // the daemon has read the low memory
    // the dependency waits for a memory reading that is not there, so the jobs after it stay pending
    await s.submit({ id: "fetch", owner: "kaz", server: "baseline", start_when: "machine.memory_available_gib > 20.0", steps: [{ tool: "fake", args: ["exp1", "--spans", "1"] }] });
    await s.submit({ id: "bench", owner: "kaz", server: "baseline", start_after: ["fetch"], steps: [{ tool: "fake", args: ["exp1", "--spans", "1"] }] });
    await expect.poll(async () => (await s.api("GET", "/v1/jobs/bench")).dependency_wait, { timeout: 30_000 }).toBe("waiting for job fetch");

    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto(s.url + "/ui/#/machines");
    await expect(page.locator("[data-field='dependency-wait']")).toContainText("waiting for job fetch");
    await page.goto(s.url + "/ui/#/job/bench");
    await expect(page.locator("[data-field='dependency-wait-note']")).toContainText("waiting for job fetch");
    await expect(page.locator("[data-field='dependencies'] [data-dependency='fetch']")).toContainText("pending");
    await shot(page, "54a-start-after-waiting");

    // a failed job and the job that waited for it
    await s.submit({ id: "bad", owner: "kaz", server: "baseline", steps: [{ tool: "fake", args: ["exp1", "--exit", "3"] }] });
    await s.submit({ id: "after-bad", owner: "kaz", server: "baseline", start_after: ["bad"], steps: [{ tool: "fake", args: ["exp1", "--spans", "1"] }] });
    const cancelled = await s.waitJob("after-bad", "cancelled");
    expect(cancelled.error).toBe("dependency_failed");
    await page.goto(s.url + "/ui/#/job/after-bad");
    await expect(page.locator("[data-field='error-detail']")).toContainText("job bad ended failed");
    await expect(page.locator("[data-field='dependencies'] [data-dependency='bad']")).toContainText("failed");
    await shot(page, "54b-start-after-cancelled");

    // the submit form: the field writes the document
    await page.goto(s.url + "/ui/#/submit");
    await fillJob(page, { owner: "kaz", steps: [{ tool: "fake", args: ["exp1"] }] });
    await page.locator("[data-field='start-after-input']").fill("fetch, bench");
    await page.locator("[data-field='start-after-input']").dispatchEvent("change");
    await expect(page.locator("void-textarea textarea")).toHaveValue(/start_after/);
    await page.locator("[data-action='validate']").click();
    await shot(page, "54c-submit-start-after");

    // the reading changes: the chain runs in order
    writeFileSync(mem, "64");
    expect((await s.waitJobLong("bench", 30_000, "done")).state).toBe("done");
  } finally {
    await page.goto("about:blank");
    await s.stop();
  }
});

test("55 engine state rows are the same elements after the queue changes, so a click or a scroll on one is not lost to a reload", async ({ page }) => {
  const s = await Daemon.create({ engine: true });
  try {
    await s.api("PUT", "/v1/engine-states/llama-ok", { description: "flags engine", server: ENGINE_SERVER });
    await page.goto(s.url + "/ui/#/states");
    await expect(page.locator(".ls-nav")).toContainText("Compute");
    const row = page.locator("[data-card='engine-states'] tr[data-engine-state='llama-ok']");
    await expect(row).toBeVisible();
    await row.evaluate((el) => ((window as unknown as { __row: Element }).__row = el)); // this very element
    // the queue changes (a job runs and ends), and the page reloads the states each time
    await s.submit({ id: "tick", owner: "kaz", server: "baseline", steps: [{ tool: "fake", args: ["exp1", "--spans", "1"] }] });
    await s.waitJob("tick", "done");
    await expect(row.locator("[data-field='check-mark']")).not.toHaveText("");
    expect(await row.evaluate((el) => el === (window as unknown as { __row: Element }).__row && el.isConnected)).toBe(true);
  } finally {
    await page.goto("about:blank");
    await s.stop();
  }
});

// markElement remembers the element a locator found, and sameElement says whether it is still that
// element and still on the page: a list that reloads and replaces its rows fails it.
const markElement = (row: import("@playwright/test").Locator, key: string) => row.evaluate((el, k) => ((window as unknown as Record<string, Element>)[k] = el), key);
const sameElement = (row: import("@playwright/test").Locator, key: string) => row.evaluate((el, k) => el === (window as unknown as Record<string, Element>)[k] && el.isConnected, key);

test("56 baseline state rows are the same elements after the queue changes", async ({ page }) => {
  const s = await Daemon.create();
  try {
    await s.api("PUT", "/v1/states/walk-rows?by=walk", { description: "rows stay put", server: { flags: { "--sessions": "2" } } });
    await page.goto(s.url + "/ui/#/states");
    await expect(page.locator(".ls-nav")).toContainText("Compute");
    const row = page.locator("[data-card='states'] tr[data-state-name='walk-rows']");
    await expect(row).toBeVisible();
    await markElement(row, "__row");
    await s.submit({ id: "tick", owner: "kaz", server: "baseline", steps: [{ tool: "fake", args: ["exp1", "--spans", "1"] }] });
    await s.waitJob("tick", "done");
    await expect(row.locator("[data-action='show']")).toBeVisible();
    expect(await sameElement(row, "__row")).toBe(true);
  } finally {
    await page.goto("about:blank");
    await s.stop();
  }
});

test("57 disk rows are the same elements after the queue changes", async ({ page }) => {
  const s = await Daemon.create({ disk: true });
  try {
    await page.goto(s.url + "/ui/#/disk");
    await expect(page.locator(".ls-nav")).toContainText("Compute");
    const vol = page.locator("[data-card='disk-volume']").first();
    await expect(vol).toBeVisible();
    await markElement(vol, "__vol");
    await s.submit({ id: "tick", owner: "kaz", server: "baseline", steps: [{ tool: "fake", args: ["exp1", "--spans", "1"] }] });
    await s.waitJob("tick", "done");
    await expect(vol.locator("[data-field='volume-status']")).not.toHaveText("");
    expect(await sameElement(vol, "__vol")).toBe(true);
  } finally {
    await page.goto("about:blank");
    await s.stop();
  }
});

test("58 builds: the build lane, the memory claims, a quiet job's holds and a build's artifacts", async ({ page }) => {
  test.setTimeout(120_000);
  const s = await Daemon.create({ builds: true });
  try {
    await page.goto(s.url + "/ui/#/machines");
    await expect(page.locator(".ls-nav")).toContainText("Compute");
    const builds = page.locator("[data-card='builds']");
    await expect(builds.locator("[data-field='builds-running']")).toContainText("0 of 2");
    const memory = page.locator("[data-card='memory-claims']");
    // nothing runs: Gufo's baseline claim of 16 GiB of the 60 usable (64 less 4 reserved)
    await expect(memory.locator("[data-field='memory-claimed']")).toContainText("16 of 60 GiB");
    await expect(memory.locator("[data-field='memory-words']")).toHaveText("Gufo 16 · 0 builds 0 · free 44 · reserved 4 GiB");

    // a build that waits on the hold file in its compile step
    const hold = join(s.dir, "hold");
    writeFileSync(hold, "");
    await s.api("POST", "/v1/jobs", { id: "b1", owner: "walk", build: { profile: "app", repo: "demo", ref: "main", params: { package: "server" } } });
    const run = page.locator("[data-card='build-runs'] tr[data-job='b1']");
    await expect(run).toBeVisible({ timeout: 30_000 });
    await expect(run.locator("[data-field='lane']")).toHaveText("build");
    await expect(builds.locator("[data-field='builds-running']")).toContainText("1 of 2");
    await expect(memory.locator("[data-field='memory-words']")).toHaveText("Gufo 16 · 1 build 24 · free 20 · reserved 4 GiB");

    // a quiet job waits for the running build
    const quietHold = join(s.dir, "quiet-hold");
    writeFileSync(quietHold, "");
    await s.submit({ id: "q1", owner: "walk", quiet: true, server: "baseline", steps: [{ tool: "fake", args: ["exp1", "--spans", "1", "--hold", quietHold] }] });
    await expect(page.locator("[data-card='pending'] tr[data-job='q1'] [data-field='hold']")).toHaveText("waiting for quiet: 1 build running", { timeout: 15_000 });
    await shot(page, "58a-builds-quiet-waits");
    await noAxeViolations(page);

    // the build ends; the quiet job runs, and a new build is held for it
    unlinkSync(hold);
    await s.waitJob("b1", "done");
    await s.waitJob("q1", "running");
    await s.api("POST", "/v1/jobs", { id: "b2", owner: "walk", build: { profile: "app", repo: "demo", ref: "main" } });
    await expect(builds.locator("[data-field='builds-held']")).toHaveText("builds held: quiet job q1", { timeout: 15_000 });
    const waiting = page.locator("[data-card='pending'] tr[data-job='b2'][data-lane='build']");
    await expect(waiting.locator("[data-field='hold']")).toHaveText("waiting: builds held while quiet job q1 runs");
    await shot(page, "58b-builds-held");
    await noAxeViolations(page);
    unlinkSync(quietHold);
    await s.waitJob("q1", "done");
    await s.waitJob("b2", "done");

    // the build's view: profile, repository, commit, workspace and its artifact, downloadable
    await page.goto(s.url + "/ui/#/job/b1");
    const panel = page.locator("[data-card='build']");
    await expect(panel.locator("[data-field='build-profile']")).toHaveText("app");
    await expect(panel.locator("[data-field='build-repo']")).toHaveText("demo");
    await expect(panel.locator("[data-field='build-commit']")).toHaveText(/^[0-9a-f]{40}$/);
    await expect(panel.locator("[data-field='build-params']")).toContainText("package = server");
    const art = panel.locator("tr[data-artifact='target/release/server']");
    await expect(art).toContainText("2 KiB");
    const link = art.locator("[data-action='download-artifact']");
    await expect(link).toHaveAttribute("href", /\/v1\/jobs\/b1\/artifacts\/content\?name=target%2Frelease%2Fserver$/);
    const got = await page.request.get(s.url + "/v1/jobs/b1/artifacts/content?name=target%2Frelease%2Fserver");
    expect(got.status()).toBe(200);
    expect((await got.body()).length).toBe(2048);
    await shot(page, "58c-build-job");
    await noAxeViolations(page);

    // at 390 wide nothing is wider than the page
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto(s.url + "/ui/#/job/b1");
    await expect(panel.locator("tr[data-artifact='target/release/server']")).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
    await page.goto(s.url + "/ui/#/machines");
    await expect(memory).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
    await shot(page, "58d-builds-queue-390");
  } finally {
    await page.goto("about:blank");
    await s.stop();
  }
});

test("59 a machine without a model server: no server card, no Gufo restarts, a build runs, the submit page says why steps need a tool", async ({ page }) => {
  test.setTimeout(120_000);
  const s = await Daemon.create({ builds: true, noModel: true });
  try {
    await page.goto(s.url + "/ui/#/machines");
    await expect(page.locator(".ls-nav")).toContainText("Compute");
    const none = page.locator("[data-card='server'][data-none='true']");
    await expect(none.locator("[data-field='installed']")).toHaveText("None");
    await expect(none.locator("[data-field='no-model-server']")).toContainText("runs no model server");
    await expect(page.locator("[data-card='server']:not([data-none])")).toBeHidden();
    await expect(page.locator("[data-card='pending-count']")).not.toContainText("Gufo");
    await shot(page, "59-no-model-server");
    await noAxeViolations(page);
    await s.api("POST", "/v1/jobs", { id: "b1", owner: "walk", build: { profile: "app", repo: "demo", ref: "main", params: { package: "server" } } });
    await s.waitJob("b1", "done");
    await page.setViewportSize({ width: 390, height: 844 });
    await expect(none).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
    await page.goto(s.url + "/ui/#/submit");
    await expect(page.locator("[data-field='no-model-server']")).toContainText("a job with steps needs a tool");
  } finally {
    await page.goto("about:blank");
    await s.stop();
  }
});
