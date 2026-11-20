// A walk through the whole page in a real browser, one step after another, against a real
// daemon over the fake machine. Every step leaves a screenshot in e2e/screenshots/.
import { appendFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { expect, test, type Locator, type Page } from "@playwright/test";
import { Daemon, RAM16, RAM4, jobDoc } from "./daemon";

let d: Daemon;
const shots = process.env.NEXUS_SHOTS ?? "e2e/screenshots";

test.describe.configure({ mode: "serial" });
test.beforeAll(async () => {
  mkdirSync(shots, { recursive: true });
  d = await Daemon.create();
});
test.afterAll(async () => {
  await d?.stop();
});

// shot takes the picture from the top of the page, after colour transitions have ended.
async function shot(page: Page, name: string) {
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.waitForTimeout(500);
  await page.screenshot({ path: `${shots}/${name}.png`, fullPage: true });
}

async function open(page: Page, hash = "") {
  await page.goto(d.url + "/ui/" + hash);
  await expect(page.locator("void-nav-bar")).toContainText("Nexus");
}

// Selectors use attributes that are meant to stay: data-card, data-action, data-job and
// data-restart on the page's own markup, and the reflected attributes of the void-* elements.
const cards: Record<string, string> = {
  Queue: "queue", "Model server": "server", "Running now": "running", Pending: "pending", Finished: "finished",
  Job: "job", Server: "job-server", Steps: "steps", "Server log counts": "journal", Results: "results",
  "Document and server variant": "document", "Dry run": "dry-run",
};
const card = (page: Page, name: string) => page.locator(`void-card[data-card="${cards[name]}"]`);
const button = (scope: Page | Locator, name: string) => scope.locator(`void-button[data-action="${name.toLowerCase().replace(/[^a-z0-9]+/g, "-")}"]`);
const pending = (page: Page) => card(page, "Pending");
const pendingRow = (page: Page, id: string) => pending(page).locator(`tr[data-job="${id}"]`);
const finishedRow = (page: Page, id: string) => card(page, "Finished").locator(`tr[data-job="${id}"]`);
const queueBadge = (page: Page) => card(page, "Queue").locator("void-badge").first();

// order reads the pending table top to bottom; "R" stands for a server restart row.
async function order(page: Page): Promise<string> {
  return pending(page)
    .locator("tbody tr")
    .evaluateAll((rows) => rows.map((r) => (r.hasAttribute("data-restart") ? "R" : (r.getAttribute("data-job") ?? "?"))).join(" "));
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
  page.on("console", (m) => m.type() === "error" && problems.push(`console: ${m.text()}`));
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
  await button(page.locator("void-nav-bar"), "Submit a job").click();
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
  await expect(page.locator("h1")).toHaveText("first");
  await expect(page.locator("void-badge", { hasText: "pending" })).toBeVisible();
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
  await expect(pending(page).locator("tr[data-restart] void-badge[color='warning']").first()).toHaveText("server restart");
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
  for (const name of ["Top", "Up", "Down", "Bottom"]) await expect(button(pendingRow(page, "b4"), name)).toHaveAttribute("aria-disabled", "true");
  await expect(button(pendingRow(page, "first"), "Up")).toHaveAttribute("aria-disabled", "true");
  await expect(button(pendingRow(page, "first"), "Down")).toHaveAttribute("aria-disabled", "false");

  await button(pendingRow(page, "first"), "Bottom").click();
  await expectOrder(page, "R b4 R base2 R a16 c16 R first");
  await button(pendingRow(page, "c16"), "Up").click();
  await expectOrder(page, "R b4 R base2 R c16 a16 R first");
  await button(pendingRow(page, "base2"), "Down").click();
  await expectOrder(page, "R b4 R c16 R base2 R a16 R first");
  await button(pendingRow(page, "first"), "Top").click();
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
  await button(pendingRow(page, "first"), "Top").click();
  await button(pendingRow(page, "a16"), "Bottom").click();
  await button(pendingRow(page, "c16"), "Up").click();
  await expectOrder(page, "R b4 R first R c16 R base2 R a16");
});

test("07 pause and resume", async ({ page }) => {
  await d.submit(jobDoc("long", RAM16, 50, "--spans", "400", "--sleep", "1"));
  await open(page);
  const sw = card(page, "Queue").locator("void-switch");
  await expect(queueBadge(page)).toHaveText("paused");
  await expect(sw).toHaveAttribute("aria-checked", "true");
  await expect(card(page, "Queue")).toContainText("restores the baseline server and waits");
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
  await expect(running).toContainText("GiB available; the step is stopped below 6 GiB");
  await expect(card(page, "Model server")).toContainText("variant");
  await expect(card(page, "Model server")).toContainText("--cache-ram-bytes 17179869184");
  const elapsed = running.locator("dd").nth(1);
  const before = await elapsed.textContent();
  await expect.poll(() => elapsed.textContent()).not.toBe(before);
  await shot(page, "08a-running");

  await running.locator("a").click();
  await expect(page).toHaveURL(/#\/job\/long$/);
  const results = card(page, "Results");
  const count = async () => Number(((await results.evaluate((el) => (el as HTMLElement & { heading: string }).heading)) ?? "").match(/(\d+) spans/)?.[1] ?? -1);
  const first = await count();
  await expect.poll(count, { timeout: 20_000 }).toBeGreaterThan(first); // new spans arrive without a reload
  await expect(card(page, "Steps")).toContainText("running");
  await shot(page, "08b-running-job-page");
});

test("09 cancel", async ({ page }) => {
  await open(page);
  await button(pendingRow(page, "a16"), "Cancel").click();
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
  await expect(row.locator("td").nth(6)).toHaveText("3");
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
  const alert = card(page, "Queue").locator("void-alert");
  await expect(alert).toContainText("foreign_unit");
  await expect(alert).toContainText("No job runs until this is cleared");
  await expect(pendingRow(page, "after-halt")).toBeVisible(); // the job waits; it is not lost
  await shot(page, "11a-halted");

  writeFileSync(d.unitPath(), unit); // the operator has looked and put the unit back
  await button(alert, "Clear the halt").click();
  await expect(queueBadge(page)).not.toHaveText("halted");
  await expect(finishedRow(page, "after-halt")).toContainText("done", { timeout: 40_000 });
  await expect(queueBadge(page)).toHaveText("idle", { timeout: 30_000 });
  await shot(page, "11b-halt-cleared");
});

test("12 job detail", async ({ page }) => {
  await open(page);
  await finishedRow(page, "c16").locator("a").click();
  await expect(page).toHaveURL(/#\/job\/c16$/);
  await expect(page.locator("h1")).toHaveText("c16");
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
  await expect(doc.locator("void-tab-panel[active] pre")).toContainText('"id": "c16"');
  await shot(page, "12a-job-detail");

  await doc.locator("button[role='tab'][aria-controls='diff']").click();
  await expect(doc.locator("void-tab-panel[active] pre")).toContainText("--cache-ram-bytes 17179869184");
  await shot(page, "12b-job-diff");
  await doc.locator("button[role='tab'][aria-controls='unit']").click();
  await expect(doc.locator("void-tab-panel[active] pre")).toContainText("Image=");
  await shot(page, "12c-job-unit");

  await button(page, "Back to the queue").click();
  await expect(page).toHaveURL(/#\/$/);
  expectProblems(/404/);
  await page.goto(d.url + "/ui/#/job/no-such-job");
  await expect(page.locator("void-alert")).toContainText("no-such-job");
});

test("13 the open-address warning", async ({ page }) => {
  // The daemon in this walk-through listens on loopback, so the state it reports is changed
  // on the way to the page: what a daemon on another address reports (open_listen).
  await page.route("**/v1/queue", async (route) => {
    const resp = await route.fetch();
    await route.fulfill({ response: resp, json: { ...(await resp.json()), open_listen: true } });
  });
  for (const hash of ["", "#/submit", "#/job/first"]) {
    await open(page, hash);
    await expect(page.locator("void-alert[color='warning']", { hasText: "No authentication" })).toBeVisible();
  }
  await open(page);
  await shot(page, "13-open-address-warning");
});

test("14 light and dark", async ({ page }) => {
  await open(page);
  const html = page.locator("html");
  await expect(html).toHaveAttribute("data-theme", "dark"); // the system setting of this browser
  const background = () => page.evaluate(() => getComputedStyle(document.body).backgroundColor);
  const dark = await background();
  await shot(page, "14a-dark");
  const sw = page.locator("void-nav-bar void-switch");
  await sw.click();
  await expect(html).toHaveAttribute("data-theme", "light");
  expect(await background()).not.toBe(dark);
  await shot(page, "14b-light");
  await page.goto(d.url + "/ui/#/job/c16");
  await expect(html).toHaveAttribute("data-theme", "light"); // the choice is remembered
  await expect(page.locator("h1")).toHaveText("c16");
  await shot(page, "14c-light-job");
  await page.locator("void-nav-bar void-switch").click();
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
  await expect(page.locator("h1")).toHaveText("c16");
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

  await tabTo("Bottom in the row of n1", (el) => el.matches('tr[data-job="n1"] void-button[data-action="bottom"]'));
  await shot(page, "16a-keyboard-focus");
  await page.keyboard.press("Enter");
  await expectOrder(page, "n3 R n2 R n1");

  await tabTo("the pause switch", (el) => el.matches("void-card void-switch"));
  const sw = card(page, "Queue").locator("void-switch");
  await expect(sw).toHaveAttribute("aria-checked", "true");
  await page.keyboard.press("Space"); // resume: the jobs run
  await expect(sw).toHaveAttribute("aria-checked", "false");
  await expect(finishedRow(page, "n1")).toContainText("done", { timeout: 40_000 });
  await tabTo("the pause switch again", (el) => el.matches("void-card void-switch"));
  await page.keyboard.press("Enter"); // pause
  await expect(sw).toHaveAttribute("aria-checked", "true");
  await expect(queueBadge(page)).toHaveText("paused");

  await tabTo("Submit a job", (el) => el.matches('void-nav-bar void-button[data-action="submit-a-job"]'), "Shift+Tab");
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
