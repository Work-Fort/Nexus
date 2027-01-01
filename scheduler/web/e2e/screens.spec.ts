// Screenshots for review (the s-resource set is its own test at the end), not part of the normal suite: the GPU clocks page states at two sizes,
// light and dark, 16 PNGs for the first sets in e2e/screenshots/ (or NEXUS_SHOTS). Run it with "mise run scheduler:screens"
// after a UI change, then open every picture. Sets: a-pinned-running (a pinned step running, the
// background lane and a stalled badge), b-idle (feature on, nothing running), c-job-ab (a finished
// A/B job), e-* (a long variant
// running: the Gufo figure shut and open, the GPU row with live values and "clocks unreadable"),
// t-tier (tiering, 1440 and 390, light and dark: t-tier-1-staging, the view of a job whose models are being copied back from cold storage, with the note and the bytes copied; t-tier-2-moves, the same job done, with the Models moved table; t-tier-3-disk, the Disk tab with the tiering panel, its unit table (retire order, last use, a unit a peer holds for staging) and recent moves; t-tier-4-missing, a job whose model is on neither disk, failed with model_missing; t-tier-5-preview, the Disk tab with tiering off: the units in retire order and the kept ones with their reason; t-tier-6-cold-peer, the Disk tab of a machine whose cold storage is on a peer, after a step's disk check retired a unit to it; t-tier-7-intake, the peer's Disk tab while it copies the unit, and t-tier-8-intake-done, after), // t-engstates (engine states, 1440 and 390, light and dark: t-engstates-1-list, the States page with the Engine states panel: a verified state, a state whose image is not on the machine marked as a problem with its reason open, and the note that they are for jobs and never run while the queue is idle; t-engstates-1b-verifying, the same list with one state's Verify request held: its mark reads "not verified"; t-engstates-2-edit, the editor open; t-engstates-3-remove, the removal confirmation saying one queued job keeps its settings; t-engstates-4-submit, the submit page with a state picked, an override, and the resolved settings and command line; t-engstates-5-job, a queued job's view with the state, its version, the overrides and the note that the state changed after it was queued; t-engstates-6-history, the History row with the state's name), f-* (the background row with no usable progress and with a size), g-long-history (125 finished jobs), k-* (the server journal line: load, no load, error), m-states (the 8 real state documents in e2e/fixtures/states with qwen27b-4x installed: the States tab, with one state's detail open, and at 1000 wide, and with the Apply confirmation open), n-halt-main-lane (the queue page halted with foreign_unit: the halt card says held: main and that background jobs and builds go on), n-halt-cleared (the note after "Clear the halt"), o-timeout-detail (the job view of a job stopped by its time limit), p-fixed-clocks (the GPU row with sclk and mclk fixed), m-states-1000 (the States tab at 1000 wide, the four actions two and two), q-reservation (a reservation of the main lane, at 1440 and 390, light and dark: q-reservation-1-active, one owner's job running and another owner's jobs waiting (a main-lane and a background one, the lane holds background); q-reservation-2-grace, the grace countdown after the owner's job is done; q-reservation-3-form, the reserve form open), r-disk (the Disk tab and the queue page's disk line, 1440 and 390, light and dark: r-disk-1-tab, root 1.8 TiB with 44 GiB free (low) and cold 7.3 TiB, models of 4 to 400 GiB with 2 to 4 variants each, one model open to its variants, and the cold root's 256 GiB of partials open; r-disk-2-queue-line, the queue page with the low-disk line; r-disk-3-reserve-form, the reserve form at 1440 only, for the Note's width; r-disk-4-tab-cold-not-mounted and r-disk-5-queue-line-cold-not-mounted, the same with the cold volume not mounted: muted "not mounted", no numbers, its root hidden), s-engine (a job on the llama-server engine, 1440 and 390, light and dark: s-engine-1-queue, the queue page while the job runs: "Gufo stopped", "llama-server running for job ..." with the image tag and a green health dot, and a second engine job pending with its flags; s-engine-2-job, that job's view with Engine as the server fact, the flags with the model paths relative to the models root, the engine image and the engine's command line), s-engine-env (a job on an engine configured by environment variables, 1440 and 390, light and dark: s-engine-env-1-queue, the queue page while the job runs: "Gufo stopped", "env-engine running for job ..." with the tag and a health dot, the pending row with models_dir and NAME=value settings, and "1 server change ahead"; s-engine-env-2-job, the job view with Engine as the server fact (models_dir and the NAME=value settings), the read-only mounts, the served model name, the image, and the variables the engine runs with; s-engine-env-3-submit, the submit page with the help and the example button for each configured engine), s-engine-stop (an engine's container that outlives its unit, 1440 and 390, light and dark: s-engine-stop-1-forced, the job view with Engine stop saying the container survived podman stop and was removed by force, with its name; s-engine-stop-2-halt, the queue page halted with engine_stop_failed, the container named and the note that Gufo was not started; s-engine-stop-3-failed-job, that job's view with Engine stop in the error colour; s-engine-stop-4-removal-listed, the queue page after the halt was cleared, with the Gufo card listing the container the queue removed), s-history-engine-stop (the History list with one job each for a failed, a forced and a clean engine stop and a plain done job: engine stop failed in the error colour, engine forced to stop in the warning colour, nothing for the others). s-engine-config (a job on an engine that reads its settings from a rendered YAML file, 1440 and 390, light and dark: s-engine-config-1-job, the job view with the Config file tab open: the merged settings as the container read them, the model path under the models mount, and the sha256 that is part of the variant; s-engine-config-2-submit, the submit page with the help and the example for the engine). b-builds (builds and memory claims, 1440 and 390, light and dark: b-builds-1-quiet-waits, one build running in the Build lane, the Memory claimed figure, a quiet job waiting for it and a second build held for that quiet job; b-builds-2-held, the quiet job running and the Builds figure saying builds held: quiet job ...; b-builds-3-job, a build's view with its Build panel and the artifact's download link; b-builds-4-job-reused, a later build that reused the kept workspace). c-cluster (a cluster head and two members, 1440 and 390, light and dark: c-cluster-1-queue, the head's queue page with its Cluster panel: two builds placed, one on each member, with the member job and its state there, a third waiting for a member with each member's reason, and the members' room; c-cluster-2-head-job, the head's view of a placed build: the Cluster panel with member, member job, state there and why there; c-cluster-3-waiting-job, the head's view of the waiting build; c-cluster-4-member-job, the member's view of a placed build saying placed by head/JOB). d-clusterjob (a cluster job, 1440 and 390, light and dark: d-clusterjob-1-draining, the head's queue with the Cluster panel showing the cluster job draining, one member holding and the other draining for its own job, and a job to place waiting "draining for cluster job"; d-clusterjob-2-member-held, the draining member's queue with the "held for cluster job" note and its own new job held; d-clusterjob-3-held, the head's view of the cluster job running with every member holding).
import { appendFileSync, existsSync, mkdirSync, readFileSync, renameSync, rmSync, symlinkSync, unlinkSync, utimesSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { expect, test } from "@playwright/test";
import { scenes } from "./usagefixtures";
import { Daemon, RPC_SERVER, ENGINE_SERVER, ENV_ENGINE_SERVER, CONFIG_ENGINE_SERVER, LONG_VARIANT, jobDoc, stateFixtures } from "./daemon";

const shots = process.env.NEXUS_SHOTS ?? "e2e/screenshots";
const sizes = [{ n: "1440", w: 1440, h: 900 }, { n: "390", w: 390, h: 844 }];
const themes = ["light", "dark"] as const;

test.afterAll(async () => {
  await Daemon.stopAll(); // a daemon a failed scene left behind
});

test("screens", async ({ browser }) => {
  test.setTimeout(900_000);
  mkdirSync(shots, { recursive: true });
  const s = await Daemon.create({ gpu: true, stallMinutes: 0.05 });
  const take = async (name: string, hash = "", fn?: (p: import("@playwright/test").Page) => Promise<void>, only = sizes) => {
    for (const t of themes) for (const z of only) {
      const ctx = await browser.newContext({ viewport: { width: z.w, height: z.h }, colorScheme: t });
      const page = await ctx.newPage();
      await page.goto(s.url + "/ui/" + (hash || "#/machines"));
      await expect(page.locator(".ls-nav")).toContainText("Compute");
      await page.waitForTimeout(1200);
      await fn?.(page);
      await page.evaluate(() => window.scrollTo(0, 0));
      await page.waitForTimeout(500);
      await page.screenshot({ path: `${shots}/${name}-${z.n}-${t}.png`, fullPage: true });
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
      await ctx.close();
    }
  };
  try {
    await take("b-idle");
    const hold = join(s.dir, "hold");
    writeFileSync(hold, "");
    await s.submit({ id: "pinned-run", owner: "kaz", server: "baseline", steps: [{ tool: "fake", args: ["exp1", "--spans", "3", "--sleep", "0.2", "--progress", "yes", "--hold", hold], gpu_clocks: { mclk: 1000, fclk: 1600 } }] });
    await s.submit({ id: "bgrun", owner: "kaz", lane: "background", steps: [{ tool: "fake", args: ["exp1", "--ignore-server", "--spans", "3", "--sleep", "0.2", "--progress", "yes", "--hold", hold] }] });
    await s.submit({ id: "bgwait", owner: "kaz", lane: "background", steps: [{ tool: "fake", args: ["exp1", "--ignore-server", "--spans", "1"] }] });
    await s.submit(jobDoc("next-up", "baseline", 0, "--spans", "2"));
    await s.waitQueue("pinned and stalled", (q) => q.gpu_clocks?.pinned === true && !!q.progress?.stalled_since);
    await take("a-pinned-running");
    unlinkSync(hold);
    await s.waitJob("pinned-run", "done");
    await s.waitJob("next-up", "done");
    await s.submit({ id: "ab", owner: "kaz", server: "baseline", steps: [
      { tool: "fake", args: ["exp1", "--spans", "6", "--sleep", "0.5"], gpu_clocks: { mclk: 1000, fclk: [1000, 1600] } },
      { tool: "fake", args: ["exp1", "--spans", "3", "--sleep", "0.5"], gpu_clocks: "auto" } ] });
    await s.waitJob("ab", "done");
    await take("c-job-ab", "#/job/ab");

    // a long variant runs, with the GPU on its own clocks and a background job beside it
    const hold2 = join(s.dir, "hold2");
    writeFileSync(hold2, "");
    const dev = join(s.dir, "machine", "gpu", "device.json");
    const state = JSON.parse(readFileSync(dev, "utf8"));
    state.level = "auto";
    state.clocks = { sclk: 1500, mclk: 800, fclk: 1000, socclk: 900 };
    writeFileSync(dev, JSON.stringify(state));
    await s.submit({ id: "variant-run", owner: "kaz", server: LONG_VARIANT, steps: [{ tool: "fake", args: ["exp1", "--spans", "3", "--sleep", "0.2", "--progress", "yes", "--hold", hold2] }] });
    await s.submit({ id: "bg-bad", owner: "kaz", lane: "background", steps: [{ tool: "fake", args: ["exp1", "--spans", "3", "--sleep", "0.2", "--progress", "bad", "--ignore-server", "--hold", hold2] }] });
    await s.waitQueue("variant and background running", (q) => q.current_job === "variant-run" && q.installed === "variant" && (q.background ?? []).length === 1);
    await take("e1-gufo-collapsed-gpu-live");
    await take("e2-gufo-expanded", "", async (p) => { await p.locator("[data-card='server'] summary").click(); });
    await take("f1-background-no-progress", "", async (p) => { await p.locator("[data-card='background-runs']").scrollIntoViewIfNeeded(); });
    renameSync(dev, dev + ".gone");
    await s.waitQueue("clocks unreadable", (q) => q.gpu_clocks?.reason === "clocks_unreadable");
    await take("e3-gpu-unreadable");
    renameSync(dev + ".gone", dev);
    unlinkSync(hold2);
    await s.waitJob("bg-bad", "done");
    await s.submit({ id: "bg-bytes", owner: "kaz", lane: "background", steps: [{ tool: "fake", args: ["exp1", "--spans", "40", "--sleep", "2", "--progress", "yes", "--ignore-server", "--unit", "bytes", "--scale", "150000000"] }] });
    await s.waitQueue("bytes progress", (q) => (q.background ?? []).some((b: any) => b.id === "bg-bytes" && b.progress?.report?.done > 0));
    await take("f2-background-bytes", "", async (p) => { await p.locator("[data-card='background-runs']").scrollIntoViewIfNeeded(); });
    await s.api("POST", "/v1/jobs/bg-bytes/cancel");
    await s.waitJob("variant-run", "done");

    // the server journal line of the job view: a job that restarted the server (the window holds
    // the model load), one that found it running (no load), and one whose capture failed. The line
    // shows times, a size and a path to copy; there is no link to a file.
    const line = (p: import("@playwright/test").Page) => p.locator("[data-field='server-journal']");
    await take("k1-server-journal-load", "#/job/variant-run", async (p) => {
      await expect(line(p)).toBeVisible();
      await expect(p.locator("[data-field='server-journal-load']")).toHaveText("includes model load");
      await expect(p.locator("[data-field='server-journal-window']")).toContainText(" to ");
      await expect(p.locator("[data-field='server-journal-size']")).toContainText(/\d+ (B|KiB|MiB)/);
      await expect(p.locator("[data-field='server-journal-path']")).toHaveText("variant-run/server-journal.log.zst");
      await expect(line(p).locator("a")).toHaveCount(0);
      await line(p).scrollIntoViewIfNeeded();
    });
    await take("k2-server-journal-no-load", "#/job/ab", async (p) => {
      await expect(p.locator("[data-field='server-journal-load']")).toHaveText("no load in window");
      await expect(p.locator("[data-field='server-journal-path']")).toHaveText("ab/server-journal.log.zst");
      await line(p).scrollIntoViewIfNeeded();
    });
    const failFile = join(s.dir, "machine", "fail_server_journal");
    writeFileSync(failFile, "zstd_missing");
    await s.submit(jobDoc("sj-error", "baseline", 0, "--spans", "2"));
    await s.waitJob("sj-error", "done");
    unlinkSync(failFile);
    await take("k3-server-journal-error", "#/job/sj-error", async (p) => {
      await expect(p.locator("[data-field='server-journal-error']")).toContainText("zstd_missing");
      await expect(p.locator("[data-field='server-journal-path']")).toHaveCount(0);
      await line(p).scrollIntoViewIfNeeded();
    });

    // a background job paused: its slot is freed, the main lane carries on, nothing is held
    await s.submit({ id: "bg-paused", owner: "kaz", lane: "background", steps: [{ tool: "fake", args: ["exp1", "--spans", "40", "--sleep", "0.3", "--progress", "yes", "--ignore-server"] }] });
    await s.waitQueue("bg-paused reports progress", (q) => (q.background ?? []).some((b: any) => b.id === "bg-paused" && b.progress?.report?.done > 0));
    await s.api("POST", "/v1/jobs/bg-paused/pause");
    await s.waitJob("bg-paused", "paused");
    await take("j-background-paused", "", async (p) => { await p.locator("[data-card='paused-jobs']").scrollIntoViewIfNeeded(); });
    await s.api("POST", "/v1/jobs/bg-paused/cancel");

    // a tool that asked to be run again: the job is parked as yielded and the next job runs
    await s.submit({ id: "swe-run", owner: "kaz", priority: 5, server: "baseline", steps: [
      { tool: "fake", args: ["exp1", "--spans", "2"] },
      { tool: "yielder", args: ["exp1", "--spans", "3", "--sleep", "0.1", "--exit-first", "75"] },
      { tool: "fake", args: ["exp1", "--spans", "1"] } ] });
    await s.submit(jobDoc("after-swe", "baseline", 0, "--spans", "2"));
    await s.waitJob("swe-run", "paused");
    await s.waitJob("after-swe", "done");
    await s.waitQueue("the baseline is back", (q) => q.installed === "baseline" && !q.current_job);
    await take("h1-yielded-row", "", async (p) => { await p.locator("[data-card='paused-jobs']").scrollIntoViewIfNeeded(); });
    await take("h2-yielded-job-view", "#/job/swe-run");
    await s.api("POST", "/v1/jobs/swe-run/resume");
    await s.waitJob("swe-run", "done");

    // a job paused with --yield while its tool still works on a unit: since when the pause waits,
    // for which unit, and the way to stop it now (u-pause-wait-1-queue, u-pause-wait-2-job)
    await s.submit({ id: "slow-yield", owner: "kaz", server: LONG_VARIANT, steps: [{ tool: "fake", args: ["exp1", "--spans", "6", "--sleep", "40", "--progress", "yes"] }] });
    await s.waitQueue("slow-yield reports progress", (q) => q.current_job === "slow-yield" && !!q.progress?.report);
    await s.api("POST", "/v1/jobs/slow-yield/pause?server=yield");
    await s.waitQueue("the pause waits", (q) => !!q.pause_pending);
    await take("u-pause-wait-1-queue", "", async (p) => { await expect(p.locator("[data-field='pause-wait']")).toContainText("Pausing (yield)"); });
    await take("u-pause-wait-2-job", "#/job/slow-yield", async (p) => { await expect(p.locator("[data-field='pause-wait']")).toContainText("use pause-job --now"); });
    await s.api("POST", "/v1/jobs/slow-yield/cancel");
    await s.waitJob("slow-yield", "cancelled");

    // a main job paused with the server held: the main lane is held
    await s.submit({ id: "holder", owner: "kaz", server: LONG_VARIANT, steps: [{ tool: "fake", args: ["exp1", "--spans", "30", "--sleep", "0.3", "--progress", "yes"] }] });
    await s.waitQueue("holder reports progress", (q) => q.current_job === "holder" && q.progress?.report?.done > 0);
    await s.api("POST", "/v1/jobs/holder/pause");
    await s.waitJob("holder", "paused");
    await s.submit(jobDoc("waits-for-holder", "baseline", 0, "--spans", "2"));
    await take("i-main-lane-held");
    // the same paused job, with the "Release the server" button: on the paused row and on the job page
    await take("i2-release-the-server", "", async (p) => { await p.locator("[data-card='paused-jobs']").scrollIntoViewIfNeeded(); await expect(p.locator("[data-action='release-server']")).toBeVisible(); });
    await take("i3-release-the-server-job", "#/job/holder", async (p) => { await expect(p.locator("[data-action='release-server']")).toBeVisible(); });
    await take("i4-release-the-server-confirm", "", async (p) => {
      await p.locator("[data-action='release-server']").click();
      await expect(p.locator("[data-card='release-confirm']")).toBeVisible();
    });
    await s.api("POST", "/v1/jobs/holder/cancel");
    await s.api("POST", "/v1/jobs/waits-for-holder/cancel");
    await s.seedFinished(125);
    await take("g-long-history");

    // the note after clearing a halt: the unit is changed by someone else, then put back; each
    // picture needs a halt of its own
    const unit = readFileSync(s.unitPath(), "utf8");
    let halts = 0;
    for (const t of themes) for (const z of sizes) {
      appendFileSync(s.unitPath(), "# changed by someone else\n");
      const id = `after-halt-${++halts}`;
      await s.submit(jobDoc(id, "baseline", 0, "--spans", "1"));
      await s.waitQueue("halted", (q) => !!q.halted);
      writeFileSync(s.unitPath(), unit);
      const ctx = await browser.newContext({ viewport: { width: z.w, height: z.h }, colorScheme: t });
      const page = await ctx.newPage();
      await page.goto(s.url + "/ui/#/machines");
      await expect(page.locator(".ls-nav")).toContainText("Compute");
      // foreign_unit concerns only the main lane: the halt card says so and background jobs go on
      await expect(page.locator("[data-field='held-lanes']")).toContainText("held: main");
      await page.screenshot({ path: `${shots}/n-halt-main-lane-${z.n}-${t}.png`, fullPage: true });
      await page.locator("[data-action='clear-the-halt']").click();
      await expect(page.locator("void-toast").first()).toContainText("Halt cleared: ");
      await page.waitForTimeout(500);
      await page.screenshot({ path: `${shots}/n-halt-cleared-${z.n}-${t}.png`, fullPage: true });
      await ctx.close();
      await s.waitJob(id, "done");
      await s.waitQueue("idle", (q) => !q.halted && !q.current_job);
    }

    // a job stopped by its time limit, and its detail
    await s.submit({ id: "timed-out", owner: "kaz", server: "baseline", guards: { job_timeout_min: 1 }, steps: [{ tool: "fake", args: ["exp1", "--spans", "200", "--sleep", "1"] }] });
    await s.waitJobLong("timed-out", 120_000, "failed");
    await take("o-timeout-detail", "#/job/timed-out", async (p) => {
      await expect(p.locator("[data-field='error-detail']")).toContainText("job time limit");
      await p.locator("[data-field='error-detail']").scrollIntoViewIfNeeded();
    });

    // eight states, one installed: the table, and the Apply confirmation
    for (const [name, doc] of stateFixtures()) await s.api("PUT", `/v1/states/${name}?by=screens`, doc);
    await s.waitQueue("the queue is empty", (q) => q.counts.pending === 0 && !q.current_job);
    const applied = await s.api("POST", "/v1/state/apply?name=qwen27b-4x&when_idle=false&by=screens");
    expect(applied.state).toBe("qwen27b-4x");
    await s.waitQueue("a state is installed", (q) => q.installed === "state" && q.installed_state === "qwen27b-4x" && !q.current_job);
    // nothing scrolls sideways and every row's Apply button is inside the viewport
    const reachable = async (p: import("@playwright/test").Page) => {
      await expect(p.locator("tr[data-state-name='flashnext-max']")).toBeVisible();
      expect(await p.evaluate(() => document.scrollingElement!.scrollWidth <= window.innerWidth)).toBe(true);
      const vw = p.viewportSize()!.width;
      for (const b of await p.locator("[data-card='states'] [data-action='apply']").all()) {
        const box = (await b.boundingBox())!;
        expect(box.x).toBeGreaterThanOrEqual(0);
        expect(box.x + box.width).toBeLessThanOrEqual(vw);
      }
    };
    await take("m-states", "#/states", reachable);
    await take("m-states", "#/states", reachable, [{ n: "1000", w: 1000, h: 900 }]);
    {
      // the four actions of a row sit two and two: Apply and Make default, then Edit and Remove
      const p1 = await browser.newPage({ viewport: { width: 1000, height: 900 } });
      await p1.goto(s.url + "/ui/#/states");
      await expect(p1.locator("tr[data-state-name='flashnext-max']")).toBeVisible();
      const tops = await p1.locator("tr[data-state-name='flashnext-max'] td:last-child void-button").evaluateAll((els) => els.map((e) => Math.round(e.getBoundingClientRect().top)));
      expect(new Set(tops).size).toBe(2);
      await p1.close();
    }
    await take("m-states-detail", "#/states", async (p) => {
      await p.locator("tr[data-state-name='deepseek41-4x'] [data-action='show']").click();
      await expect(p.locator("tr[data-detail='deepseek41-4x'] [data-field='edits']")).toBeVisible();
      await expect(p.locator("tr[data-detail='deepseek41-4x'] pre")).toBeVisible();
      await reachable(p);
    });
    await take("m-states-apply", "#/states", async (p) => {
      await reachable(p);
      await p.locator("tr[data-state-name='deepseek41-max'] [data-action='apply']").click();
      await expect(p.locator("[data-field='state-description']")).toContainText("DeepSeek V4.1 Flash");
      await p.waitForTimeout(500);
    });
  } finally {
    await s.stop();
  }

  // two clocks this machine cannot set: a daemon of its own, as its driver says so from the start
  const f = await Daemon.create({ gpu: true, fixed: ["sclk", "mclk"] });
  try {
    await f.submit({ id: "free-pin", owner: "kaz", server: "baseline", steps: [{ tool: "fake", args: ["exp1", "--spans", "3", "--sleep", "0.3"], gpu_clocks: { fclk: 1000, socclk: 900 } }] });
    await f.waitJob("free-pin", "done");
    await f.waitQueue("fixed clocks", (q) => (q.gpu_clocks?.fixed ?? []).length === 2);
    for (const t of themes) for (const z of sizes) for (const [name, hash] of [["p-fixed-clocks", ""], ["p-fixed-clocks-job", "#/job/free-pin"]]) {
      const ctx = await browser.newContext({ viewport: { width: z.w, height: z.h }, colorScheme: t });
      const page = await ctx.newPage();
      await page.goto(f.url + "/ui/" + (hash || "#/machines"));
      await expect(page.locator(".ls-nav")).toContainText("Compute");
      await expect(page.locator("[data-field='gpu-fixed']:visible").first()).toBeVisible();
      if (hash) await page.locator("[data-card='gpu-clocks']").scrollIntoViewIfNeeded();
      await page.waitForTimeout(1200);
      await page.evaluate(() => window.scrollTo(0, 0));
      await page.screenshot({ path: `${shots}/${name}-${z.n}-${t}.png`, fullPage: true });
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
      await ctx.close();
    }
  } finally {
    await f.stop();
  }

  // a reservation of the main lane: alice's job runs, bob's jobs wait; then alice's grace
  // countdown; then the form to reserve it
  const r = await Daemon.create();
  const shotsOf = async (name: string, fn?: (p: import("@playwright/test").Page) => Promise<void>) => {
    for (const t of themes) for (const z of sizes) {
      const ctx = await browser.newContext({ viewport: { width: z.w, height: z.h }, colorScheme: t });
      const page = await ctx.newPage();
      await page.goto(r.url + "/ui/#/machines");
      await expect(page.locator(".ls-nav")).toContainText("Compute");
      await fn?.(page);
      await page.waitForTimeout(1200);
      await page.evaluate(() => window.scrollTo(0, 0));
      await page.screenshot({ path: `${shots}/${name}-${z.n}-${t}.png`, fullPage: true });
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
      await ctx.close();
    }
  };
  try {
    const hold = join(r.dir, "hold");
    writeFileSync(hold, "");
    await r.api("POST", "/v1/queue/reservation", { owner: "alice", minutes: 45, grace_minutes: 3, hold_background: true, note: "smoke test, then base, then the comparisons" });
    await r.submit({ id: "smoke-test", owner: "alice", server: "baseline", steps: [{ tool: "fake", args: ["exp1", "--spans", "3", "--sleep", "0.2", "--progress", "yes", "--hold", hold] }] });
    await r.submit({ id: "bob-base", owner: "bob", server: "baseline", steps: [{ tool: "fake", args: ["exp1", "--spans", "2"] }] });
    await r.submit({ id: "bob-fetch", owner: "bob", lane: "background", steps: [{ tool: "fake", args: ["exp1", "--spans", "1", "--ignore-server"] }] });
    await r.waitQueue("alice's job runs", (q) => q.current_job === "smoke-test");
    await shotsOf("q-reservation-1-active", async (p) => {
      await expect(p.locator("[data-card='reservation']")).toContainText("alice");
      await expect(p.locator("tr[data-job='bob-base'] [data-field='reserved-wait']")).toBeVisible();
      await expect(p.locator("tr[data-job='bob-fetch'] [data-field='reserved-wait']")).toBeVisible();
    });
    unlinkSync(hold);
    await r.waitJob("smoke-test", "done");
    await r.waitQueue("the grace period runs", (q) => !!q.reservation?.grace_ends_at);
    await shotsOf("q-reservation-2-grace", async (p) => {
      await expect(p.locator("[data-field='reserve-grace-left']")).toBeVisible();
      await expect(p.locator("[data-card='running']")).toContainText("main lane reserved for alice until");
    });
    await r.api("DELETE", "/v1/queue/reservation");
    await r.waitJob("bob-base", "done");
    await r.waitJob("bob-fetch", "done");
    await shotsOf("q-reservation-3-form", async (p) => {
      await p.locator("[data-action='reserve']").click();
      await p.locator("void-input[data-field='reserve-owner'] input").fill("alice");
      await p.locator("void-input[data-field='reserve-note'] input").fill("smoke test, then the comparisons");
      await expect(p.locator("[data-card='reserve-form']")).toBeVisible();
    });
  } finally {
    await r.stop();
  }

  // the Disk tab with a low volume and 256 GiB of partials, the queue page's disk line, and the reserve form
  const k = await Daemon.create({ disk: true });
  const shotsDisk = async (name: string, hash: string, fn?: (p: import("@playwright/test").Page) => Promise<void>, only = sizes) => {
    for (const t of themes) for (const z of only) {
      const ctx = await browser.newContext({ viewport: { width: z.w, height: z.h }, colorScheme: t });
      const page = await ctx.newPage();
      await page.goto(k.url + "/ui/" + (hash || "#/machines"));
      await expect(page.locator(".ls-nav")).toContainText("Compute");
      await fn?.(page);
      await page.waitForTimeout(1200);
      await page.evaluate(() => window.scrollTo(0, 0));
      await page.screenshot({ path: `${shots}/${name}-${z.n}-${t}.png`, fullPage: true });
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
      await ctx.close();
    }
  };
  try {
    await shotsDisk("r-disk-1-tab", "#/disk", async (p) => {
      await expect(p.locator("[data-card='disk-volume'][data-volume='root']")).toHaveAttribute("data-status", "low");
      await expect(p.locator("[data-card='disk-partials'][data-root='cold-models']")).toHaveAttribute("data-heavy", "true");
      await p.locator("[data-root='models'] tr[data-model='Qwen3.5-27B-Instruct'] [data-action='show-variants']").click();
      await p.locator("[data-card='disk-partials'][data-root='cold-models'] [data-action='show-partials']").click();
      await expect(p.locator("tr[data-partial]")).toHaveCount(8);
    });
    // the cold volume out: muted "not mounted", no numbers, its model root not shown
    k.setDiskFree(200, 2150, false);
    await shotsDisk("r-disk-4-tab-cold-not-mounted", "#/disk", async (p) => {
      await expect(p.locator("[data-card='disk-volume'][data-volume='cold']")).toHaveAttribute("data-status", "not_mounted");
      await expect(p.locator("[data-field='root-unmounted']")).toBeVisible();
    });
    await shotsDisk("r-disk-5-queue-line-cold-not-mounted", "", async (p) => {
      await expect(p.locator("[data-card='disk-line'] [data-volume='cold']")).toHaveAttribute("data-status", "not_mounted");
    });
    k.setDiskFree(44, 2150, true);
    await expect(async () => {
      expect((await k.api("GET", "/v1/disk")).volumes[1].status).toBe("ok");
    }).toPass();
    await shotsDisk("r-disk-2-queue-line", "", async (p) => {
      await expect(p.locator("[data-card='disk-line'] [data-volume='root'] [data-field='disk-low']")).toBeVisible();
    });
    await shotsDisk("r-disk-3-reserve-form", "", async (p) => {
      await p.locator("[data-action='reserve']").click();
      await p.locator("void-input[data-field='reserve-owner'] input").fill("alice");
      await p.locator("void-input[data-field='reserve-note'] input").fill("smoke test, then base, then the comparisons of the long-context variants");
      await expect(p.locator("[data-card='reserve-form']")).toBeVisible();
    }, [sizes[0]]);
  } finally {
    await k.stop();
  }

  // a job on an engine that reads its settings from a file: the job view with the Config file tab
  // open (the file the engine was given, its sha256) and the submit page with the example
  const cf = await Daemon.create({ configEngine: true });
  const shotsConfigFile = async (name: string, hash: string, fn?: (p: import("@playwright/test").Page) => Promise<void>) => {
    for (const t of themes) for (const z of sizes) {
      const ctx = await browser.newContext({ viewport: { width: z.w, height: z.h }, colorScheme: t });
      const page = await ctx.newPage();
      await page.goto(cf.url + "/ui/" + (hash || "#/machines"));
      await expect(page.locator(".ls-nav")).toContainText("Compute");
      await fn?.(page);
      await page.waitForTimeout(1200);
      await page.evaluate(() => window.scrollTo(0, 0));
      await page.screenshot({ path: `${shots}/${name}-${z.n}-${t}.png`, fullPage: true });
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
      await ctx.close();
    }
  };
  try {
    await cf.submit({ id: "cfg-run-8seqs", owner: "kaz", priority: 5, server: CONFIG_ENGINE_SERVER, steps: [{ tool: "fake", args: ["exp1", "--spans", "3", "--sleep", "0.2"] }] });
    await cf.waitJob("cfg-run-8seqs", "done");
    await shotsConfigFile("s-engine-config-1-job", "#/job/cfg-run-8seqs", async (p) => {
      await p.locator("void-tabs-trigger[value='config']").click();
      await expect(p.locator("[data-field='engine-config']")).toBeVisible();
      await expect(p.locator("[data-field='config-file-text']")).toContainText('max-num-seqs: 8');
      await expect(p.locator("[data-field='config-file-text']")).toContainText('"/models/family/model-Q4.gguf"');
      await expect(p.locator("[data-field='config-file-sha']")).toHaveText(/^[0-9a-f]{64}$/);
    });
    await shotsConfigFile("s-engine-config-2-submit", "#/submit", async (p) => {
      await expect(p.locator("[data-field='engine-help']")).toHaveCount(1);
      await p.locator("[data-action='engine-example'][data-engine='config-engine']").click();
      await expect(p.locator("void-textarea textarea")).toHaveValue(/"config": \{/);
    });
  } finally {
    await cf.stop();
  }

  // a job on the llama-server engine, running: the queue page and the job view
  const g = await Daemon.create({ engine: true });
  const shotsEngine = async (name: string, hash: string, fn?: (p: import("@playwright/test").Page) => Promise<void>) => {
    for (const t of themes) for (const z of sizes) {
      const ctx = await browser.newContext({ viewport: { width: z.w, height: z.h }, colorScheme: t });
      const page = await ctx.newPage();
      await page.goto(g.url + "/ui/" + (hash || "#/machines"));
      await expect(page.locator(".ls-nav")).toContainText("Compute");
      await fn?.(page);
      await page.waitForTimeout(1200);
      await page.evaluate(() => window.scrollTo(0, 0));
      await page.screenshot({ path: `${shots}/${name}-${z.n}-${t}.png`, fullPage: true });
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
      await ctx.close();
    }
  };
  try {
    const hold = join(g.dir, "hold");
    writeFileSync(hold, "");
    await g.submit({ id: "inkling-ctx131k", owner: "kaz", priority: 5, server: ENGINE_SERVER, steps: [{ tool: "fake", args: ["exp1", "--spans", "6", "--sleep", "0.3", "--progress", "yes", "--hold", hold] }] });
    await g.submit({ id: "inkling-ctx32k", owner: "kaz", priority: 1, server: { ...ENGINE_SERVER, flags: { ...ENGINE_SERVER.flags, "--ctx-size": "32768" } }, steps: [{ tool: "fake", args: ["exp1", "--spans", "2"] }] });
    await g.waitQueue("the engine runs and answers", (q) => q.current_job === "inkling-ctx131k" && q.engine?.healthy === true);
    await shotsEngine("s-engine-1-queue", "", async (p) => {
      await expect(p.locator("[data-card='server'] [data-field='engine']")).toContainText("llama-server running for job inkling-ctx131k");
      await expect(p.locator("[data-card='server'] [data-field='engine']")).toHaveAttribute("data-health", "ok");
    });
    await shotsEngine("s-engine-2-job", "#/job/inkling-ctx131k", async (p) => {
      await expect(p.locator("[data-card='job-server'] [data-field='server-config']")).toContainText("llama-server 12d47ba-r2");
      await expect(p.locator("[data-card='job-server'] [data-field='engine-image']")).toBeVisible();
      await expect(p.locator("[data-field='engine-command']")).toBeVisible();
    });
    unlinkSync(hold);
    await g.waitJob("inkling-ctx131k", "done");
    await g.waitJob("inkling-ctx32k", "done");

    // the same daemon, a job on the engine configured by environment variables
    const hold3 = join(g.dir, "hold3");
    writeFileSync(hold3, "");
    await g.submit({ id: "env-run-64k", owner: "kaz", priority: 5, server: ENV_ENGINE_SERVER, steps: [{ tool: "fake", args: ["exp1", "--spans", "6", "--sleep", "0.3", "--progress", "yes", "--hold", hold3] }] });
    await g.submit({ id: "env-run-4k", owner: "kaz", priority: 1, server: { ...ENV_ENGINE_SERVER, env: { ...ENV_ENGINE_SERVER.env, EXAMPLE_CTX: "4096", EXAMPLE_MODE: "slow" } }, steps: [{ tool: "fake", args: ["exp1", "--spans", "2"] }] });
    await g.waitQueue("the env engine runs and answers", (q) => q.current_job === "env-run-64k" && q.engine?.name === "env-engine" && q.engine?.healthy === true);
    await shotsEngine("s-engine-env-1-queue", "", async (p) => {
      await expect(p.locator("[data-card='server'] [data-field='engine']")).toContainText("env-engine running for job env-run-64k");
      await expect(p.locator("[data-card='pending-count']")).toContainText("server change ahead");
    });
    await shotsEngine("s-engine-env-2-job", "#/job/env-run-64k", async (p) => {
      await expect(p.locator("[data-card='job-server'] [data-field='server-config']")).toContainText("EXAMPLE_CTX=65536");
      await expect(p.locator("[data-card='job-server'] [data-field='engine-mounts']")).toContainText("read-only");
      await expect(p.locator("[data-card='job-server'] [data-field='served-models']")).toHaveText("example-model");
      await expect(p.locator("[data-field='engine-command']")).toBeVisible();
    });
    await shotsEngine("s-engine-env-3-submit", "#/submit", async (p) => {
      await expect(p.locator("[data-field='engine-help']")).toHaveCount(2);
      await p.locator("[data-action='engine-example'][data-engine='env-engine']").click();
      await expect(p.locator("void-textarea textarea")).toHaveValue(/"engine": "env-engine"/);
    });
    unlinkSync(hold3);
    await g.waitJob("env-run-64k", "done");
    await g.waitJob("env-run-4k", "done");
    await g.waitQueue("the baseline is back", (q) => q.current_job === undefined && q.installed === "baseline" && !q.server_stopped && !q.engine);

    // the container outlives the unit and podman stop: removed by force, and the job says so
    const machine = join(g.dir, "machine");
    const switches = ["container_survives_unit", "container_survives_stop", "container_survives_all"];
    for (const sw of switches.slice(0, 2)) writeFileSync(join(machine, sw), "");
    await g.submit({ id: "env-forced", owner: "kaz", priority: 5, server: ENV_ENGINE_SERVER, steps: [{ tool: "fake", args: ["exp1", "--spans", "2", "--sleep", "0.2"] }] });
    await g.waitJob("env-forced", "done");
    await g.waitQueue("the baseline is back", (q) => q.current_job === undefined && q.installed === "baseline" && !q.server_stopped && !q.engine);
    await shotsEngine("s-engine-stop-1-forced", "#/job/env-forced", async (p) => {
      await expect(p.locator("[data-field='engine-stop']")).toHaveAttribute("data-how", "forced");
      await expect(p.locator("[data-field='engine-stop']")).toContainText("nexus-engine-env-forced");
    });

    // nothing removes it: the queue halts with the container named, and Gufo is not started
    writeFileSync(join(machine, switches[2]), "");
    await g.submit({ id: "env-stuck", owner: "kaz", priority: 5, server: ENV_ENGINE_SERVER, steps: [{ tool: "fake", args: ["exp1", "--spans", "2", "--sleep", "0.2"] }] });
    await g.waitQueue("the halt", (q) => q.halted === "engine_stop_failed");
    await shotsEngine("s-engine-stop-2-halt", "", async (p) => {
      await expect(p.locator("[data-field='halt-detail']")).toContainText("nexus-engine-env-stuck");
      await expect(p.locator("[data-field='halt-help']")).toBeVisible();
    });
    await shotsEngine("s-engine-stop-3-failed-job", "#/job/env-stuck", async (p) => {
      await expect(p.locator("[data-field='engine-stop']")).toHaveAttribute("data-how", "failed");
    });

    // the operator clears the cause and the halt: the container is removed first and listed
    for (const sw of switches) unlinkSync(join(machine, sw));
    await g.api("POST", "/v1/queue/unhalt");
    await g.waitQueue("the baseline is back", (q) => q.current_job === undefined && q.installed === "baseline" && !q.server_stopped && !q.engine && !q.halted);
    await shotsEngine("s-engine-stop-4-removal-listed", "", async (p) => {
      await expect(p.locator("[data-field='engine-sweeps']")).toContainText("Removed container nexus-engine-env-stuck");
    });

    // the History list marks the engine stop that failed or was forced; clean and plain jobs carry no mark
    await g.submit({ id: "plain-done", owner: "kaz", server: "baseline", steps: [{ tool: "fake", args: ["exp1", "--spans", "1"] }] });
    await g.waitJob("plain-done", "done");
    await shotsEngine("s-history-engine-stop", "", async (p) => {
      await expect(p.locator("tr[data-job='env-stuck'] [data-field='history-engine-stop']")).toHaveAttribute("data-how", "failed");
      await expect(p.locator("tr[data-job='env-forced'] [data-field='history-engine-stop']")).toHaveAttribute("data-how", "forced");
      await expect(p.locator("tr[data-job='env-run-64k']")).toBeVisible();
      await expect(p.locator("tr[data-job='env-run-64k'] [data-field='history-engine-stop']")).toHaveCount(0);
      await expect(p.locator("tr[data-job='plain-done'] [data-field='history-engine-stop']")).toHaveCount(0);
    });

    // engine states: the States page with its three marks, the editor, the submit page with a state and an
    // override, a queued job whose state changed, and the removal that says what happens to it
    await g.api("PUT", "/v1/engine-states/env-fast-64k", { description: "fast mode, 64k context", server: ENV_ENGINE_SERVER });
    await g.api("PUT", "/v1/engine-states/inkling-4x", { description: "four slots, 128k context", server: ENGINE_SERVER });
    await g.api("PUT", "/v1/engine-states/inkling-next", { description: "the next image, not built yet", server: { ...ENGINE_SERVER, image_tag: "next-1" } });
    for (const n of ["env-fast-64k", "inkling-4x", "inkling-next"]) await g.api("POST", `/v1/engine-states/${n}/verify`);
    const holdS = join(g.dir, "hold-states");
    writeFileSync(holdS, "");
    await g.submit({ id: "es-running", owner: "kaz", priority: 9, server: ENGINE_SERVER, steps: [{ tool: "fake", args: ["exp1", "--spans", "6", "--sleep", "0.3", "--hold", holdS] }] });
    await g.waitQueue("the engine runs", (q) => q.current_job === "es-running");
    await g.submit({ id: "es-queued", owner: "kaz", priority: 1, server: { engine_state: "env-fast-64k", env: { EXAMPLE_CTX: "16384" }, memory_gib: 48 }, steps: [{ tool: "fake", args: ["exp1", "--spans", "2"] }] });
    await g.api("PUT", "/v1/engine-states/env-fast-64k", { description: "fast mode, 64k context", server: { ...ENV_ENGINE_SERVER, env: { ...ENV_ENGINE_SERVER.env, EXAMPLE_CTX: "131072" } } });
    await g.api("POST", "/v1/engine-states/env-fast-64k/verify");
    await shotsEngine("t-engstates-1-list", "#/states", async (p) => {
      const panel = p.locator("[data-card='engine-states']");
      await expect(panel.locator("tr[data-engine-state='env-fast-64k'] [data-field='check-mark']")).toHaveText("verified");
      await expect(panel.locator("tr[data-engine-state='inkling-next'] [data-field='check-mark']")).toHaveText("problem");
      await panel.locator("tr[data-engine-state='inkling-next'] [data-action='show-engine-state']").click();
      await expect(panel.locator("[data-field='engine-state-problems']")).toContainText("is not on the test machine");
      await panel.scrollIntoViewIfNeeded();
    });
    // a check in flight: the Verify request is held, so the state shows "not verified" instead of its last result
    await shotsEngine("t-engstates-1b-verifying", "#/states", async (p) => {
      await p.route("**/v1/engine-states/*/verify", () => undefined); // never answered: the page keeps waiting
      const row = p.locator("[data-card='engine-states'] tr[data-engine-state='inkling-4x']");
      await expect(row.locator("[data-field='check-mark']")).toHaveText("verified");
      await row.locator("[data-action='verify-engine-state']").click();
      await expect(row.locator("[data-field='check-mark']")).toHaveText("not verified");
      await row.scrollIntoViewIfNeeded();
    });
    await shotsEngine("t-engstates-2-edit", "#/states", async (p) => {
      await p.locator("tr[data-engine-state='env-fast-64k'] [data-action='edit-engine-state']").click();
      await expect(p.locator("[data-card='engine-state-form'] [data-field='server'] textarea")).toHaveValue(/EXAMPLE_CTX/);
    });
    await shotsEngine("t-engstates-3-remove", "#/states", async (p) => {
      await p.locator("tr[data-engine-state='env-fast-64k'] [data-action='remove-engine-state']").click();
      await expect(p.locator("[data-card='engine-state-confirm'] [data-field='consequence']")).toContainText("1 queued job was made from it");
    });
    await shotsEngine("t-engstates-4-submit", "#/submit", async (p) => {
      await p.locator("[data-field='engine-state-select']").selectOption("env-fast-64k");
      await p.locator("void-textarea textarea").fill(JSON.stringify({ owner: "kaz", priority: 0, server: { engine_state: "env-fast-64k", env: { EXAMPLE_CTX: "32768" }, memory_gib: 48 }, steps: [{ tool: "fake", args: ["exp1"] }] }, null, 1));
      await expect(p.locator("[data-card='engine-state-resolved'] [data-field='resolved-settings']")).toContainText("EXAMPLE_CTX=32768");
      await expect(p.locator("[data-card='engine-state-resolved'] [data-field='overridden']")).toHaveText("env, memory_gib");
      await p.locator("[data-card='engine-state-resolved']").scrollIntoViewIfNeeded();
    });
    await shotsEngine("t-engstates-5-job", "#/job/es-queued", async (p) => {
      await expect(p.locator("[data-field='engine-state-overrides']")).toContainText("EXAMPLE_CTX=16384");
      await expect(p.locator("[data-field='engine-state-stale']")).toContainText("changed after this job was queued");
    });
    unlinkSync(holdS);
    await g.waitJob("es-queued", "done");
    await shotsEngine("t-engstates-6-history", "", async (p) => {
      await expect(p.locator("tr[data-job='es-queued'] [data-field='history-engine-state']")).toHaveText("engine state env-fast-64k");
    });
  } finally {
    await g.stop();
  }
});

// s-resource: a tool that requires a resource (a host that sleeps), 1440 and 390, light and dark.
// s-resource-1-waiting, the queue page while a job waits for the host: "waiting for harness",
// the Resources panel with the host waking and the keepalive running; s-resource-2-panel, the
// panel with the host ready and no job waiting; s-resource-3-resumed, the job view of a job that
// yielded because the host went away and went on by itself (its waits listed); s-resource-4-yielded,
// the queue page while that job is parked, waiting for the host; s-resource-5-unavailable, the job
// view of a job that failed with resource_unavailable; s-resource-6-no-wake, a resource without a
// wake command ("no wake command: it is only polled" on the Resources card) while a job waits for
// it (the queue's waiting text and the card's list of waiting jobs, in one frame; its own test).
test("screens resources", async ({ browser }) => {
  test.setTimeout(600_000);
  mkdirSync(shots, { recursive: true });
  const s = await Daemon.create({ resources: true });
  const take = async (name: string, hash = "", fn?: (p: import("@playwright/test").Page) => Promise<void>) => {
    for (const t of themes) for (const z of sizes) {
      const ctx = await browser.newContext({ viewport: { width: z.w, height: z.h }, colorScheme: t });
      const page = await ctx.newPage();
      await page.goto(s.url + "/ui/" + (hash || "#/machines"));
      await expect(page.locator(".ls-nav")).toContainText("Compute");
      await page.waitForTimeout(1200);
      await fn?.(page);
      await page.evaluate(() => window.scrollTo(0, 0));
      await page.waitForTimeout(500);
      await page.screenshot({ path: `${shots}/${name}-${z.n}-${t}.png`, fullPage: true });
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
      await ctx.close();
    }
  };
  const doc = (id: string, ...args: string[]) => ({ id, owner: "kaz", priority: 5, server: "baseline", steps: [{ tool: "needy", args: ["exp1", "--spans", "2", "--sleep", "0.1", ...args] }] });
  try {
    // a job waits for the host: it is woken and checked
    s.setResource("down");
    await s.submit(doc("bench-a"));
    await s.waitQueue("waiting for the host", (q) => (q.resources?.[0]?.waiting ?? []).length === 1 && q.resources[0].state === "waking");
    await take("s-resource-1-waiting", "", async (p) => {
      await expect(p.locator("[data-field='job-words'] [data-field='waiting-for']")).toContainText("waiting for harness");
      await expect(p.locator("[data-card='resource'] [data-field='resource-waiting'] li")).toContainText("bench-a");
    });
    s.setResource("up");
    await s.waitJobLong("bench-a", 60_000, "done");
    await s.waitQueue("idle", (q) => !q.current_job && q.installed === "baseline");
    await take("s-resource-2-panel", "", async (p) => {
      await expect(p.locator("[data-card='resource'] [data-field='resource-state']")).toHaveText("ready");
      await p.locator("[data-card='resources']").scrollIntoViewIfNeeded();
    });

    // the host goes away during a step: the job yields, waits for it, and goes on by itself
    const ready = s.resourceFile("ready");
    await s.submit(doc("bench-b", "--needs", ready, "--lose", ready, "--exit-first", "69"));
    await s.waitJob("bench-b", "paused");
    s.setResource("down");
    await s.waitQueue("the baseline is back", (q) => q.installed === "baseline" && !q.current_job);
    await take("s-resource-4-yielded", "", async (p) => {
      await expect(p.locator("[data-card='paused-jobs'] tr[data-job='bench-b'] [data-field='waiting-for']")).toContainText("waiting for harness");
      await p.locator("[data-card='paused-jobs']").scrollIntoViewIfNeeded();
    });
    s.setResource("up");
    await s.waitJobLong("bench-b", 60_000, "done");
    await take("s-resource-3-resumed", "#/job/bench-b", async (p) => {
      await expect(p.locator("[data-field='resource-waits']")).toContainText("after a yield");
      await p.locator("[data-field='resource-waits']").scrollIntoViewIfNeeded();
    });

    // the host does not come up: the job fails with resource_unavailable, the queue goes on
    s.setResource("never");
    await s.submit(doc("bench-c"));
    const c = await s.waitJobLong("bench-c", 120_000, "failed", "done");
    expect(c.error).toBe("resource_unavailable");
    s.setResource("up");
    await take("s-resource-5-unavailable", "#/job/bench-c", async (p) => {
      await expect(p.locator("[data-field='error-detail']")).toContainText("harness");
      await p.locator("[data-field='error-detail']").scrollIntoViewIfNeeded();
    });
  } finally {
    await s.stop();
  }
});

test("screens resources without a wake command", async ({ browser }) => {
  test.setTimeout(600_000);
  mkdirSync(shots, { recursive: true });
  const s = await Daemon.create({ resources: true, noWake: true });
  try {
    s.setResource("down");
    await s.submit({ id: "bench-a", owner: "kaz", priority: 5, server: "baseline", steps: [{ tool: "needy", args: ["exp1", "--spans", "2", "--sleep", "0.1"] }] });
    await s.waitQueue("waiting for the host", (q) => (q.resources?.[0]?.waiting ?? []).length === 1);
    for (const t of themes) for (const z of sizes) {
      const ctx = await browser.newContext({ viewport: { width: z.w, height: z.h }, colorScheme: t });
      const page = await ctx.newPage();
      await page.goto(s.url + "/ui/#/machines");
      await expect(page.locator(".ls-nav")).toContainText("Compute");
      await expect(page.locator("[data-card='resource'] [data-field='resource-wake']")).toContainText("no wake command");
      await expect(page.locator("[data-card='resource'] [data-field='resource-waiting'] li")).toContainText("bench-a");
      await page.waitForTimeout(1200);
      await page.locator("[data-card='resource']").scrollIntoViewIfNeeded();
      await page.evaluate(() => window.scrollTo(0, 0));
      await page.waitForTimeout(500);
      await page.screenshot({ path: `${shots}/s-resource-6-no-wake-${z.n}-${t}.png`, fullPage: true });
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
      await ctx.close();
    }
  } finally {
    await s.stop();
  }
});

// s-usage: the Usage tab, 1440 and 390, light and dark, over made-up reports (the page is given
// them instead of a daemon's numbers, see usagefixtures.ts): s-usage-week (seven ordinary days),
// s-usage-approx (two weeks, the first five rebuilt from job records: hatched bars, the ~ marks
// and the note), s-usage-empty (nothing recorded), s-usage-down (the daemon was down for hours, a
// crash left an approximate end), s-usage-energy (the machine's energy: the kWh column and tile,
// a day with no reading at one end shown as a dash, estimates marked ~).
test("screens usage", async ({ browser }) => {
  test.setTimeout(600_000);
  mkdirSync(shots, { recursive: true });
  const s = await Daemon.create();
  try {
    for (const name of ["week", "approx", "empty", "down", "energy"] as const) {
      const scene = scenes[name]();
      for (const t of themes) for (const z of sizes) {
        const ctx = await browser.newContext({ viewport: { width: z.w, height: z.h }, colorScheme: t });
        const page = await ctx.newPage();
        await page.route("**/v1/usage**", async (route) => {
          const path = new URL(route.request().url()).pathname;
          await route.fulfill({ contentType: "application/json", body: JSON.stringify(path.endsWith("/intervals") ? scene.idle : scene.sum) });
        });
        await page.goto(s.url + "/ui/#/usage");
        await expect(page.locator(".ls-nav")).toContainText("Compute");
        await expect(page.locator("[data-field='usage-range']")).toBeVisible();
        if (name === "empty") await expect(page.locator(".ls-empty")).toContainText("Nothing is recorded");
        else {
          await expect(page.locator("[data-card='usage-tiles']")).toBeVisible();
          await expect(page.locator("[data-card='usage-main'] tbody tr")).toHaveCount(scene.sum.days.length);
        }
        if (name === "approx") await expect(page.locator("[data-field='usage-approx']")).toContainText("approximate");
        if (name === "energy") await expect(page.locator("[data-field='total-energy']")).toBeVisible();
        if (name === "week") await expect(page.locator("[data-field='total-energy']")).toHaveCount(0);
        await page.waitForTimeout(1200);
        await page.evaluate(() => window.scrollTo(0, 0));
        await page.screenshot({ path: `${shots}/s-usage-${name}-${z.n}-${t}.png`, fullPage: true });
        expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
        await ctx.close();
      }
    }
  } finally {
    await s.stop();
  }
});

// s-outputs: the job view's Output panel (outputs.serve on), 1440 and 390, light and dark:
// s-outputs-1-log (a finished step's log, from its end), s-outputs-2-files (the results
// directory: folders, files, a link that is shown and cannot be opened), s-outputs-3-file (a
// result file open), s-outputs-4-follow (a running step's log being followed, with the stop
// button), s-outputs-5-engine (the engine's journal while its engine runs), s-outputs-6-off
// (the same job view on a daemon with outputs off: no panel, no word about it).
test("screens outputs", async ({ browser }) => {
  test.setTimeout(600_000);
  mkdirSync(shots, { recursive: true });
  const s = await Daemon.create({ outputs: true, engine: true });
  const off = await Daemon.create();
  const take = async (d: Daemon, name: string, hash: string, fn?: (p: import("@playwright/test").Page) => Promise<void>) => {
    for (const t of themes) for (const z of sizes) {
      const ctx = await browser.newContext({ viewport: { width: z.w, height: z.h }, colorScheme: t });
      const page = await ctx.newPage();
      await page.goto(d.url + "/ui/" + (hash || "#/machines"));
      await expect(page.locator(".ls-nav")).toContainText("Compute");
      await page.waitForTimeout(1200);
      await fn?.(page);
      await page.waitForTimeout(500);
      await page.screenshot({ path: `${shots}/${name}-${z.n}-${t}.png`, fullPage: true });
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
      await ctx.close();
    }
  };
  const outputs = (p: import("@playwright/test").Page) => p.locator("[data-card='outputs']");
  const tab = (p: import("@playwright/test").Page, name: string) => outputs(p).locator(`void-tabs-trigger[value='${name}']`);
  try {
    // a finished job whose step wrote a longer log, a progress file, an aggregate log and a link
    await s.submit(jobDoc("bench-a", "baseline", 0, "--spans", "3"));
    await s.waitJob("bench-a", "done");
    const dir = join(s.dir, "results", "bench-a");
    const lines = ["loading the model", "model loaded in 41.2 s", ...Array.from({ length: 40 }, (_, i) => `case ${i + 1} of 40: prompt 4096 tokens, 128 generated, ttft 0.${String(300 + i * 7).padStart(3, "0")} s`), "all cases done"];
    writeFileSync(join(dir, "01-fake-exp1.log"), lines.join("\n") + "\n");
    writeFileSync(join(dir, "01-fake-exp1", "progress.json"), JSON.stringify({ done: 40, total: 40, unit: "cases" }, null, 1) + "\n");
    writeFileSync(join(dir, "aggregate.log"), "case,ttft_s,tokens\n" + Array.from({ length: 12 }, (_, i) => `${i + 1},0.${300 + i * 7},128`).join("\n") + "\n");
    symlinkSync(join(dir, "01-fake-exp1"), join(dir, "latest"));
    await take(s, "s-outputs-1-log", "#/job/bench-a", async (p) => {
      await expect(outputs(p).locator("[data-field='step-log']")).toContainText("all cases done");
      await outputs(p).scrollIntoViewIfNeeded();
    });
    await take(s, "s-outputs-2-files", "#/job/bench-a", async (p) => {
      await tab(p, "files").click();
      await expect(outputs(p).locator("[data-field='files-list'] tr[data-entry='latest']")).toHaveAttribute("data-kind", "link");
      await outputs(p).scrollIntoViewIfNeeded();
    });
    await take(s, "s-outputs-3-file", "#/job/bench-a", async (p) => {
      await tab(p, "files").click();
      await outputs(p).locator("tr[data-entry='aggregate.log'] button").click();
      await expect(outputs(p).locator("[data-field='file-view']")).toContainText("ttft_s");
      await outputs(p).scrollIntoViewIfNeeded();
    });

    // a running step is followed; then an engine job whose journal is read
    const hold = join(s.dir, "hold");
    writeFileSync(hold, "");
    await s.submit(jobDoc("bench-b", "baseline", 0, "--spans", "3", "--sleep", "0.2", "--hold", hold));
    await s.waitJob("bench-b", "running");
    const logB = join(s.dir, "results", "bench-b", "01-fake-exp1.log");
    for (let i = 0; i < 50 && !existsSync(logB); i++) await new Promise((r) => setTimeout(r, 100));
    appendFileSync(logB, lines.slice(0, 20).join("\n") + "\n");
    await take(s, "s-outputs-4-follow", "#/job/bench-b", async (p) => {
      await outputs(p).locator("[data-action='log-follow']").click();
      await expect(outputs(p).locator("[data-action='log-stop']")).toBeVisible();
      appendFileSync(logB, `case ${21 + Math.floor(Math.random() * 1000)} of 40: following\n`);
      await expect(outputs(p).locator("[data-field='step-log']")).toContainText("following");
      await outputs(p).scrollIntoViewIfNeeded();
    });
    unlinkSync(hold);
    await s.waitJob("bench-b", "done");

    writeFileSync(join(s.dir, "machine", "engine_log"), ["2030-05-04T10:00:01+0200 engine[1]: loading weights", "2030-05-04T10:00:19+0200 engine[1]: weights loaded, 9.4 GiB", "2030-05-04T10:00:20+0200 engine[1]: listening on 0.0.0.0:8080", "2030-05-04T10:00:41+0200 engine[1]: request 1 done in 1.9 s"].join("\n") + "\n");
    const hold2 = join(s.dir, "hold2");
    writeFileSync(hold2, "");
    await s.submit({ id: "bench-eng", owner: "walk", priority: 5, server: ENGINE_SERVER, steps: [{ tool: "fake", args: ["exp1", "--spans", "3", "--sleep", "0.2", "--hold", hold2] }] });
    await s.waitQueue("the engine runs", (q) => q.engine?.job === "bench-eng" && q.engine?.healthy === true);
    await take(s, "s-outputs-5-engine", "#/job/bench-eng", async (p) => {
      await tab(p, "engine").click();
      await expect(outputs(p).locator("[data-field='engine-log']")).toContainText("weights loaded");
      await outputs(p).scrollIntoViewIfNeeded();
    });
    unlinkSync(hold2);
    await s.waitJob("bench-eng", "done");

    await off.submit(jobDoc("bench-a", "baseline", 0, "--spans", "3"));
    await off.waitJob("bench-a", "done");
    await take(off, "s-outputs-6-off", "#/job/bench-a", async (p) => {
      await expect(p.locator("[data-card='steps']")).toBeVisible();
      await expect(p.locator("[data-card='outputs']")).toHaveCount(0);
    });
  } finally {
    await off.stop();
    await s.stop();
  }
});

// u-machines (two machines, 1440 and 390, light and dark): u-machines-1-overview, the Machines
// screen: this machine with a job running and a reservation, a peer with a job running and one
// pending, and a peer that is down; u-machines-2-peer-queue, the queue page of the peer read
// through this daemon, with the read-only note and the selector on it; u-machines-3-peer-job,
// a job of the peer.
test("screens machines", async ({ browser }) => {
  test.setTimeout(600_000);
  mkdirSync(shots, { recursive: true });
  const periph = await Daemon.create({ name: "periph-box", labels: { role: "peripheral", link: "usb4", gen: "2" } });
  const head = await Daemon.create({ name: "head-box", labels: { role: "head", link: "usb4", "rack": "a1" }, peers: [{ name: "periph", url: periph.url }, { name: "spare", url: "http://127.0.0.1:9", labels: { role: "peripheral", rack: "b2" } }] });
  const alone = await Daemon.create({ name: "alone-box", labels: { role: "head", link: "usb4" } });
  const take = async (name: string, hash: string, base = head.url) => {
    for (const t of themes) for (const z of sizes) {
      const ctx = await browser.newContext({ viewport: { width: z.w, height: z.h }, colorScheme: t });
      const page = await ctx.newPage();
      await page.goto(base + "/ui/" + (hash || "#/machines"));
      await expect(page.locator(".ls-nav")).toContainText("Compute");
      await page.waitForTimeout(1800);
      await page.evaluate(() => window.scrollTo(0, 0));
      await page.screenshot({ path: `${shots}/${name}-${z.n}-${t}.png`, fullPage: true });
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
      await ctx.close();
    }
  };
  try {
    const hold = join(periph.dir, "hold");
    const holdHead = join(head.dir, "hold");
    writeFileSync(hold, "");
    writeFileSync(holdHead, "");
    await periph.submit({ id: "split-run", owner: "kaz", server: "baseline", steps: [{ tool: "fake", args: ["exp1", "--spans", "3", "--sleep", "0.2", "--progress", "yes", "--hold", hold] }] });
    await periph.submit(jobDoc("split-next", "baseline", 0, "--spans", "2"));
    await head.submit({ id: "serve-run", owner: "kaz", server: "baseline", steps: [{ tool: "fake", args: ["exp1", "--spans", "3", "--sleep", "0.2", "--progress", "yes", "--hold", holdHead] }] });
    await head.api("POST", "/v1/queue/reservation", { owner: "kaz", minutes: 90, note: "two-machine run" });
    await periph.waitQueue("split-run running", (q) => q.current_job === "split-run");
    await head.waitQueue("serve-run running", (q) => q.current_job === "serve-run");
    await take("u-machines-1-overview", "#/machines");
    await take("u-machines-4-labels-header", "#/", alone.url);
    await take("u-machines-2-peer-queue", "?machine=periph#/");
    await take("u-machines-3-peer-job", "?machine=periph#/job/split-run");
    unlinkSync(hold);
    unlinkSync(holdHead);
  } finally {
    await head.stop();
    await periph.stop();
    await alone.stop();
  }
});

// t-worker (a job on two machines, 1440 and 390, light and dark): t-worker-1-waiting, the head's
// job page while it waits for the peripheral's lane (the note, the Worker line, the command with
// the worker's address); t-worker-2-queue, the head's queue with that job pending; t-worker-3-running,
// the head's queue while the job runs (the worker line under the headline); t-worker-4-job, the
// running job's page with the worker up; t-worker-5-lease, the peripheral's queue while the lease
// holds its lane; t-worker-6-final, the finished job with the peripheral's account.
test("screens worker", async ({ browser }) => {
  test.setTimeout(600_000);
  mkdirSync(shots, { recursive: true });
  const periph = await Daemon.create({ name: "periph-box", rpcPeriph: true });
  const head = await Daemon.create({ name: "head-box", rpcHead: periph });
  const take = async (name: string, base: string, hash: string) => {
    for (const t of themes) for (const z of sizes) {
      const ctx = await browser.newContext({ viewport: { width: z.w, height: z.h }, colorScheme: t });
      const page = await ctx.newPage();
      await page.goto(base + "/ui/" + (hash || "#/machines"));
      await expect(page.locator(".ls-nav")).toContainText("Compute");
      await page.waitForTimeout(1800);
      await page.evaluate(() => window.scrollTo(0, 0));
      await page.screenshot({ path: `${shots}/${name}-${z.n}-${t}.png`, fullPage: true });
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
      await ctx.close();
    }
  };
  try {
    const hold = join(periph.dir, "hold");
    const holdHead = join(head.dir, "hold");
    writeFileSync(hold, "");
    writeFileSync(holdHead, "");
    await periph.submit({ id: "far-busy", owner: "kaz", server: "baseline", steps: [{ tool: "fake", args: ["exp1", "--spans", "3", "--sleep", "0.2", "--hold", hold] }] });
    await periph.waitQueue("far-busy running", (q) => q.current_job === "far-busy");
    await head.submit({ id: "split-job", owner: "kaz", priority: 5, server: RPC_SERVER, steps: [{ tool: "fake", args: ["exp1", "--spans", "3", "--sleep", "0.2", "--hold", holdHead] }] });
    for (let i = 0; i < 100; i++) {
      const j = await head.api("GET", "/v1/jobs/split-job");
      if (j.run?.worker?.state === "waiting" && j.run.worker.lease) break;
      await new Promise((r) => setTimeout(r, 100));
    }
    await take("t-worker-1-waiting", head.url, "#/job/split-job");
    await take("t-worker-2-queue", head.url, "#/");
    unlinkSync(hold);
    await head.waitQueue("the job runs", (q) => q.current_job === "split-job");
    await take("t-worker-3-running", head.url, "#/");
    await take("t-worker-4-job", head.url, "#/job/split-job");
    await take("t-worker-5-lease", periph.url, "#/");
    unlinkSync(holdHead);
    await head.waitJob("split-job", "done");
    await take("t-worker-6-final", head.url, "#/job/split-job");
  } finally {
    await head.stop();
    await periph.stop();
  }
});

// t-worker-own-lane (1440 and 390, light and dark): the head's job whose worker is already up on
// the peripheral while the head's own lane is busy with another job: the Worker line says it
// waits for its own lane (the page of the job, and the head's queue).
test("screens worker own lane", async ({ browser }) => {
  test.setTimeout(600_000);
  mkdirSync(shots, { recursive: true });
  const periph = await Daemon.create({ name: "periph-box", rpcPeriph: true });
  const head = await Daemon.create({ name: "head-box", rpcHead: periph });
  const take = async (name: string, base: string, hash: string) => {
    for (const t of themes) for (const z of sizes) {
      const ctx = await browser.newContext({ viewport: { width: z.w, height: z.h }, colorScheme: t });
      const page = await ctx.newPage();
      await page.goto(base + "/ui/" + (hash || "#/machines"));
      await expect(page.locator(".ls-nav")).toContainText("Compute");
      await page.waitForTimeout(1800);
      await page.evaluate(() => window.scrollTo(0, 0));
      await page.screenshot({ path: `${shots}/${name}-${z.n}-${t}.png`, fullPage: true });
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
      await ctx.close();
    }
  };
  try {
    const holdHead = join(head.dir, "hold-own");
    writeFileSync(holdHead, "");
    await head.submit({ id: "own-busy", owner: "kaz", priority: 9, server: "baseline", steps: [{ tool: "fake", args: ["exp1", "--spans", "3", "--sleep", "0.2", "--hold", holdHead] }] });
    await head.waitQueue("own-busy running", (q) => q.current_job === "own-busy");
    await head.submit({ id: "split-job", owner: "kaz", priority: 5, server: RPC_SERVER, steps: [{ tool: "fake", args: ["exp1", "--spans", "3", "--sleep", "0.2"] }] });
    for (let i = 0; i < 300; i++) {
      const j = await head.api("GET", "/v1/jobs/split-job");
      if (j.run?.worker?.state === "granted" && j.run.worker.position) break;
      await new Promise((r) => setTimeout(r, 100));
    }
    const j = await head.api("GET", "/v1/jobs/split-job");
    expect(j.run.worker.position).toContain("waiting for own lane");
    await take("t-worker-own-lane-1-job", head.url, "#/job/split-job");
    await take("t-worker-own-lane-2-queue", head.url, "#/");
    unlinkSync(holdHead);
    await head.waitJob("split-job", "done");
  } finally {
    await head.stop();
    await periph.stop();
  }
});

// u-stale: the status shows readings of the machine from an earlier look because the machine is
// slow to answer (the status never waits for it), 1440 and 390, light and dark: u-stale-1-gpu
// (the GPU clocks only), u-stale-2-several (the GPU clocks, the engine's health and the unit file
// check, one of them minutes old). The daemon's answer is edited on its way to the page.
test("screens stale", async ({ browser }) => {
  test.setTimeout(300_000);
  mkdirSync(shots, { recursive: true });
  const s = await Daemon.create({ gpu: true });
  try {
    const scenes = {
      "1-gpu": [{ name: "gpu", age_seconds: 42 }],
      "2-several": [{ name: "gpu", age_seconds: 95 }, { name: "engine", age_seconds: 31 }, { name: "unit", age_seconds: 400 }],
    };
    for (const [name, stale] of Object.entries(scenes)) {
      for (const t of themes) for (const z of sizes) {
        const ctx = await browser.newContext({ viewport: { width: z.w, height: z.h }, colorScheme: t });
        const page = await ctx.newPage();
        await page.route("**/v1/queue**", async (route) => {
          const resp = await route.fetch();
          const q = await resp.json();
          q.stale_reads = stale;
          await route.fulfill({ response: resp, json: q });
        });
        await page.goto(s.url + "/ui/#/machines");
        await expect(page.locator(".ls-nav")).toContainText("Compute");
        const note = page.locator("[data-card='stale-reads']");
        await expect(note).toBeVisible();
        await expect(note).toContainText("the GPU clocks");
        await expect(note).toContainText(stale[0].age_seconds < 120 ? `${stale[0].age_seconds} s old` : "min old");
        await page.waitForTimeout(1200);
        await page.evaluate(() => window.scrollTo(0, 0));
        await page.screenshot({ path: `${shots}/u-stale-${name}-${z.n}-${t}.png`, fullPage: true });
        expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
        await ctx.close();
      }
    }
    // without the field nothing is shown
    const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await ctx.newPage();
    await page.goto(s.url + "/ui/#/machines");
    await expect(page.locator(".ls-nav")).toContainText("Compute");
    await expect(page.locator("[data-card='stale-reads']")).toHaveCount(0);
    await ctx.close();
  } finally {
    await s.stop();
  }
});

// v-gates: CEL gates, 1440 and 390, light and dark. v-gates-1-waiting: a pending job whose start_when is false, the
// note and the Gates panel, and the queue page's pending row; v-gates-2-steps: a failed job with each step's
// gate and its result (pass_when_false, a skipped step); v-gates-3-submit: the submit page's start_when field.
test("screens gates", async ({ browser }) => {
  test.setTimeout(300_000);
  mkdirSync(shots, { recursive: true });
  const s = await Daemon.create();
  try {
    const mem = join(s.dir, "machine", "mem_available_gib");
    writeFileSync(mem, "8");
    await s.submit({ id: "probe", owner: "kaz", server: "baseline", start_when: "machine.memory_available_gib < 10.0", steps: [{ tool: "fake", args: ["exp1", "--spans", "1"] }] });
    await s.waitJobLong("probe", 30_000, "done");
    await s.submit({ id: "needs-memory", owner: "kaz", server: "baseline", start_when: "machine.memory_available_gib > 20.0 && peers['periph'].up", steps: [{ tool: "fake", args: ["exp1", "--spans", "1"] }] });
    await s.submit({
      id: "gated-steps", owner: "kaz", server: "baseline",
      steps: [
        { tool: "fake", args: ["exp1", "--spans", "2"], skip_when: "machine.name == 'nowhere'", pass_when: "result.spans == 2 && result.max.tokens >= 43.0" },
        { tool: "fake", args: ["exp1", "--spans", "1"], skip_when: "steps['01-fake-exp1'].exit_code == 0" },
        { tool: "fake", args: ["exp3", "--spans", "1"], pass_when: "result.max.tokens > 1000.0" },
      ],
    });
    await s.waitJob("gated-steps", "failed");
    await expect.poll(async () => (await s.api("GET", "/v1/jobs/needs-memory")).start_wait?.since, { timeout: 30_000 }).toBeTruthy();
    const scenes: [string, string, (p: import("@playwright/test").Page) => Promise<void>][] = [
      ["v-gates-1-waiting", "#/job/needs-memory", async (p) => { await expect(p.locator("[data-field='start-wait-note']")).toBeVisible(); }],
      ["v-gates-1b-queue", "", async (p) => { await expect(p.locator("[data-field='start-wait']")).toBeVisible(); }],
      ["v-gates-2-steps", "#/job/gated-steps", async (p) => { await expect(p.locator("[data-card='gates']")).toBeVisible(); }],
      ["v-gates-3-submit", "#/submit", async (p) => {
        await p.locator("void-textarea textarea").fill('{"owner":"kaz","steps":[{"tool":"fake","args":["exp1"],"pass_when":"result.spans > 0"}]}');
        await p.locator("[data-field='start-when-input']").fill("machine.queue == 'idle'");
        await p.locator("[data-field='start-when-input']").dispatchEvent("change");
      }],
    ];
    for (const [name, hash, fn] of scenes) {
      for (const t of themes) for (const z of sizes) {
        const ctx = await browser.newContext({ viewport: { width: z.w, height: z.h }, colorScheme: t });
        const page = await ctx.newPage();
        await page.goto(s.url + "/ui/" + (hash || "#/machines"));
        await expect(page.locator(".ls-nav")).toContainText("Compute");
        await fn(page);
        await page.waitForTimeout(800);
        await page.evaluate(() => window.scrollTo(0, 0));
        await page.screenshot({ path: `${shots}/${name}-${z.n}-${t}.png`, fullPage: true });
        expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
        await ctx.close();
      }
    }
  } finally {
    await s.stop();
  }
});

// v-after: start_after, 1440 and 390, light and dark. v-after-1-waiting: a pending job that waits for a job that is
// itself waiting (the job page's note and Waits for list); v-after-1b-queue: the queue page's pending rows;
// v-after-2-cancelled: a job cancelled with dependency_failed after its dependency failed; v-after-3-submit: the field.
test("screens start_after", async ({ browser }) => {
  test.setTimeout(300_000);
  mkdirSync(shots, { recursive: true });
  const s = await Daemon.create();
  try {
    writeFileSync(join(s.dir, "machine", "mem_available_gib"), "8");
    await s.submit({ id: "probe", owner: "kaz", server: "baseline", start_when: "machine.memory_available_gib < 10.0", steps: [{ tool: "fake", args: ["exp1", "--spans", "1"] }] });
    await s.waitJobLong("probe", 30_000, "done"); // the daemon has read the low memory
    await s.submit({ id: "fetch-model", owner: "kaz", server: "baseline", start_when: "machine.memory_available_gib > 20.0", steps: [{ tool: "fake", args: ["exp1", "--spans", "1"] }] });
    await s.submit({ id: "bench-model", owner: "kaz", server: "baseline", start_after: ["fetch-model"], steps: [{ tool: "fake", args: ["exp1", "--spans", "1"] }] });
    await s.submit({ id: "fetch-bad", owner: "kaz", server: "baseline", steps: [{ tool: "fake", args: ["exp1", "--exit", "3"] }] });
    await s.submit({ id: "bench-bad", owner: "kaz", server: "baseline", start_after: ["fetch-bad", "fetch-model"], steps: [{ tool: "fake", args: ["exp1", "--spans", "1"] }] });
    await s.waitJob("bench-bad", "cancelled");
    await s.submit({ id: "report", owner: "kaz", server: "baseline", start_after: ["bench-model"], steps: [{ tool: "fake", args: ["exp1", "--spans", "1"] }] });
    await expect.poll(async () => (await s.api("GET", "/v1/jobs/report")).dependency_wait, { timeout: 30_000 }).toBeTruthy();
    const scenes: [string, string, (p: import("@playwright/test").Page) => Promise<void>][] = [
      ["v-after-1-waiting", "#/job/bench-model", async (p) => { await expect(p.locator("[data-field='dependency-wait-note']")).toBeVisible(); }],
      ["v-after-1b-queue", "", async (p) => { await expect(p.locator("[data-field='dependency-wait']").first()).toBeVisible(); }],
      ["v-after-2-cancelled", "#/job/bench-bad", async (p) => { await expect(p.locator("[data-field='dependencies']")).toBeVisible(); }],
      ["v-after-3-submit", "#/submit", async (p) => {
        await p.locator("void-textarea textarea").fill('{"owner":"kaz","steps":[{"tool":"fake","args":["exp1"]}]}');
        await p.locator("[data-field='start-after-input']").fill("fetch-model, bench-model");
        await p.locator("[data-field='start-after-input']").dispatchEvent("change");
      }],
    ];
    for (const [name, hash, fn] of scenes) {
      for (const t of themes) for (const z of sizes) {
        const ctx = await browser.newContext({ viewport: { width: z.w, height: z.h }, colorScheme: t });
        const page = await ctx.newPage();
        await page.goto(s.url + "/ui/" + (hash || "#/machines"));
        await expect(page.locator(".ls-nav")).toContainText("Compute");
        await fn(page);
        await page.waitForTimeout(800);
        await page.evaluate(() => window.scrollTo(0, 0));
        await page.screenshot({ path: `${shots}/${name}-${z.n}-${t}.png`, fullPage: true });
        expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
        await ctx.close();
      }
    }
  } finally {
    await s.stop();
  }
});

test("screens tiering cold-on-peer", async ({ browser }) => {
  test.setTimeout(300_000);
  mkdirSync(shots, { recursive: true });
  // two machines: laptop's cold storage is on store; a step on laptop whose disk check fails
  // retires a unit to store, which copies it from laptop's fast root with its own command
  const store = await Daemon.create({ tier: true, name: "store" });
  const laptop = await Daemon.create({ tier: true, name: "laptop" });
  const copy = `[fakecopy, "{files_from}", "{src_root}", "{dst_root}"]`;
  const peers = (name: string, url: string) => `peers:\n  accept_workers_from: [127.0.0.1]\n  list:\n    - {name: ${name}, url: "${url}"}\n`;
  const tieringLine = /  tiering: \{.*\}\npeers:\n  accept_workers_from: \[127\.0\.0\.1\]\n/;
  const shotsOf = async (d: Daemon, name: string, fn: (p: import("@playwright/test").Page) => Promise<void>) => {
    for (const t of themes) for (const z of sizes) {
      const ctx = await browser.newContext({ viewport: { width: z.w, height: z.h }, colorScheme: t });
      const page = await ctx.newPage();
      await page.goto(d.url + "/ui/#/disk");
      await expect(page.locator(".ls-nav")).toContainText("Compute");
      await fn(page);
      await page.waitForTimeout(1200);
      await page.evaluate(() => window.scrollTo(0, 0));
      await page.screenshot({ path: `${shots}/${name}-${z.n}-${t}.png`, fullPage: true });
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
      await ctx.close();
    }
  };
  try {
    await store.reconfigure((c) =>
      c.replace(tieringLine, `  tiering: {enabled: true, fast_root: models, cold_root: cold-models, serve: [cold, fast], accept_into: [{peer: laptop, from: [127.0.0.1], copy: ${copy}}]}\n` + peers("laptop", laptop.url)),
    );
    // laptop's fast volume is 2 MiB short of what a step needs (its free space follows the files)
    const want = Math.ceil(100.1 * 2 ** 30);
    const free = JSON.parse(readFileSync(join(laptop.dir, "machine", "disk_free.json"), "utf8"));
    free[`${laptop.dir}/vol-fast`] = { size_bytes: want + 7 * 2 ** 20, dir: `${laptop.dir}/fast-models` };
    writeFileSync(join(laptop.dir, "machine", "disk_free.json"), JSON.stringify(free));
    const old = new Date(Date.now() - 2 * 86_400_000); // unchanged for longer than settle_min
    for (const f of ["example-model-mini/Example-Model-Mini-Q4_K_M.gguf", "bge-m3/model.safetensors"]) utimesSync(join(laptop.dir, "fast-models", f), old, new Date(old.getTime() + (f.startsWith("bge") ? 60_000 : 0)));
    await laptop.reconfigure((c) => c.replace(tieringLine, `  tiering: {enabled: true, fast_root: models, serve: [fast], cold: {peer: store, copy: ${copy}}}\n` + peers("store", store.url)));
    const holdRun = join(store.dir, "machine", "hold.run");
    writeFileSync(holdRun, ""); // store's copy waits, so the move is seen while it runs
    await laptop.submit({ id: "needs-room", owner: "kaz", priority: 5, steps: [{ tool: "build", disk: { volume: "fast", expect_gib: 0.1 }, args: ["exp1"] }] });
    await expect(async () => {
      const d = await store.api("GET", "/v1/disk");
      expect(d.tiering.intakes?.[0]?.state).toBe("copying");
    })
      .toPass({ timeout: 30_000 })
      .catch(async (e) => {
        const job = await laptop.api("GET", "/v1/jobs/needs-room");
        const disk = await laptop.api("GET", "/v1/disk");
        throw new Error(`${e}\nlaptop's job: ${JSON.stringify({ state: job.state, error: job.error, detail: job.run?.error_detail, moves: job.run?.moves })}\nlaptop's tiering: ${JSON.stringify(disk.tiering)}`);
      });
    await shotsOf(store, "t-tier-7-intake", async (p) => {
      await expect(p.locator("[data-field='tiering-intake'][data-state='copying']")).toContainText("example-model-mini from laptop into cold storage: copying");
    });
    unlinkSync(holdRun);
    await laptop.waitJob("needs-room", "done");
    await shotsOf(laptop, "t-tier-6-cold-peer", async (p) => {
      const card = p.locator("[data-card='disk-tiering']");
      await expect(card).toContainText("models → store's cold storage");
      await expect(card.locator("[data-field='tiering-words']")).toContainText("Cold storage is on store");
      await expect(card.locator("tr[data-move='example-model-mini'][data-direction='retire']")).toContainText("retired to store's cold storage");
      // store copied all of it, so the move says no "nothing copied" and records the bytes
      await expect(card.locator("tr[data-move='example-model-mini'][data-direction='retire']")).not.toHaveAttribute("data-copied", "");
      await expect(card.locator("tr[data-move='example-model-mini'][data-direction='retire']")).not.toContainText("nothing copied");
    });
    await shotsOf(store, "t-tier-8-intake-done", async (p) => {
      const card = p.locator("[data-card='disk-tiering']");
      await expect(card.locator("[data-field='tiering-intake'][data-state='done']")).toContainText("example-model-mini from laptop into cold storage: done");
      await expect(card.locator("tr[data-move='example-model-mini'][data-direction='intake']")).toContainText("taken into cold storage from laptop");
    });
    expect(existsSync(join(store.dir, "cold-models", "example-model-mini", "Example-Model-Mini-Q4_K_M.gguf"))).toBe(true);
    expect(existsSync(join(laptop.dir, "fast-models", "example-model-mini"))).toBe(false);
  } finally {
    await laptop.stop();
    await store.stop();
  }
});

test("screens tiering preview", async ({ browser }) => {
  test.setTimeout(120_000);
  mkdirSync(shots, { recursive: true });
  // tiering off with both roots set: the Disk tab previews what it would do (t-tier-5-preview, 1440 and 390, light and dark:
  // the units in retire order, the ones kept with their reason, nothing moved)
  const tr = await Daemon.create({ tier: true, tierOff: true });
  try {
    const old = new Date(Date.now() - 3 * 86_400_000);
    utimesSync(join(tr.dir, "fast-models/example-model-mini/Example-Model-Mini-Q4_K_M.gguf"), old, old);
    utimesSync(join(tr.dir, "fast-models/bge-m3/model.safetensors"), old, old);
    mkdirSync(join(tr.dir, "fast-models/fresh-download"), { recursive: true });
    writeFileSync(join(tr.dir, "fast-models/fresh-download/model.gguf"), Buffer.alloc(2 * 1024 * 1024, 3));
    for (const t of themes) for (const z of sizes) {
      const ctx = await browser.newContext({ viewport: { width: z.w, height: z.h }, colorScheme: t });
      const page = await ctx.newPage();
      await page.goto(tr.url + "/ui/#/disk");
      await expect(page.locator(".ls-nav")).toContainText("Compute");
      const card = page.locator("[data-card='disk-tiering']");
      await expect(card).toContainText("Tiering is off");
      await expect(card.locator("[data-field='tiering-warning']").filter({ hasText: "keep entry" })).toBeVisible();
      await expect(card.locator("tr[data-unit='example-model-mini'][data-order='1']")).toBeVisible();
      await expect(card.locator("tr[data-unit='bge-m3']")).toContainText("named in disk.tiering.keep");
      await expect(card.locator("tr[data-unit='fresh-download']")).toContainText("changed in the last");
      await page.waitForTimeout(1200);
      await page.evaluate(() => window.scrollTo(0, 0));
      await page.screenshot({ path: `${shots}/t-tier-5-preview-${z.n}-${t}.png`, fullPage: true });
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
      await ctx.close();
    }
    expect(existsSync(join(tr.dir, "fast-models/example-model-mini/Example-Model-Mini-Q4_K_M.gguf"))).toBe(true);
    expect(existsSync(join(tr.dir, "cold-models/example-model-mini"))).toBe(false);
  } finally {
    await tr.stop();
  }
});

test("screens tiering", async ({ browser }) => {
  test.setTimeout(300_000);
  mkdirSync(shots, { recursive: true });
  // tiering: a job whose models are in cold storage, while they are copied back (the copy is held),
  // the same job done with its moves, and the Disk tab with the tiering panel
  const tr = await Daemon.create({ tier: true });
  const shotsTier = async (name: string, hash: string, fn?: (p: import("@playwright/test").Page) => Promise<void>) => {
    for (const t of themes) for (const z of sizes) {
      const ctx = await browser.newContext({ viewport: { width: z.w, height: z.h }, colorScheme: t });
      const page = await ctx.newPage();
      await page.goto(tr.url + "/ui/" + (hash || "#/machines"));
      await expect(page.locator(".ls-nav")).toContainText("Compute");
      await fn?.(page);
      await page.waitForTimeout(1200);
      await page.evaluate(() => window.scrollTo(0, 0));
      await page.screenshot({ path: `${shots}/${name}-${z.n}-${t}.png`, fullPage: true });
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
      await ctx.close();
    }
  };
  try {
    const holdCopy = join(tr.dir, "machine", "hold.copy");
    writeFileSync(holdCopy, "");
    const server = { ...ENGINE_SERVER, flags: { ...ENGINE_SERVER.flags, "--model": "Qwen3.5-27B-Instruct/Q4_K_M.gguf", "-md": "Qwen3.5-27B-Instruct/draft-Q8_0.gguf" } };
    await tr.submit({ id: "cold-run", owner: "kaz", priority: 5, server, steps: [{ tool: "fake", args: ["exp1", "--spans", "3", "--sleep", "0.2"] }] });
    await expect(async () => {
      const j = await tr.api("GET", "/v1/jobs/cold-run");
      expect(j.run.staging?.total_bytes).toBeGreaterThan(0);
      expect(j.run.staging?.done_bytes).toBeGreaterThan(0); // the copy has written what it copies; it waits for the hold
    }).toPass({ timeout: 30_000 });
    await shotsTier("t-tier-1-staging", "#/job/cold-run", async (p) => {
      await expect(p.locator("[data-field='staging-note']")).toContainText("staging Qwen3.5-27B-Instruct from cold storage");
      await expect(p.locator("[data-field='staging-words']")).toContainText("MiB of");
    });
    unlinkSync(holdCopy);
    await tr.waitJob("cold-run", "done");
    await shotsTier("t-tier-2-moves", "#/job/cold-run", async (p) => {
      await expect(p.locator("[data-card='model-moves'] tr[data-move='Qwen3.5-27B-Instruct'][data-direction='stage']")).toBeVisible();
      await expect(p.locator("[data-field='staging-note']")).toHaveCount(0);
    });
    // a peer holds a unit while it copies it (the call is the peer's, from an address of peers.accept_workers_from)
    const hold = await tr.api("POST", "/v1/tier/holds", { root: "fast", unit: "example-model-mini" });
    await shotsTier("t-tier-3-disk", "#/disk", async (p) => {
      await expect(p.locator("[data-card='disk-tiering']")).toBeVisible();
      await expect(p.locator("[data-field='tiering-hold']")).toContainText("held by");
      await expect(p.locator("[data-field='tiering-hold']")).toContainText("for staging");
      await expect(p.locator("[data-card='disk-tiering'] tr[data-move='Qwen3.5-27B-Instruct']")).toBeVisible();
      await expect(p.locator("[data-card='disk-tiering'] [data-field='tiering-units-words']")).toContainText("retired only when a step's disk check");
      await expect(p.locator("[data-card='disk-tiering'] tr[data-unit='example-model-mini']")).toContainText("held by a peer for staging");
      await expect(p.locator("[data-card='disk-tiering'] tr[data-unit]")).not.toHaveCount(0);
    });
    await tr.api("DELETE", "/v1/tier/holds/" + hold.id);
    // a job whose model is nowhere fails with model_missing and the detail names it
    await tr.submit({ id: "ghost-run", owner: "kaz", priority: 5, server: { ...server, flags: { ...server.flags, "--model": "Ghost-Model/missing.gguf", "-md": undefined } }, steps: [{ tool: "fake", args: ["exp1"] }] });
    await tr.waitJob("ghost-run", "failed");
    await shotsTier("t-tier-4-missing", "#/job/ghost-run", async (p) => {
      await expect(p.locator("body")).toContainText("model_missing");
    });
  } finally {
    await tr.stop();
  }
});

test("screens builds", async ({ browser }) => {
  test.setTimeout(300_000);
  mkdirSync(shots, { recursive: true });
  const s = await Daemon.create({ builds: true });
  const shotsOf = async (hash: string, name: string, fn: (p: import("@playwright/test").Page) => Promise<void>) => {
    for (const t of themes) for (const z of sizes) {
      const ctx = await browser.newContext({ viewport: { width: z.w, height: z.h }, colorScheme: t });
      const page = await ctx.newPage();
      await page.goto(s.url + "/ui/" + (hash || "#/machines"));
      await expect(page.locator(".ls-nav")).toContainText("Compute");
      await fn(page);
      await page.waitForTimeout(1200);
      await page.evaluate(() => window.scrollTo(0, 0));
      await page.screenshot({ path: `${shots}/${name}-${z.n}-${t}.png`, fullPage: true });
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
      await ctx.close();
    }
  };
  try {
    const hold = join(s.dir, "hold");
    const quietHold = join(s.dir, "quiet-hold");
    writeFileSync(hold, "");
    writeFileSync(quietHold, "");
    // a build runs (24 GiB of the 60 usable, with Gufo's 16); a second one does not fit beside it
    // and waits, and a quiet job waits for the running build
    await s.api("POST", "/v1/jobs", { id: "app-server-main", owner: "kaz", build: { profile: "app", repo: "demo", ref: "main", params: { package: "server" } } });
    await s.waitJob("app-server-main", "running");
    await s.api("POST", "/v1/jobs", { id: "app-cli-main", owner: "ci", build: { profile: "app", repo: "demo", ref: "main" } });
    await s.submit({ id: "bench-quiet", owner: "kaz", quiet: true, server: "baseline", steps: [{ tool: "fake", args: ["exp1", "--spans", "1", "--hold", quietHold] }] });
    await shotsOf("", "b-builds-1-quiet-waits", async (p) => {
      await expect(p.locator("[data-card='build-runs'] tr[data-lane='build']")).toHaveCount(1);
      await expect(p.locator("[data-card='pending'] tr[data-job='bench-quiet'] [data-field='hold']")).toHaveText("waiting for quiet: 1 build running");
      await expect(p.locator("[data-card='pending'] tr[data-job='app-cli-main'] [data-field='hold']")).toContainText("waiting");
      await expect(p.locator("[data-card='memory-claims'] [data-field='memory-words']")).toHaveText("Gufo 16 · 1 build 24 · free 20 · reserved 4 GiB");
    });
    unlinkSync(hold);
    await s.waitJob("app-server-main", "done");
    await s.waitJob("bench-quiet", "running");
    await s.api("POST", "/v1/jobs", { id: "app-server-next", owner: "ci", build: { profile: "app", repo: "demo", ref: "main", params: { package: "server" } } });
    await shotsOf("", "b-builds-2-held", async (p) => {
      await expect(p.locator("[data-card='builds'] [data-field='builds-held']")).toHaveText("builds held: quiet job bench-quiet");
      await expect(p.locator("[data-card='pending'] tr[data-job='app-cli-main'] [data-field='hold']")).toHaveText("waiting: builds held while quiet job bench-quiet runs");
    });
    unlinkSync(quietHold);
    await s.waitJob("bench-quiet", "done");
    await s.waitJob("app-cli-main", "done");
    await s.waitJob("app-server-next", "done");
    await shotsOf("#/job/app-server-main", "b-builds-3-job", async (p) => {
      await expect(p.locator("[data-card='build'] tr[data-artifact='target/release/server'] [data-action='download-artifact']")).toBeVisible();
    });
    await shotsOf("#/job/app-server-next", "b-builds-4-job-reused", async (p) => {
      await expect(p.locator("[data-card='build'] [data-field='build-workspace']")).toContainText("kept from an earlier build");
    });
  } finally {
    await s.stop();
  }
});

test("screens cluster", async ({ browser }) => {
  test.setTimeout(300_000);
  mkdirSync(shots, { recursive: true });
  const m1 = await Daemon.create({ builds: true, name: "build-a", accept: true, cluster: "  role: member\n" });
  const m2 = await Daemon.create({ builds: true, name: "build-b", accept: true, cluster: "  role: member\n" });
  const head = await Daemon.create({
    name: "head",
    peers: [
      { name: "build-a", url: m1.url },
      { name: "build-b", url: m2.url },
    ],
    cluster: "  role: head\n  members: [build-a, build-b]\n  poll_s: 1\n  place_builds: true\n",
  });
  const shotsOf = async (d: Daemon, hash: string, name: string, fn: (p: import("@playwright/test").Page) => Promise<void>) => {
    for (const t of themes) for (const z of sizes) {
      const ctx = await browser.newContext({ viewport: { width: z.w, height: z.h }, colorScheme: t });
      const page = await ctx.newPage();
      await page.goto(d.url + "/ui/" + (hash || "#/machines"));
      await expect(page.locator(".ls-nav")).toContainText("Compute");
      await fn(page);
      await page.waitForTimeout(1200);
      await page.evaluate(() => window.scrollTo(0, 0));
      await page.screenshot({ path: `${shots}/${name}-${z.n}-${t}.png`, fullPage: true });
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
      await ctx.close();
    }
  };
  const cluster = async (id: string) => ((await head.api("GET", `/v1/jobs/${id}`)) as { run: { cluster?: { member?: string; waiting?: string } } }).run.cluster;
  const until = async (what: string, ok: () => Promise<boolean>) => {
    for (let i = 0; i < 300; i++) {
      if (await ok()) return;
      await new Promise((r) => setTimeout(r, 100));
    }
    throw new Error(`never: ${what}`);
  };
  try {
    for (const m of [m1, m2]) writeFileSync(join(m.dir, "hold"), "");
    // two builds, one on each member (each has room for one beside Gufo), a third waits on the head
    await head.api("POST", "/v1/jobs", { id: "app-server-main", owner: "kaz", build: { profile: "app", repo: "demo", ref: "main", params: { package: "server" } } });
    await until("app-server-main placed", async () => !!(await cluster("app-server-main"))?.member);
    await head.api("POST", "/v1/jobs", { id: "app-cli-main", owner: "ci", build: { profile: "app", repo: "demo", ref: "main" } });
    await until("app-cli-main placed", async () => !!(await cluster("app-cli-main"))?.member);
    await head.api("POST", "/v1/jobs", { id: "app-cli-next", owner: "ci", build: { profile: "app", repo: "demo", ref: "main" } });
    await until("app-cli-next says why it waits", async () => ((await cluster("app-cli-next"))?.waiting ?? "").includes("build-b ("));
    await m1.waitJob("app-server-main.p1", "running");
    await m2.waitJob("app-cli-main.p1", "running");
    await until("the head reads both running", async () => {
      const q = (await head.api("GET", "/v1/queue")) as { cluster?: { placed: { member_state?: string }[] } };
      return (q.cluster?.placed ?? []).filter((e) => e.member_state === "running").length === 2;
    });
    await shotsOf(head, "", "c-cluster-1-queue", async (p) => {
      await expect(p.locator("[data-card='cluster'] tr[data-cluster='placed']")).toHaveCount(2);
      await expect(p.locator("[data-card='cluster'] tr[data-job='app-server-main'] [data-field='member-job']")).toHaveText("app-server-main.p1");
      await expect(p.locator("[data-card='cluster'] tr[data-job='app-cli-next'] [data-field='cluster-waiting']")).toContainText("not enough room");
      await expect(p.locator("[data-card='cluster-members'] [data-field='member-room'][data-up='true']")).toHaveCount(2);
    });
    await shotsOf(head, "#/job/app-server-main", "c-cluster-2-head-job", async (p) => {
      await expect(p.locator("[data-card='cluster-job'] [data-field='cluster-member']")).toContainText("build-a");
      await expect(p.locator("[data-card='cluster-job'] [data-field='cluster-member-state']")).toContainText("running");
      await expect(p.locator("[data-field='cluster-lane']")).toBeVisible();
      await expect(p.locator("[data-card='document']")).toHaveCount(0);
    });
    await shotsOf(head, "#/job/app-cli-next", "c-cluster-3-waiting-job", async (p) => {
      await expect(p.locator("[data-card='cluster-job'] [data-field='cluster-waiting']")).toContainText("no member can start it now");
    });
    await shotsOf(m1, "#/job/app-server-main.p1", "c-cluster-4-member-job", async (p) => {
      await expect(p.locator("[data-field='placed-by-job']")).toHaveText("head/app-server-main");
    });
    for (const m of [m1, m2]) unlinkSync(join(m.dir, "hold"));
    await head.waitJob("app-cli-next", "done");
  } finally {
    await head.stop();
    await m1.stop();
    await m2.stop();
  }
});

test("screens cluster job", async ({ browser }) => {
  test.setTimeout(300_000);
  mkdirSync(shots, { recursive: true });
  const m1 = await Daemon.create({ name: "build-a", accept: true, cluster: "  role: member\n" });
  const m2 = await Daemon.create({ name: "build-b", accept: true, cluster: "  role: member\n" });
  const head = await Daemon.create({
    name: "head",
    peers: [
      { name: "build-a", url: m1.url },
      { name: "build-b", url: m2.url },
    ],
    cluster: "  role: head\n  members: [build-a, build-b]\n  poll_s: 1\n",
  });
  const shotsOf = async (d: Daemon, hash: string, name: string, fn: (p: import("@playwright/test").Page) => Promise<void>) => {
    for (const t of themes) for (const z of sizes) {
      const ctx = await browser.newContext({ viewport: { width: z.w, height: z.h }, colorScheme: t });
      const page = await ctx.newPage();
      await page.goto(d.url + "/ui/" + (hash || "#/machines"));
      await expect(page.locator(".ls-nav")).toContainText("Compute");
      await fn(page);
      await page.waitForTimeout(1200);
      await page.evaluate(() => window.scrollTo(0, 0));
      await page.screenshot({ path: `${shots}/${name}-${z.n}-${t}.png`, fullPage: true });
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
      await ctx.close();
    }
  };
  const hold = async () => ((await head.api("GET", "/v1/jobs/train-all")) as { run: { hold?: { phase: string; members: { member: string; state: string; waiting?: string }[] } } }).run.hold;
  const until = async (what: string, ok: () => Promise<boolean>) => {
    for (let i = 0; i < 300; i++) {
      if (await ok()) return;
      await new Promise((r) => setTimeout(r, 100));
    }
    throw new Error(`never: ${what}`);
  };
  try {
    const busy = join(m1.dir, "busy");
    const cjHold = join(head.dir, "cj-hold");
    writeFileSync(busy, "");
    writeFileSync(cjHold, "");
    await m1.api("POST", "/v1/jobs", { id: "eval-local", owner: "kaz", server: "baseline", steps: [{ tool: "fake", args: ["exp1", "--spans", "1", "--hold", busy] }] });
    await m1.waitJob("eval-local", "running");
    await head.api("POST", "/v1/jobs", { id: "train-all", owner: "kaz", place: { cluster: true }, server: "baseline", steps: [{ tool: "fake", args: ["exp1", "--spans", "1", "--hold", cjHold] }] });
    await until("build-b holds, build-a drains", async () => {
      const h = await hold();
      return !!h && h.members.length === 2 && h.members[1].state === "granted" && (h.members[0].waiting ?? "").includes("main job eval-local");
    });
    await head.api("POST", "/v1/jobs", { id: "bench-next", owner: "ci", place: {}, server: "baseline", steps: [{ tool: "fake", args: ["exp1", "--spans", "1"] }] });
    await m1.api("POST", "/v1/jobs", { id: "eval-later", owner: "ci", server: "baseline", steps: [{ tool: "fake", args: ["exp1", "--spans", "1"] }] });
    await until("the job to place waits for the drain", async () => {
      const q = (await head.api("GET", "/v1/queue")) as { cluster?: { unplaced: { waiting?: string }[] } };
      return (q.cluster?.unplaced ?? []).some((e) => e.waiting === "draining for cluster job train-all");
    });
    await shotsOf(head, "", "d-clusterjob-1-draining", async (p) => {
      await expect(p.locator("[data-card='cluster'] [data-card='cluster-job']")).toHaveAttribute("data-phase", "draining");
      await expect(p.locator("[data-card='cluster'] [data-member-hold='build-b']")).toHaveAttribute("data-state", "granted");
      await expect(p.locator("[data-card='cluster'] [data-member-hold='build-a'] [data-field='member-hold']")).toContainText("main job eval-local");
      await expect(p.locator("[data-card='cluster'] tr[data-job='bench-next'] [data-field='cluster-waiting']")).toHaveText("draining for cluster job train-all");
    });
    await shotsOf(m1, "", "d-clusterjob-2-member-held", async (p) => {
      await expect(p.locator("[data-field='held-for']")).toContainText("held for cluster job head/train-all");
    });
    unlinkSync(busy);
    await head.waitJob("train-all", "running");
    await shotsOf(head, "#/job/train-all", "d-clusterjob-3-held", async (p) => {
      await expect(p.locator("[data-card='cluster-hold'] [data-card='cluster-job']")).toHaveAttribute("data-phase", "held");
    });
    unlinkSync(cjHold);
    await head.waitJob("train-all", "done");
    await m1.waitJob("eval-later", "done");
  } finally {
    await head.stop();
    await m1.stop();
    await m2.stop();
  }
});

test("screens cluster links", async ({ browser }) => {
  test.setTimeout(300_000);
  mkdirSync(shots, { recursive: true });
  // the head's link graph (e-clusterlinks-1-graph): build-b is back to back with the head on two links, build-a
  // is linked to each; a cluster job that asks for two machines holds build-b only (the faster pair), and
  // build-a's own job runs on (e-clusterlinks-2-job: the job's view with the reason)
  const m1 = await Daemon.create({ name: "build-a", accept: true, cluster: "  role: member\n" });
  const m2 = await Daemon.create({ name: "build-b", accept: true, cluster: "  role: member\n" });
  const links = `  links:
    - machines: [head, build-b]
      links:
        - {name: rear, addresses: [192.0.2.1, 192.0.2.2], rdma_gbps: 42.1, ip_gbps: 30.3, measured_at: 2026-12-05}
        - {name: front, addresses: [192.0.2.5, 192.0.2.6], rails: 2, rdma_gbps: 37.3, measured_at: 2026-12-06}
    - machines: [head, build-a]
      links:
        - {name: side, addresses: [198.51.100.1, 198.51.100.2], ip_gbps: 9.4, measured_at: 2026-12-06}
    - machines: [build-a, build-b]
      links:
        - {addresses: [203.0.113.1, 203.0.113.2]}
`;
  const head = await Daemon.create({
    name: "head",
    peers: [
      { name: "build-a", url: m1.url },
      { name: "build-b", url: m2.url },
    ],
    cluster: "  role: head\n  members: [build-a, build-b]\n  poll_s: 1\n" + links,
  });
  const shotsOf = async (d: Daemon, hash: string, name: string, fn: (p: import("@playwright/test").Page) => Promise<void>) => {
    for (const t of themes) for (const z of sizes) {
      const ctx = await browser.newContext({ viewport: { width: z.w, height: z.h }, colorScheme: t });
      const page = await ctx.newPage();
      await page.goto(d.url + "/ui/" + (hash || "#/machines"));
      await expect(page.locator(".ls-nav")).toContainText("Compute");
      await fn(page);
      await page.waitForTimeout(1200);
      await page.evaluate(() => window.scrollTo(0, 0));
      await page.screenshot({ path: `${shots}/${name}-${z.n}-${t}.png`, fullPage: true });
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
      await ctx.close();
    }
  };
  try {
    const busy = join(m1.dir, "busy");
    const cjHold = join(head.dir, "cj-hold");
    writeFileSync(busy, "");
    writeFileSync(cjHold, "");
    await m1.api("POST", "/v1/jobs", { id: "eval-local", owner: "kaz", server: "baseline", steps: [{ tool: "fake", args: ["exp1", "--spans", "1", "--hold", busy] }] });
    await m1.waitJob("eval-local", "running");
    await head.api("POST", "/v1/jobs", { id: "train-two", owner: "kaz", place: { cluster: true, machines: 2 }, server: "baseline", steps: [{ tool: "fake", args: ["exp1", "--spans", "1", "--hold", cjHold] }] });
    await head.waitJob("train-two", "running");
    await shotsOf(head, "", "e-clusterlinks-1-graph", async (p) => {
      const graph = p.locator("[data-card='cluster'] [data-card='cluster-links']");
      await expect(graph.locator("tr[data-pair='head-build-b']")).toHaveCount(2);
      await expect(graph.locator("tr[data-pair='head-build-b'][data-link='rear'] [data-field='link-rate']")).toContainText("42.1 Gb/s rdma · 30.3 Gb/s ip");
      await expect(graph.locator("tr[data-pair='build-a-build-b'] [data-field='link-rate']")).toContainText("not measured");
      await expect(p.locator("[data-card='cluster'] [data-field='cluster-job-reason']")).toHaveText("member build-b: bottleneck 79.4 Gb/s rdma (2 links)");
      await expect(graph.locator("tr[data-pair='head-build-b'] [data-field='pair-total']")).toHaveText("79.4 Gb/s rdma (2 links)");
      await expect(p.locator("[data-card='cluster'] [data-member-hold]")).toHaveCount(1);
    });
    await shotsOf(head, "#/job/train-two", "e-clusterlinks-2-job", async (p) => {
      await expect(p.locator("[data-card='cluster-hold'] [data-card='cluster-job']")).toHaveAttribute("data-phase", "held");
      await expect(p.locator("[data-card='cluster-hold']")).toContainText("needs 2 machines");
    });
    // build-a was never held: its own job still runs
    expect(((await m1.api("GET", "/v1/jobs/eval-local")) as { state: string }).state).toBe("running");
    unlinkSync(cjHold);
    await head.waitJob("train-two", "done");
    unlinkSync(busy);
    await m1.waitJob("eval-local", "done");
  } finally {
    await head.stop();
    await m1.stop();
    await m2.stop();
  }
});
