// Screenshots for review, not part of the normal suite: the GPU clocks page states at two sizes,
// light and dark, 16 PNGs in e2e/screenshots/ (or NEXUS_SHOTS). Run it with "mise run screens"
// after a UI change, then open every picture. Sets: a-pinned-running (a pinned step running, the
// background lane and a stalled badge), b-idle (feature on, nothing running), c-job-ab (a finished
// A/B job), e-* (a long variant
// running: the Gufo figure shut and open, the GPU row with live values and "clocks unreadable"),
// f-* (the background row with no usable progress and with a size), g-long-history (125 finished jobs), k-* (the server journal line: load, no load, error), m-states (8 states with one installed: the States tab, and with the Apply confirmation open).
import { mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { expect, test } from "@playwright/test";
import { Daemon, LONG_VARIANT, jobDoc } from "./daemon";

const shots = process.env.NEXUS_SHOTS ?? "e2e/screenshots";
const sizes = [{ n: "1440", w: 1440, h: 900 }, { n: "390", w: 390, h: 844 }];
const themes = ["light", "dark"] as const;

test("screens", async ({ browser }) => {
  test.setTimeout(400_000);
  mkdirSync(shots, { recursive: true });
  const s = await Daemon.create({ gpu: true, stallMinutes: 0.05 });
  const take = async (name: string, hash = "", fn?: (p: import("@playwright/test").Page) => Promise<void>) => {
    for (const t of themes) for (const z of sizes) {
      const ctx = await browser.newContext({ viewport: { width: z.w, height: z.h }, colorScheme: t });
      const page = await ctx.newPage();
      await page.goto(s.url + "/ui/" + hash);
      await expect(page.locator("void-nav-bar")).toContainText("nexus");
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
    await s.submit({ id: "bgrun", owner: "kaz", lane: "background", steps: [{ tool: "fake", args: ["exp1", "--spans", "3", "--sleep", "0.2", "--progress", "yes", "--hold", hold] }] });
    await s.submit({ id: "bgwait", owner: "kaz", lane: "background", steps: [{ tool: "fake", args: ["exp1", "--spans", "1"] }] });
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

    // a main job paused with the server held: the main lane is held
    await s.submit({ id: "holder", owner: "kaz", server: LONG_VARIANT, steps: [{ tool: "fake", args: ["exp1", "--spans", "30", "--sleep", "0.3", "--progress", "yes"] }] });
    await s.waitQueue("holder reports progress", (q) => q.current_job === "holder" && q.progress?.report?.done > 0);
    await s.api("POST", "/v1/jobs/holder/pause");
    await s.waitJob("holder", "paused");
    await s.submit(jobDoc("waits-for-holder", "baseline", 0, "--spans", "2"));
    await take("i-main-lane-held");
    await s.api("POST", "/v1/jobs/holder/cancel");
    await s.api("POST", "/v1/jobs/waits-for-holder/cancel");
    await s.seedFinished(125);
    await take("g-long-history");

    // eight states, one installed: the table, and the Apply confirmation
    const mk = [
      ["inkling-1m", "Inkling 2 Mini Q4 · 1 agent x 1M context · Gufo on port 8080, model name inkling-2-mini · flash attention on", 1, 1048576],
      ["inkling-4x", "Inkling 2 Mini Q4 · 4 agents x 256K context · Gufo on port 8080, model name inkling-2-mini · flash attention on", 4, 262144],
      ["qwen27b-max", "Qwen 3.5 27B Q8 · 1 agent x 512K context · Gufo on port 8081, model name qwen-27b · flash attention on", 1, 524288],
      ["qwen27b-4x", "Qwen 3.5 27B Q8 · 4 agents x 128K context · Gufo on port 8081, model name qwen-27b · flash attention on", 4, 131072],
      ["deepseek41-4x", "DeepSeek 4.1 Flash Q4 · 4 agents x 128K context · Gufo on port 8082, model name deepseek-41 · flash attention on", 4, 131072],
      ["deepseek41-max", "DeepSeek 4.1 Flash Q4 · 1 agent x 1M context · Gufo on port 8082, model name deepseek-41 · flash attention on", 1, 1048576],
      ["flashnext-4x", "Flash Next Q4 · 4 agents x 192K context · Gufo on port 8083, model name flash-next · flash attention on", 4, 196608],
      ["flashnext-max", "Flash Next Q4 · 1 agent x 768K context · Gufo on port 8083, model name flash-next · flash attention on", 1, 786432],
    ] as const;
    for (const [name, description, slots, context] of mk)
      await s.api("PUT", `/v1/states/${name}?by=screens`, { description, server: { flags: { "--sessions": String(slots), "--context": String(context) } } });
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
    await take("m-states-apply", "#/states", async (p) => {
      await reachable(p);
      await p.locator("tr[data-state-name='deepseek41-max'] [data-action='apply']").click();
      await expect(p.locator("[data-field='state-description']")).toContainText("DeepSeek 4.1 Flash");
      await p.waitForTimeout(500);
    });
  } finally {
    await s.stop();
  }
});
