// Screenshots for review, not part of the normal suite: the GPU clocks page states at two sizes,
// light and dark, 16 PNGs in e2e/screenshots/ (or NEXUS_SHOTS). Run it with "mise run screens"
// after a UI change, then open every picture. Sets: a-pinned-running (a pinned step running, the
// background lane and a stalled badge), b-idle (feature on, nothing running), c-job-ab (a finished
// A/B job), d-narrow-figures (the five-figure grid; look at the 390 files).
import { mkdirSync, unlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { expect, test } from "@playwright/test";
import { Daemon, jobDoc } from "./daemon";

const shots = process.env.NEXUS_SHOTS ?? "e2e/screenshots";
const sizes = [{ n: "1440", w: 1440, h: 900 }, { n: "390", w: 390, h: 844 }];
const themes = ["light", "dark"] as const;

test("screens", async ({ browser }) => {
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
    await take("d-narrow-figures", "", async (p) => { await p.locator(".ls-figures").scrollIntoViewIfNeeded(); });
    unlinkSync(hold);
    await s.waitJob("pinned-run", "done");
    await s.waitJob("next-up", "done");
    await s.submit({ id: "ab", owner: "kaz", server: "baseline", steps: [
      { tool: "fake", args: ["exp1", "--spans", "6", "--sleep", "0.5"], gpu_clocks: { mclk: 1000, fclk: [1000, 1600] } },
      { tool: "fake", args: ["exp1", "--spans", "3", "--sleep", "0.5"], gpu_clocks: "auto" } ] });
    await s.waitJob("ab", "done");
    await take("c-job-ab", "#/job/ab");
  } finally {
    await s.stop();
  }
});
