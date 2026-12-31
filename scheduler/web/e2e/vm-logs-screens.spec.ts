// Review screenshots of the MicroVMs page: the list, a VM with its live log, and a long list
// (1440x900 and 390x844, light and dark).
// Runs only on its own: NEXUS_SCREENS=vm-logs (see playwright.config.ts).
import { mkdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { expect, test } from "@playwright/test";
import { startMockServer, type MockState } from "./mock";

const state: MockState = { lending: false, cordoned: false };
let srv: Awaited<ReturnType<typeof startMockServer>>;
test.beforeAll(async () => void (srv = await startMockServer(state)));
test.afterAll(() => srv.close());

const vm = (id: string, name: string, vmState: string, ip: string, held = false) => ({ id, name, state: vmState, held, hold_generation: held ? 1 : 0, image: "registry.example/team/agents/worker:2026.12.4", ip, created_at: "2026-12-10T10:00:00Z" });
const few = [vm("run", "vm-running", "running", "10.77.0.14"), vm("stop", "vm-stopped", "stopped", ""), vm("pause", "vm-paused", "paused", "10.77.0.15"), vm("held", "vm-held", "paused", "10.77.0.16", true), vm("free", "vm-free", "stopped", "")];
const many = Array.from({ length: 1000 }, (_, i) => vm(`m${i}`, `agent-${String(i).padStart(4, "0")}`, i % 3 ? "running" : "stopped", i % 3 ? `10.77.${i >> 8}.${i & 255}` : ""));

const lines = ["systemd[1]: Reached target network-online.target", "systemd[1]: Started worker.service", "worker: listening on 0.0.0.0:8080", "worker: connected to queue"];
for (let job = 4181; job < 4187; job++) lines.push(`worker: job ${job} started`, `worker: job ${job} finished in ${job % 40} s`);
lines.push("worker: waiting for the next job");

test("screenshots of the MicroVMs page", async ({ browser }) => {
  const shots = process.env.NEXUS_SHOTS ?? resolve(process.cwd(), "e2e/screenshots");
  mkdirSync(shots, { recursive: true });
  for (const theme of ["light", "dark"] as const) {
    for (const vp of [{ n: "1440", width: 1440, height: 900 }, { n: "390", width: 390, height: 844 }]) {
      const page = await browser.newPage({ viewport: vp, colorScheme: theme });
      let vms = few;
      await page.addInitScript((chosen) => localStorage.setItem("nexus-theme", chosen), theme);
      await page.route("**/v1/vms", (r) => r.fulfill({ json: vms }));
      // the log stays open, as that of a running VM does: a response of the page's own that never ends
      await page.addInitScript((text) => {
        const real = window.fetch;
        window.fetch = (input, init) => {
          if (!/\/v1\/vms\/[^/]+\/logs/.test(String(input))) return real(input, init);
          const body = new ReadableStream({ start: (c) => c.enqueue(new TextEncoder().encode(text)) });
          return Promise.resolve(new Response(body, { headers: { "Content-Type": "text/event-stream" } }));
        };
      }, lines.map((line, i) => `id: ${i * 60}\nevent: log\ndata: ${JSON.stringify({ line, stream: "stdout", partial: false, offset: String(i * 60), time: `2026-12-30T03:0${Math.floor(i / 6)}:${10 + (i % 6) * 8}Z` })}\n\n`).join(""));
      const shot = (name: string) => page.waitForTimeout(400).then(() => page.screenshot({ path: join(shots, `${name}-${vp.n}-${theme}.png`) }));
      await page.goto(`${srv.url}/ui/#/vms`);
      await expect(page.locator("[data-vm-id]")).toHaveCount(few.length);
      if (vp.width < 760) await shot("vms-list");
      await page.locator("[data-vm-id='run']").click();
      await expect(page.locator("[data-card='vm-log']")).toContainText("waiting for the next job");
      await expect(page.locator("[data-field='logs-state']")).toHaveText("connected");
      await shot("vms");
      vms = many;
      await page.goto(`${srv.url}/ui/#/vms${vp.width < 760 ? "" : "/m700"}`);
      await page.reload();
      await expect(page.locator("[data-vm-id]")).toHaveCount(many.length);
      await shot("vms-many");
      await page.close();
    }
  }
});
