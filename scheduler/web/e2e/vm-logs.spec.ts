// The VM log viewer follows GET /v1/vms/{id}/logs?follow=true. A dropped stream reconnects from
// the offset of the last event it showed, without a gap or a line shown twice, and a log line is
// only ever text: ANSI colours are drawn, markup is shown, not parsed.
import { mkdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { expect, test, type Page, type Route } from "@playwright/test";
import { startMockServer, type MockState } from "./mock";

const state: MockState = { lending: false, cordoned: false };
let srv: Awaited<ReturnType<typeof startMockServer>>;
test.beforeAll(async () => void (srv = await startMockServer(state)));
test.afterAll(() => srv.close());

interface Ev {
  offset: number;
  line: string;
  stream?: string;
  partial?: boolean;
}

function sse(events: Ev[], end?: string): string {
  let out = "";
  for (const e of events) {
    const data = JSON.stringify({ vm_id: "vm-01", line: e.line, stream: e.stream ?? "stdout", partial: e.partial ?? false, offset: String(e.offset), time: "2026-12-30T03:00:00Z" });
    out += `id: ${e.offset}\nevent: log\ndata: ${data}\n\n`;
  }
  if (end !== undefined) out += `event: end\ndata: ${end}\n\n`;
  return out;
}

const first: Ev[] = [
  { offset: 0, line: "boot: starting" },
  { offset: 15, line: "\u001b[32mok\u001b[0m network up" },
  { offset: 40, line: "<b>not bold</b> & <script>alert(1)</script>", stream: "stderr" },
  { offset: 90, line: "tabs\tand unicode: ü ✓ \uFFFD" },
];
// the server starts again at the event it was given, so the first is a repeat
const second: Ev[] = [
  { offset: 90, line: "tabs\tand unicode: ü ✓ \uFFFD" },
  { offset: 120, line: "part one, " , partial: true },
  { offset: 130, line: "part two" },
  { offset: 140, line: "service ready" },
];

async function routeLogs(page: Page, requests: string[]) {
  await page.route(/\/v1\/vms\/vm-01\/logs/, (route: Route) => {
    const url = new URL(route.request().url());
    requests.push(url.search);
    const offset = url.searchParams.get("offset");
    // the first stream drops without an end event; the resumed one ends
    const body = offset === null ? sse(first) : sse(second, "stopped");
    return route.fulfill({ status: 200, headers: { "Content-Type": "text/event-stream" }, body });
  });
}

async function openLogs(page: Page) {
  await page.goto(`${srv.url}/ui/#/cluster`);
  await page.locator("void-tabs-trigger[value='vms']").click();
  await page.locator("void-button[data-action='vm-logs']").first().click();
  const dialog = page.locator("[data-card='vm-logs']");
  await expect(dialog.locator("[data-field='logs-state']")).toHaveText("stopped");
  return dialog;
}

test("the log reconnects from its last offset without a gap or a repeat", async ({ page }) => {
  const requests: string[] = [];
  await routeLogs(page, requests);
  const dialog = await openLogs(page);
  expect(requests).toEqual(["?follow=true", "?follow=true&offset=90"]);
  const text: string = await dialog.locator("void-log-view").evaluate((el: any) => el.text);
  expect(text.split("\n")).toEqual([
    "boot: starting",
    "ok network up",
    "<b>not bold</b> & <script>alert(1)</script>",
    "tabs\tand unicode: ü ✓ \uFFFD",
    "part one, part two",
    "service ready",
  ]);
  // markup in a line is text, not elements
  await expect(dialog.locator("void-log-view-body b, void-log-view-body script")).toHaveCount(0);
  await expect(dialog.locator("void-log-view-body")).toContainText("<b>not bold</b>");
  await dialog.locator("void-dialog-actions void-button", { hasText: "Close" }).click();
  await expect(dialog).toHaveCount(0);
});

test("a log that is not captured says why", async ({ page }) => {
  await page.route(/\/v1\/vms\/vm-01\/logs/, (route) =>
    route.fulfill({ status: 501, contentType: "application/problem+json", body: JSON.stringify({ title: "Not Implemented", status: 501, detail: "the VM's output is not being captured: runtime" }) }),
  );
  await page.goto(`${srv.url}/ui/#/cluster`);
  await page.locator("void-tabs-trigger[value='vms']").click();
  await page.locator("void-button[data-action='vm-logs']").first().click();
  const dialog = page.locator("[data-card='vm-logs']");
  await expect(dialog.locator("[data-field='logs-error']")).toHaveText("the VM's output is not being captured: runtime");
  await expect(dialog.locator("[data-field='logs-state']")).toHaveText("error");
});

test("screenshots of the log viewer", async ({ browser }) => {
  if (!process.env.NEXUS_LOG_SHOTS) test.skip();
  const shots = process.env.NEXUS_SHOTS ?? resolve(process.cwd(), "e2e/screenshots");
  mkdirSync(shots, { recursive: true });
  for (const theme of ["light", "dark"] as const) {
    for (const vp of [{ n: "1440", w: 1440, h: 900 }, { n: "390", w: 390, h: 844 }]) {
      const ctx = await browser.newContext({ viewport: { width: vp.w, height: vp.h }, colorScheme: theme });
      const page = await ctx.newPage();
      await routeLogs(page, []);
      await openLogs(page);
      await page.waitForTimeout(400);
      await page.screenshot({ path: join(shots, `vm-logs-${vp.n}-${theme}.png`) });
      await ctx.close();
    }
  }
});
