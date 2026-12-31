// The VM log viewer follows GET /v1/vms/{id}/logs?follow=true. A dropped stream reconnects from
// the offset of the last event it showed, without a gap or a line shown twice, and a log line is
// only ever text: ANSI colours are drawn, markup is shown, not parsed.
import { expect, test } from "@playwright/test";
import { startMockServer, type MockState } from "./mock";
import { openLogs, routeLogs } from "./vmlogs";

const state: MockState = { lending: false, cordoned: false };
let srv: Awaited<ReturnType<typeof startMockServer>>;
test.beforeAll(async () => void (srv = await startMockServer(state)));
test.afterAll(() => srv.close());

test("the log reconnects from its last offset without a gap or a repeat", async ({ page }) => {
  const requests: string[] = [];
  await routeLogs(page, requests);
  const log = await openLogs(page, srv.url);
  expect(requests).toEqual(["?follow=true", "?follow=true&offset=90"]);
  const text: string = await log.locator("void-log-view").evaluate((el: any) => el.text);
  expect(text.split("\n")).toEqual([
    "boot: starting",
    "ok network up",
    "<b>not bold</b> & <script>alert(1)</script>",
    "tabs\tand unicode: ü ✓ \uFFFD",
    "part one, part two",
    "service ready",
  ]);
  // markup in a line is text, not elements
  await expect(log.locator("void-log-view-body b, void-log-view-body script")).toHaveCount(0);
  await expect(log.locator("void-log-view-body")).toContainText("<b>not bold</b>");
  // the list reloads every few seconds; the log goes on, and is not read again
  for (let i = 0; i < 2; i++) await page.waitForResponse((r) => r.url().endsWith("/v1/vms"));
  expect(requests).toHaveLength(2);
});

test("a log that is not captured says why", async ({ page }) => {
  await page.route(/\/v1\/vms\/vm-01\/logs/, (route) =>
    route.fulfill({ status: 501, contentType: "application/problem+json", body: JSON.stringify({ title: "Not Implemented", status: 501, detail: "the VM's output is not being captured: runtime" }) }),
  );
  await page.goto(`${srv.url}/ui/#/cluster`);
  await page.locator("void-tabs-trigger[value='vms']").click();
  await page.locator("[data-vm-id='vm-01']").click();
  const log = page.locator("[data-card='vm-log']");
  await expect(log.locator("[data-field='logs-error']")).toHaveText("the VM's output is not being captured: runtime");
  await expect(log.locator("[data-field='logs-state']")).toHaveText("error");
  await expect(log.locator("[data-action='logs-reconnect']")).toBeVisible();
});

test("a stopped VM's log goes on when the VM runs again; no log is followed on another tab", async ({ page }) => {
  const requests: string[] = [];
  let state = "stopped";
  await routeLogs(page, requests);
  await page.route("**/v1/vms", (r) => r.fulfill({ json: [{ id: "vm-01", name: "worker", state, image: "debian:13", ip: "", created_at: "2026-12-10T10:00:00Z" }] }));
  await page.route("**/v1/vms/vm-01/start", (r) => ((state = "running"), r.fulfill({ json: {} })));
  await page.goto(`${srv.url}/ui/#/cluster`);
  await expect(page.locator("[data-vm-id]")).toHaveCount(1);
  await page.waitForTimeout(300);
  expect(requests).toEqual([]);
  await page.locator("void-tabs-trigger[value='vms']").click();
  const log = page.locator("[data-card='vm-log']");
  await expect(log.locator("[data-field='logs-state']")).toHaveText("stopped");
  await expect(log.locator("[data-action='logs-reconnect']")).toHaveCount(0);
  expect(requests).toHaveLength(2);
  await page.locator("[data-action='start-vm']").click();
  await expect.poll(() => requests.at(-1)).toBe("?follow=true&offset=140");
});
