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
  const dialog = await openLogs(page, srv.url);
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
