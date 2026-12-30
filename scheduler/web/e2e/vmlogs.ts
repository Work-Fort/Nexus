// Log stream fixtures and helpers shared by vm-logs.spec.ts and vm-logs-screens.spec.ts.
import { expect, type Page, type Route } from "@playwright/test";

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

export async function routeLogs(page: Page, requests: string[]) {
  await page.route(/\/v1\/vms\/vm-01\/logs/, (route: Route) => {
    const url = new URL(route.request().url());
    requests.push(url.search);
    const offset = url.searchParams.get("offset");
    // the first stream drops without an end event; the resumed one ends
    const body = offset === null ? sse(first) : sse(second, "stopped");
    return route.fulfill({ status: 200, headers: { "Content-Type": "text/event-stream" }, body });
  });
}

export async function openLogs(page: Page, url: string) {
  await page.goto(`${url}/ui/#/cluster`);
  await page.locator("void-tabs-trigger[value='vms']").click();
  await page.locator("void-button[data-action='vm-logs']").first().click();
  const dialog = page.locator("[data-card='vm-logs']");
  await expect(dialog.locator("[data-field='logs-state']")).toHaveText("stopped");
  return dialog;
}

