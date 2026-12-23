// Mounted in a host, Nexus's stylesheet stays in the host's page next to other apps. Every rule
// of the remote's app.css applies only inside the element Nexus is mounted into (scope-css.ts).
import { readdirSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { expect, test, type Page } from "@playwright/test";
import { scopeSelector } from "../scope-css";
import { startMockServer, type MockState } from "./mock";

const state: MockState = { lending: false, cordoned: false };
let srv: Awaited<ReturnType<typeof startMockServer>>;
test.beforeAll(async () => void (srv = await startMockServer(state)));
test.afterAll(() => srv.close());

test("selectors are put under the root; the document's attributes stay above it", () => {
  const cases: [string, string][] = [
    [":root", ".nexus-app"],
    ["html", ".nexus-app"],
    ["body", ".nexus-app"],
    [":focus-visible", ".nexus-app :focus-visible"],
    ["*::after", ".nexus-app *::after"],
    ["void-button svg", ".nexus-app void-button svg"],
    ["[data-state=\"paused\"] > .ls-dot", ".nexus-app [data-state=\"paused\"] > .ls-dot"],
    ["[data-theme=\"light\"] .ls-key", "[data-theme=\"light\"] .nexus-app .ls-key"],
    ["html[data-readonly] [data-action=\"rescan\"]", "[data-readonly] .nexus-app [data-action=\"rescan\"]"],
    [":root[data-theme=\"light\"]", "[data-theme=\"light\"] .nexus-app"],
    ["body > .x", ".nexus-app > .x"],
    ["[data-field=\"a b\"] td", ".nexus-app [data-field=\"a b\"] td"],
    [".ls-a:not([data-theme=\"light\"] .b)", ".nexus-app .ls-a:not([data-theme=\"light\"] .b)"],
  ];
  for (const [from, to] of cases) expect(scopeSelector(from), from).toBe(to);
});

// The built remote stylesheet: every style rule's selectors start at the root (after only the
// document's own attributes); @font-face and @keyframes are the only rules left global.
test("every style rule of the built remote stylesheet is under the Nexus root", async ({ page }) => {
  const dir = resolve(process.cwd(), "dist/assets");
  const sheets = readdirSync(dir).filter((f) => /^remote-.*\.css$/.test(f));
  expect(sheets).toHaveLength(1);
  const css = readFileSync(resolve(dir, sheets[0]), "utf8");
  await page.setContent("<!doctype html><title>css</title>");
  const { checked, outside } = await page.evaluate((text) => {
    const sheet = new CSSStyleSheet();
    sheet.replaceSync(text);
    const under = /^(?:(?:html|:root)?(?:\[(?:data-theme|data-void-theme|data-readonly)[^\]]*\])+\s+)?\.nexus-app(?=$|[\s>+~])/;
    const split = (list: string) => {
      const out: string[] = [];
      let depth = 0, quote = "", cur = "";
      for (const c of list) {
        if (quote) { if (c === quote) quote = ""; }
        else if (c === '"' || c === "'") quote = c;
        else if (c === "(" || c === "[") depth++;
        else if (c === ")" || c === "]") depth--;
        else if (c === "," && depth === 0) { out.push(cur.trim()); cur = ""; continue; }
        cur += c;
      }
      out.push(cur.trim());
      return out;
    };
    let checked = 0;
    const outside: string[] = [];
    const walk = (rules: CSSRuleList) => {
      for (const r of Array.from(rules)) {
        if (r instanceof CSSStyleRule) {
          for (const s of split(r.selectorText)) {
            checked++;
            if (!under.test(s)) outside.push(s);
          }
        } else if (r instanceof CSSFontFaceRule || r instanceof CSSKeyframesRule) {
          continue;
        } else if (r instanceof CSSMediaRule || r instanceof CSSSupportsRule) {
          walk(r.cssRules);
        } else {
          outside.push(`unexpected ${r.constructor.name}: ${r.cssText.slice(0, 80)}`);
        }
      }
    };
    walk(sheet.cssRules);
    return { checked, outside };
  }, css);
  expect(checked).toBeGreaterThan(500);
  expect(outside).toEqual([]);
});

// Every computed style of the other app's elements (and of html and body), its focused input included.
async function foreignStyles(page: Page): Promise<Record<string, Record<string, string>>> {
  return page.evaluate(() => {
    const out: Record<string, Record<string, string>> = {};
    const els = [document.documentElement, document.body, ...Array.from(document.querySelectorAll("#foreign-app, #foreign-app *"))];
    els.forEach((el, i) => {
      const cs = getComputedStyle(el);
      const props: Record<string, string> = {};
      for (let j = 0; j < cs.length; j++) props[cs[j]] = cs.getPropertyValue(cs[j]);
      for (const p of ["--ls-gutter", "--ls-measure", "--ls-running"]) props[p] = cs.getPropertyValue(p);
      out[`${i}:${el.tagName.toLowerCase()}#${el.id}`] = props;
    });
    return out;
  });
}

const remoteSheetsDisabled = (page: Page, disabled: boolean) =>
  page.evaluate((d) => {
    let n = 0;
    for (const s of Array.from(document.styleSheets)) {
      if (s.href && /\/ui\/assets\/remote-[^/]+\.css$/.test(s.href)) {
        s.disabled = d;
        n++;
      }
    }
    return n;
  }, disabled);

for (const theme of ["dark", "light"]) {
  test(`mounting Nexus leaves the host's other elements as they were (${theme})`, async ({ page }) => {
    await page.goto(`${srv.url}/host-foreign.html`);
    await page.waitForFunction(() => typeof (window as any).mountNexus === "function");
    // the document attributes app.css knows, set by the host (theme) and by a read-only Nexus
    await page.evaluate((t) => {
      document.documentElement.setAttribute("data-theme", t);
      document.documentElement.setAttribute("data-readonly", "");
    }, theme);
    await page.locator("#foreign-input").focus();
    const before = await foreignStyles(page);

    await page.evaluate(() => (window as any).mountNexus());
    const root = page.locator("#mount-root");
    await expect(root).toHaveClass(/\bnexus-app\b/);
    await expect(page.locator(".ls-app[data-embedded='true']")).toBeVisible();
    // the app keeps the theme the host set; the readonly mark stays as the test set it
    await page.evaluate((t) => {
      document.documentElement.setAttribute("data-theme", t);
      document.documentElement.setAttribute("data-readonly", "");
    }, theme);
    await page.locator("#foreign-input").focus();
    // Nexus's own rules are in force inside the root
    await expect(page.locator(".ls-notes")).toHaveCSS("position", "sticky");
    expect(await root.evaluate((el) => getComputedStyle(el).getPropertyValue("--ls-measure").trim())).toBe("76rem");
    const after = await foreignStyles(page);
    expect(after).toEqual(before);

    // and the same with the remote's stylesheet switched off: it adds nothing outside the root
    expect(await remoteSheetsDisabled(page, true)).toBe(1);
    await expect(page.locator(".ls-notes")).not.toHaveCSS("position", "sticky");
    expect(await foreignStyles(page)).toEqual(after);
    await remoteSheetsDisabled(page, false);

    await page.evaluate(() => (window as any).unmountNexus());
    await expect(root).not.toHaveClass(/\bnexus-app\b/);
  });
}
