import type { Page } from "@playwright/test";

// crowded lists the lines of the page with more than four controls. Controls are on one line when
// they overlap vertically by more than half of the smaller one, inside one row, form or section.
// The top navigation and the tabs choose a view; they are no actions.
export const crowded = (page: Page) =>
  page.evaluate(() => {
    const controls = [...document.querySelectorAll<HTMLElement>("main :is(void-button, button, input, select, textarea, void-switch, a[data-action])")].filter(
      (el) =>
        el.checkVisibility({ visibilityProperty: true }) &&
        el.getBoundingClientRect().width > 0 &&
        !el.parentElement!.closest("void-button, void-switch, void-input, void-number-input, void-tabs-list, void-dropdown-menu-content, button"),
    );
    const groups = new Map<Element, HTMLElement[]>();
    for (const el of controls) {
      const box = el.closest("tr, form, section, void-dialog, .ls-pagehead") ?? document.body;
      groups.set(box, [...(groups.get(box) ?? []), el]);
    }
    const out: string[] = [];
    for (const els of groups.values()) {
      for (const el of els) {
        const a = el.getBoundingClientRect();
        const line = els.filter((o) => {
          const b = o.getBoundingClientRect();
          return Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top) > Math.min(a.height, b.height) / 2;
        });
        if (line.length > 4) out.push(line.map((o) => o.dataset.action ?? o.dataset.field ?? o.textContent?.trim() ?? o.localName).join(" | "));
      }
    }
    return [...new Set(out)];
  });
