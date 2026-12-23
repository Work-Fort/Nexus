// SPDX-License-Identifier: Apache-2.0
//
// In a host (Scope), the remote's stylesheet stays in the host's page, next to every other
// app. scopeStylesheet is a PostCSS plugin for the remote build that keeps app.css to the
// element Nexus is mounted into: every style rule is put under the root class that mount()
// gives that element. @font-face and @keyframes stay global (the keyframes carry the ls- prefix).
//
// Rules for the document move to the root: ":root", "html" and "body" become the root itself.
// Attributes the page sets on the document ([data-theme], [data-readonly]) stay ancestors of it:
//   [data-theme="light"] .ls-key     ->  [data-theme="light"] .nexus-app .ls-key
//   html[data-readonly] [data-x]     ->  html[data-readonly] .nexus-app [data-x]
//   :focus-visible                   ->  .nexus-app :focus-visible

// The class mount() adds to the element it renders into.
export const ROOT_CLASS = "nexus-app";

// Minimal shapes of the PostCSS nodes used here (postcss is Vite's, not a dependency of ours).
interface CssNode {
  type: string;
  parent?: CssNode;
  name?: string;
}
interface CssRule extends CssNode {
  selectors: string[];
}
interface CssRoot extends CssNode {
  source?: { input?: { file?: string } };
  walkRules(fn: (rule: CssRule) => void): void;
}

const DOCUMENT_ELEMENT = /^(html|:root|body)/;
// Attributes that are set on the document element, by Nexus or by its host.
const DOCUMENT_ATTRIBUTE = /^\[\s*(data-theme|data-void-theme|data-readonly)\b[^\]]*\]$/;

// splitCompounds splits a selector into its compound selectors and the combinators between
// them: ["html[data-readonly]", " ", "[data-action=x]"]. Brackets, parentheses and strings
// are kept whole.
function splitCompounds(selector: string): string[] {
  const parts: string[] = [];
  let cur = "";
  let depth = 0;
  let quote = "";
  const s = selector.trim();
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (quote) {
      cur += c;
      if (c === "\\") cur += s[++i] ?? "";
      else if (c === quote) quote = "";
      continue;
    }
    if (c === '"' || c === "'") {
      quote = c;
      cur += c;
      continue;
    }
    if (c === "\\") {
      cur += c + (s[++i] ?? "");
      continue;
    }
    if (c === "(" || c === "[") depth++;
    if (c === ")" || c === "]") depth--;
    if (depth === 0 && (c === " " || c === ">" || c === "+" || c === "~" || c === "\n" || c === "\t")) {
      let comb = "";
      while (i < s.length && /[\s>+~]/.test(s[i])) comb += s[i++];
      i--;
      parts.push(cur, comb.trim() === "" ? " " : ` ${comb.trim()} `);
      cur = "";
      continue;
    }
    cur += c;
  }
  parts.push(cur);
  return parts;
}

// documentAttributes returns the attribute selectors of a compound that only names the
// document ("html", ":root", "body", "[data-theme=light]", "html[data-readonly]"), or
// undefined when the compound is about something else.
function documentAttributes(compound: string): string | undefined {
  let rest = compound;
  const el = rest.match(DOCUMENT_ELEMENT);
  if (el) rest = rest.slice(el[0].length);
  const attrs = rest.match(/\[[^\]]*\]/g) ?? [];
  if (attrs.join("") !== rest) return undefined;
  if (!el && attrs.length === 0) return undefined;
  if (!attrs.every((a) => DOCUMENT_ATTRIBUTE.test(a))) return undefined;
  return attrs.join("");
}

// scopeSelector puts one selector under the root class.
export function scopeSelector(selector: string, rootClass = ROOT_CLASS): string {
  const root = `.${rootClass}`;
  const parts = splitCompounds(selector);
  const attrs = documentAttributes(parts[0]);
  if (attrs === undefined) return `${root} ${parts.join("")}`;
  // The document's own attributes stay where the page sets them, above the root.
  const head = attrs ? `${attrs} ${root}` : root;
  return head + parts.slice(1).join("");
}

function inKeyframes(node: CssNode): boolean {
  for (let p = node.parent; p; p = p.parent) {
    if (p.type === "atrule" && /keyframes$/i.test(p.name ?? "")) return true;
  }
  return false;
}

// scopeStylesheet scopes the style rules of the files whose path matches `files`.
export function scopeStylesheet(files: RegExp, rootClass = ROOT_CLASS) {
  return {
    postcssPlugin: "nexus-scope-stylesheet",
    Once(css: CssRoot) {
      const file = css.source?.input?.file ?? "";
      if (!files.test(file)) return;
      css.walkRules((rule) => {
        if (inKeyframes(rule)) return;
        rule.selectors = rule.selectors.map((s) => scopeSelector(s, rootClass));
      });
    },
  };
}
