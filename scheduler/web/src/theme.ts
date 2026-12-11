import { createSignal, onCleanup, type Accessor } from "solid-js";

export type VoidTheme = "dark" | "light";

function readDocumentTheme(): VoidTheme {
  if (typeof document === "undefined") return "dark";
  const raw =
    document.documentElement.getAttribute("data-theme") ??
    document.documentElement.getAttribute("data-void-theme");
  return raw === "light" ? "light" : "dark";
}

// useTheme tracks document.documentElement data-theme / data-void-theme via MutationObserver so
// standalone toggles and host shell (Scope) theme switches stay in sync without @voidable/ui-solid.
export function useTheme(): Accessor<VoidTheme> {
  const [theme, setTheme] = createSignal<VoidTheme>(readDocumentTheme());
  if (typeof MutationObserver !== "undefined" && typeof document !== "undefined") {
    const observer = new MutationObserver(() => {
      setTheme(readDocumentTheme());
    });
    observer.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ["data-theme", "data-void-theme"],
    });
    onCleanup(() => observer.disconnect());
  }
  return theme;
}
