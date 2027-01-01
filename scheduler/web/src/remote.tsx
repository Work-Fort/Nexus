import { render } from "@solidjs/web";
import "@voidable/ui";
import "./app.css";
import { App } from "./App";
import { watchBusy } from "./busy";
import { setApiPrefix } from "./machine";
import { embeddedBaseFor, normalizeDeepLinkRoute } from "./store";

// The class the remote build scopes app.css to (vite.config.ts, scope-css.ts): its rules apply
// only inside the element Nexus is mounted into, never to the host's other apps.
const ROOT_CLASS = "nexus-app";

export interface MountProps {
  fort?: string;
  apiBase?: string;
  connected?: boolean;
  route?: string;
}

const disposers = new WeakMap<HTMLElement, () => void>();

// While a reload would lose work, the mounted element carries this attribute: the host waits
// with the reload for a new version until it is gone.
const BUSY = "data-wf-busy";

// mount renders the Nexus UI into a Scope host container without re-importing @voidable/theme.
export function mount(el: HTMLElement, props?: MountProps) {
  unmount(el);
  if (props?.apiBase) {
    setApiPrefix(props.apiBase);
  } else if (props?.fort) {
    setApiPrefix(`/forts/${encodeURIComponent(props.fort)}/api/nexus`);
  } else {
    setApiPrefix("");
  }
  const initialRoute = props?.route ? normalizeDeepLinkRoute(props.route) : undefined;
  // The address prefix Nexus keeps its screens under (/forts/<fort>/nexus), or "" for hash routes.
  const embeddedBase = embeddedBaseFor(location.pathname, props?.fort);
  el.classList.add(ROOT_CLASS);
  const dispose = render(() => <App embedded initialRoute={initialRoute} embeddedBase={embeddedBase} />, el);
  const work = watchBusy(el, (busy) => (busy ? el.setAttribute(BUSY, "true") : el.removeAttribute(BUSY)));
  disposers.set(el, () => {
    work.stop();
    el.removeAttribute(BUSY);
    dispose();
    el.classList.remove(ROOT_CLASS);
  });
}

// unmount tears down a mounted Nexus SolidJS root.
export function unmount(el: HTMLElement) {
  const dispose = disposers.get(el);
  if (dispose) {
    dispose();
    disposers.delete(el);
  }
}

export const manifest = {
  name: "nexus",
  label: "Compute",
  route: "/nexus",
  display: "menu" as const,
};
