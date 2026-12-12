import { render } from "solid-js/web";
import "@voidable/ui";
import "./app.css";
import { App } from "./App";
import { setApiPrefix } from "./machine";
import { normalizeDeepLinkRoute } from "./store";

export interface MountProps {
  fort?: string;
  apiBase?: string;
  connected?: boolean;
  route?: string;
}

const disposers = new WeakMap<HTMLElement, () => void>();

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
  const dispose = render(() => <App embedded initialRoute={initialRoute} />, el);
  disposers.set(el, dispose);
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
  label: "Nexus",
  route: "/nexus",
  display: "menu" as const,
};
