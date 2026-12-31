// Banner is a framed line that stays while something about the whole screen is so: a coloured dot, a
// title with a sentence under it, and at most one button.
import { Show } from "solid-js";
import type { JSX } from "@solidjs/web";
import { switchMachine, viewing } from "./machine";
import { peers, readOnly } from "./store";
import { listen } from "./ui";

export function Banner(props: { card: string; state: string; title: string; children: JSX.Element; action?: JSX.Element }) {
  return (
    <section class="ls-banner" data-card={props.card} data-state={props.state} role="status">
      <i class="ls-dot" />
      <div class="ls-banner-text">
        <strong data-field="banner-title">{props.title}</strong>
        <p class="ls-small ls-muted" data-field="banner-body">
          {props.children}
        </p>
      </div>
      {props.action}
    </section>
  );
}

// PeerBanner says that the page shows another machine, and leads back to this one.
export function PeerBanner() {
  const down = () => (peers()?.peers.find((p) => p.name === viewing)?.health ?? "up") !== "up";
  const self = () => peers()?.self || "this machine";
  return (
    <Show when={viewing !== ""}>
      <Banner
        card="viewing-peer"
        state={readOnly() ? "running" : "cancelled"}
        title={`Viewing ${viewing}`}
        action={
          <void-button size="sm" variant="outline" data-action="back-to-self" ref={listen("void-click", () => switchMachine(""))}>
            Back to {self()}
          </void-button>
        }
      >
        {readOnly() ? `Read-only view. Open ${viewing} directly to submit, cancel, or change jobs.` : "Changes made here go to that machine."}
        <Show when={down()}> It does not answer now.</Show>
      </Banner>
    </Show>
  );
}
