import { Errored, For, Match, Show, Switch, createEffect, onSettled } from "solid-js";
import type {} from "@voidable/ui/types/solid2";
import { useTheme } from "./theme";
import { follow, loadPeers, navigate, newBuild, notesInFlow, online, ownBuild, peers, queue, queueError, readOnly, reloadNow, retryNow, route } from "./store";
import { switchMachine, viewing } from "./machine";
import { Machines } from "./Machines";
import { ClusterVMs } from "./ClusterVMs";
import { Networks } from "./Networks";
import { Main } from "./Main";
import { JobView } from "./JobView";
import { Submit } from "./Submit";
import { States } from "./States";
import { Disk } from "./Disk";
import { Usage } from "./Usage";
import { Icons, listen } from "./ui";

function setTheme(theme: "dark" | "light") {
  document.documentElement.setAttribute("data-theme", theme);
  try {
    localStorage.setItem("nexus-theme", theme);
  } catch {
    /* the choice lasts for this visit only */
  }
}

const staleWhat: Record<string, string> = { unit: "the unit file check", engine: "the engine's health", gpu: "the GPU clocks" };
const ageWords = (s: number) => (s < 120 ? `${s} s` : `${Math.round(s / 60)} min`);

const errorText = (e: unknown) => (e instanceof Error ? e.message : String(e));

export function App(props: { embedded?: boolean; initialRoute?: string; embeddedBase?: string } = {}) {
  const theme = useTheme();
  onSettled(() => {
    const unfollow = follow(props.initialRoute, props.embeddedBase);
    void loadPeers();
    const t = setInterval(() => void loadPeers(), 15000);
    return () => {
      unfollow();
      clearInterval(t);
    };
  });
  // A peer shown through a read-only proxy: the page offers nothing that changes it (see app.css, "read-only").
  createEffect(readOnly, (ro) => void document.documentElement.toggleAttribute("data-readonly", ro));
  // The machines this daemon shows: itself and its peers. Nothing is offered when it has none.
  const machines = () => (peers()?.peers.length ? [{ key: "", name: peers()!.self || "this machine" }, ...peers()!.peers.map((p) => ({ key: p.name, name: p.name }))] : []);
  const peerDown = () => viewing !== "" && (peers()?.peers.find((p) => p.name === viewing)?.health ?? "up") !== "up";
  const jobID = () => (route().startsWith("#/job/") ? decodeURIComponent(route().slice(6)) : "");
  // #/vms and #/vms/<id> open the MicroVMs tab of Cluster & VMs; <id> marks one VM row.
  const isVMsRoute = () => route() === "#/vms" || route().startsWith("#/vms/");
  const focusVMID = () => {
    if (!route().startsWith("#/vms/")) return "";
    const raw = route().slice("#/vms/".length);
    try {
      return decodeURIComponent(raw);
    } catch {
      return raw;
    }
  };
  // #/drives/<id> opens the Drives tab with that drive's snapshots.
  const onCluster = () =>
    route() === "#/cluster" || route() === "#/drives" || route().startsWith("#/drives/") || route() === "#/nfs" || isVMsRoute();
  const onQueue = () => route() === "" || route() === "#/" || jobID() !== "";
  const onAppClick = (e: MouseEvent) => {
    if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    const anchor = (e.target as Element | null)?.closest?.("a[href]");
    if (!anchor) return;
    const href = anchor.getAttribute("href");
    if (!href || !href.startsWith("#/")) return;
    e.preventDefault();
    e.stopPropagation();
    navigate(href);
  };

  return (
    <div class="ls-app" data-embedded={props.embedded ? "true" : undefined} onClick={onAppClick}>
      <void-nav-bar sticky>
        <div class="ls-nav">
          <Show when={!props.embedded}>
            <a class="ls-brand" href="#/" aria-label="Nexus, the queue">
              <Icons.logo />
              <span>nexus</span>
            </a>
          </Show>
          <nav class="ls-navlinks" aria-label="Screens" data-many="true">
            <a href="#/" data-action="queue" aria-current={onQueue() ? "page" : undefined}>
              Queue
            </a>
            <a href="#/cluster" data-action="cluster" aria-current={onCluster() ? "page" : undefined}>
              Cluster &amp; VMs
            </a>
            <a href="#/submit" data-action="submit-a-job" aria-current={route() === "#/submit" ? "page" : undefined}>
              {props.embedded ? "Submit" : "Submit a job"}
            </a>
            <Show when={machines().length > 0}>
              <a href="#/machines" data-action="machines" aria-current={route() === "#/machines" ? "page" : undefined}>
                Machines
              </a>
            </Show>
            <a href="#/states" data-action="states" aria-current={route() === "#/states" ? "page" : undefined}>
              States
            </a>
            <a href="#/disk" data-action="disk" aria-current={route() === "#/disk" ? "page" : undefined}>
              Disk
            </a>
            <a href="#/networks" data-action="networks" aria-current={route() === "#/networks" ? "page" : undefined}>
              Networks
            </a>
            <a href="#/usage" data-action="usage" aria-current={route() === "#/usage" ? "page" : undefined}>
              Usage
            </a>
          </nav>
          <Show when={!props.embedded}>
            <span class="ls-grow" />
          </Show>
          <span class="ls-host">
            <i class="ls-dot" data-state={online() ? "done" : "failed"} title={online() ? "Connected to the daemon" : "The daemon does not answer"} />
            <Show when={machines().length > 0}>
              <label class="ls-machine-pick" title="The machine this page shows; a peer is read through this daemon">
                <span class="ls-sr">Machine</span>
                <select data-busy-ignore data-field="machine-select" aria-label="Machine" onChange={(e) => switchMachine(e.currentTarget.value)}>
                  <For each={machines()}>
                    {(m) => (
                      <option value={m.key} selected={m.key === viewing}>
                        {m.name}
                      </option>
                    )}
                  </For>
                </select>
              </label>
            </Show>
            <Show when={queue()?.machine && machines().length === 0}>
              <strong class="ls-machine" data-field="machine-name" title="The machine this daemon runs on (machine.name)">
                {queue()?.machine}
              </strong>
              <Show when={Object.keys(queue()?.labels ?? {}).length > 0}>
                <span class="ls-mlabels-inline ls-mono" data-field="machine-labels" title="machine.labels of this daemon">
                  {Object.entries(queue()!.labels!).map(([k, v]) => `${k}=${v}`).join(" ")}
                </span>
              </Show>
            </Show>
            <Show when={!props.embedded}>
              <span class="ls-hostaddr" title="The daemon this page talks to">
                {location.host}
              </span>
            </Show>
          </span>
          <Show when={!props.embedded}>
            <void-button
              data-action="theme"
              size="sm"
              aria-label={theme() === "light" ? "Switch to the dark theme" : "Switch to the light theme"}
              title={theme() === "light" ? "Switch to the dark theme" : "Switch to the light theme"}
              aria-pressed={theme() === "light" ? "true" : "false"}
              ref={listen("void-click", () => setTheme(theme() === "light" ? "dark" : "light"))}
            >
              <Show when={theme() === "light"} fallback={<Icons.sun />}>
                <Icons.moon />
              </Show>
            </void-button>
          </Show>
        </div>
      </void-nav-bar>

      <main class="ls-main">
        {/* Notes appear in a strip of their own above the page's head, so they cover nothing that is read. */}
        <void-toast-container ref={notesInFlow} placement="inline" class="ls-notes" />
        <Show when={viewing !== ""}>
          <void-alert color={peers()?.allow_write ? "info" : "warning"} data-card="viewing-peer">
            <void-alert-description>
              Showing <strong class="ls-mono">{viewing}</strong>, read through <span class="ls-mono">{peers()?.self || location.host}</span>.{" "}
              {peers()?.allow_write ? "Changes made here go to that machine." : "This view is read-only: open the page of that machine to cancel, submit or reserve."}
              <Show when={peerDown()}> It does not answer now.</Show>
            </void-alert-description>
          </void-alert>
        </Show>
        <Show when={!online()}>
          <void-alert color="error" data-card="connection-error">
            <void-alert-description>
              <span class="ls-row">
                <span>
                  {queueError()?.status === 401
                    ? `Authentication required (HTTP 401): ${queueError()!.message}`
                    : queueError()?.status === 403
                      ? `Access denied (HTTP 403): ${queueError()!.message}`
                      : "The daemon cannot be reached. Trying again every few seconds; what you see below may be out of date."}
                </span>
                <span class="ls-grow" />
                <void-button size="sm" data-action="retry-banner" ref={listen("void-click", () => void retryNow())}>
                  Retry
                </void-button>
              </span>
            </void-alert-description>
          </void-alert>
        </Show>
        <Show when={queue()?.stale_reads?.length}>
          <void-alert color="warning" data-card="stale-reads">
            <void-alert-description data-field="stale-reads">
              The machine is slow to answer, so these are from an earlier look:{" "}
              {queue()!
                .stale_reads!.map((r) => `${staleWhat[r.name] ?? r.name} (${ageWords(r.age_seconds)} old)`)
                .join(", ")}
              .
            </void-alert-description>
          </void-alert>
        </Show>
        <Show when={newBuild()}>
          <void-alert color="info" data-card="new-version">
            <void-alert-description>
              <span class="ls-row">
                <span>
                  {newBuild() === "busy"
                    ? "New version available. The page reloads by itself when the dialog or the text you are typing is closed."
                    : "New version available, but this page still runs the old one after a reload. Reload again, or clear the browser's cache for this page."}
                </span>
                <span class="ls-grow" />
                <void-button data-action="reload" size="sm" ref={listen("void-click", reloadNow)}>
                  Reload
                </void-button>
              </span>
            </void-alert-description>
          </void-alert>
        </Show>

        <Errored
          fallback={(err, reset) => (
            <void-alert color="error" data-card="render-error">
              <void-alert-description>
                <span class="ls-row">
                  <span>View error: {errorText(err())}</span>
                  <span class="ls-grow" />
                  <void-button
                    size="sm"
                    ref={listen("void-click", () => {
                      navigate("#/");
                      reset();
                    })}
                  >
                    Back to Queue
                  </void-button>
                </span>
              </void-alert-description>
            </void-alert>
          )}
        >
          <Switch fallback={<Main embedded={props.embedded} />}>
            <Match when={jobID()}>
              <JobView id={jobID()} />
            </Match>
            <Match when={route() === "#/submit"}>
              <Show
                when={!readOnly()}
                fallback={
                  <void-alert color="warning" data-field="submit-read-only">
                    <span>This view of {viewing} is read-only, so nothing can be submitted to it from here. Open that machine's own page to submit a job.</span>
                  </void-alert>
                }
              >
                <Submit />
              </Show>
            </Match>
            <Match when={route() === "#/states"}>
              <States />
            </Match>
            <Match when={route() === "#/disk"}>
              <Disk />
            </Match>
            <Match when={route() === "#/machines"}>
              <Machines />
            </Match>
            <Match when={onCluster()}>
              <ClusterVMs route={route()} focusVMID={focusVMID()} />
            </Match>
            <Match when={route() === "#/networks"}>
              <Networks />
            </Match>
            <Match when={route() === "#/usage"}>
              <Usage />
            </Match>
          </Switch>
        </Errored>

        <Show when={!props.embedded || queue()?.version}>
          <p class="ls-foot">
            <Show when={!props.embedded && queueError()?.status !== 401 && queueError()?.status !== 403}>
              <Show
                when={queue()?.outputs_enabled}
                fallback={<>This page has no login. Results shown here are numbers, booleans and short ids only; the tools' own output stays on the test machine.</>}
              >
                <span data-field="outputs-note">
                  This page has no login, and outputs.serve is on: job logs and result files can be read by anything that can reach this address. The results tables show numbers, booleans and short ids only.
                </span>
              </Show>
            </Show>
            <Show when={queue()?.version}>
              {!props.embedded && queueError()?.status !== 401 && queueError()?.status !== 403 ? " " : ""}
              <span class="ls-mono" data-field="version" title="The build of the daemon that serves this page">
                nexus {queue()?.version}
              </span>
              <Show when={ownBuild}>
                {" "}
                <span class="ls-mono" data-field="ui-build" title="The build of this page">
                  page {ownBuild}
                </span>
              </Show>
              {queue()?.steps_detached ? " · a restart of the daemon leaves a running job alone" : " · a restart of the daemon interrupts a running job"}
            </Show>
          </p>
        </Show>
      </main>
    </div>
  );
}
