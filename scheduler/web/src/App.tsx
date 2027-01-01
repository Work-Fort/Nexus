import { Errored, For, Match, Show, Switch, createEffect, createSignal, onSettled } from "solid-js";
import type {} from "@voidable/ui/types/solid2";
import type { JSX } from "@solidjs/web";
import { api } from "./api";
import { PeerBanner } from "./Banner";
import { queuedRows, runningRows } from "./jobs";
import { useTheme } from "./theme";
import { follow, loadPeers, navigate, newBuild, notesInFlow, online, ownBuild, peers, queue, queueError, readOnly, reloadNow, retryNow, route } from "./store";
import { switchMachine, viewing } from "./machine";
import { ClusterVMs, clusterView } from "./ClusterVMs";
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
  const jobID = () => (route().startsWith("#/job/") ? decodeURIComponent(route().slice(6)) : "");
  // The page of ClusterVMs the route opens, if it is one of its own.
  const view = () => clusterView(route());
  // #/vms/<id> opens the MicroVMs page with that VM shown.
  const focusVMID = () => {
    if (!route().startsWith("#/vms/")) return "";
    const raw = route().slice("#/vms/".length);
    try {
      return decodeURIComponent(raw);
    } catch {
      return raw;
    }
  };
  const onMain = () => !jobID() && !view() && !["#/submit", "#/states", "#/disk", "#/networks", "#/usage"].includes(route());
  // How many VMs, drives and shared mounts there are; nothing while the daemon has no such routes
  // (the VM service is off): those are not asked again.
  const [vmCount, setVMCount] = createSignal<number | undefined>(undefined);
  const [driveCount, setDriveCount] = createSignal<number | undefined>(undefined);
  const [mountCount, setMountCount] = createSignal<number | undefined>(undefined);
  const countEvery15s = (count: () => Promise<void>) =>
    onSettled(() => {
      let timer: ReturnType<typeof setTimeout> | undefined;
      let gone = false;
      const run = async () => {
        try {
          await count();
        } catch (e) {
          if ([404, 501, 503].includes((e as { status?: number }).status ?? 0)) return;
        }
        if (!gone) timer = setTimeout(() => void run(), 15000);
      };
      void run();
      return () => {
        gone = true;
        clearTimeout(timer);
      };
    });
  countEvery15s(async () => {
    setVMCount((await api.vms())?.length ?? 0);
    setDriveCount((await api.drives())?.length ?? 0);
  });
  countEvery15s(async () => void setMountCount((await api.nfsStatus()).mounts?.length ?? 0));
  // Whether the caller is signed in; undefined until the daemon said so. One without the route has no login.
  const [signedIn, setSignedIn] = createSignal<boolean | undefined>(undefined);
  onSettled(() => {
    api.authMe().then(
      (me) => void setSignedIn(me.authenticated),
      () => void setSignedIn(false),
    );
  });
  const noLogin = () => !props.embedded && signedIn() === false && ![401, 403].includes(queueError()?.status ?? 0);
  const jobCount = () => runningRows().length + queuedRows().length;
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

  // On a narrow screen the sidebar is a strip that scrolls: the current screen's link is brought into view,
  // and kept there while the links change width (their counts arrive later), until the reader moves the strip.
  let strip: HTMLElement | undefined;
  const hasStates = () => !!queue() && !queue()!.no_model_server;
  createEffect(
    () => [route(), hasStates()],
    () => {
      const el = strip;
      if (!el) return;
      const observer = new ResizeObserver(() => {
        const at = el.querySelector<HTMLElement>("a[aria-current='page']")?.getBoundingClientRect();
        if (!at) return;
        const box = el.getBoundingClientRect();
        el.scrollLeft += at.left + at.width / 2 - box.left - box.width / 2;
      });
      const stop = () => observer.disconnect();
      const moved = ["pointerdown", "wheel", "focusin"];
      for (const type of moved) el.addEventListener(type, stop, { passive: true });
      observer.observe(el);
      for (const child of el.children) observer.observe(child);
      return () => {
        stop();
        for (const type of moved) el.removeEventListener(type, stop);
      };
    },
  );

  const link = (href: string, action: string, words: string, icon: () => JSX.Element, current: () => boolean, count?: () => number | undefined) => (
    <a href={href} data-action={action} aria-current={current() ? "page" : undefined}>
      {icon()}
      <span>{words}</span>
      <Show when={count?.()}>
        <span class="ls-navcount ls-num" data-field={`nav-count-${action}`}>
          {count!()}
        </span>
      </Show>
    </a>
  );

  return (
    <div class="ls-app" data-embedded={props.embedded ? "true" : undefined} onClick={onAppClick}>
      <aside class="ls-nav">
        <Show when={!props.embedded}>
          <a class="ls-brand" href="#/" aria-label="Compute">
            <Icons.logo />
            <span>Compute</span>
          </a>
        </Show>
        <nav class="ls-navlinks" aria-label="Screens" ref={(el) => (strip = el)}>
          {link("#/", "jobs", "Jobs", Icons.jobs, () => onQueue() || route() === "#/submit", jobCount)}
          {link("#/vms", "vms", "MicroVMs", Icons.vms, () => view() === "vms", vmCount)}
          {link("#/drives", "drives", "Drives", Icons.drives, () => view() === "drives", driveCount)}
          <span class="ls-navgroup">Cluster</span>
          {link("#/machines", "machines", "Machines", Icons.machines, () => view() === "machines", () => machines().length)}
          {link("#/networks", "networks", "Networks", Icons.networks, () => route() === "#/networks")}
          {link("#/disk", "disk", "Disk", Icons.disk, () => route() === "#/disk")}
          {link("#/nfs", "storage", "Shared storage", Icons.storage, () => view() === "storage", mountCount)}
          {link("#/usage", "usage", "Usage", Icons.usage, () => route() === "#/usage")}
          <Show when={hasStates()}>{link("#/states", "states", "States", Icons.states, () => route() === "#/states")}</Show>
        </nav>
        <div class="ls-host">
          <i class="ls-dot" data-state={online() ? "done" : "failed"} title={online() ? "Connected to the daemon" : "The daemon does not answer"} />
          <Show
            when={machines().length > 0}
            fallback={
              <span class="ls-machine" data-field="machine-name" title="The machine this daemon runs on (machine.name)">
                {queue()?.machine || (props.embedded ? "" : location.host)}
              </span>
            }
          >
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
          <Show when={noLogin()}>
            {/* below the bar of a phone; at the foot of the sidebar there is no room, and it turns upwards */}
            <void-popover side="bottom" align="start" class="ls-nologin">
              <void-popover-trigger>
                <void-button size="sm" variant="ghost" data-action="no-login" aria-label="Warning: this page has no login">
                  <Icons.warning />
                </void-button>
              </void-popover-trigger>
              <void-popover-content data-field="no-login-note">
                <Show when={queue()?.outputs_enabled} fallback="This page has no login.">
                  This page has no login, and outputs.serve is on: job logs and result files can be read by anything that can reach this address.
                </Show>
              </void-popover-content>
            </void-popover>
          </Show>
          <Show when={!props.embedded}>
            <void-button
              data-action="theme"
              size="sm"
              variant="ghost"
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
      </aside>

      <main class="ls-main" data-view={onMain() ? "jobs" : undefined}>
        {/* Notes appear in a strip of their own above the page's head, so they cover nothing that is read. */}
        <void-toast-container ref={notesInFlow} placement="inline" class="ls-notes" />
        {/* the Jobs screen has it under its own head */}
        <Show when={!onMain()}>
          <PeerBanner />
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
                    Back to Jobs
                  </void-button>
                </span>
              </void-alert-description>
            </void-alert>
          )}
        >
          <Switch fallback={<Main />}>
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
            <Match when={view()}>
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

        <Show when={view() === "machines" && queue()?.version}>
          <p class="ls-foot">
            <span class="ls-mono" data-field="version" title="The build of the daemon that serves this page">
              Compute {queue()?.version}
            </span>
            <Show when={ownBuild}>
              {" "}
              <span class="ls-mono" data-field="ui-build" title="The build of this page">
                page {ownBuild}
              </span>
            </Show>
          </p>
        </Show>
      </main>
    </div>
  );
}
