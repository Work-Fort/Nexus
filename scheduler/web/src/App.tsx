import { Match, Show, Switch, onCleanup, onMount } from "solid-js";
import { useTheme } from "@voidable/ui-solid";
import { follow, newBuild, online, ownBuild, queue, reloadNow, route } from "./store";
import { Main } from "./Main";
import { JobView } from "./JobView";
import { Submit } from "./Submit";
import { States } from "./States";
import { Disk } from "./Disk";
import { Usage } from "./Usage";
import { Icons } from "./ui";

function setTheme(theme: "dark" | "light") {
  document.documentElement.setAttribute("data-theme", theme);
  try {
    localStorage.setItem("nexus-theme", theme);
  } catch {
    /* the choice lasts for this visit only */
  }
}

export function App() {
  const theme = useTheme();
  onMount(() => onCleanup(follow()));
  const jobID = () => (route().startsWith("#/job/") ? decodeURIComponent(route().slice(6)) : "");
  const onQueue = () => route() === "" || route() === "#/" || jobID() !== "";

  return (
    <div class="ls-app">
      <void-nav-bar sticky bordered>
        <div class="ls-nav">
          <a class="ls-brand" href="#/" aria-label="Nexus, the queue">
            <Icons.logo />
            <span>nexus</span>
          </a>
          <nav class="ls-navlinks" aria-label="Screens">
            <a href="#/" data-action="queue" aria-current={onQueue() ? "page" : undefined}>
              Queue
            </a>
            <a href="#/submit" data-action="submit-a-job" aria-current={route() === "#/submit" ? "page" : undefined}>
              Submit a job
            </a>
            <a href="#/states" data-action="states" aria-current={route() === "#/states" ? "page" : undefined}>
              States
            </a>
            <a href="#/disk" data-action="disk" aria-current={route() === "#/disk" ? "page" : undefined}>
              Disk
            </a>
            <a href="#/usage" data-action="usage" aria-current={route() === "#/usage" ? "page" : undefined}>
              Usage
            </a>
          </nav>
          <span class="ls-grow" />
          <span class="ls-host">
            <i class="ls-dot" data-state={online() ? "done" : "failed"} title={online() ? "Connected to the daemon" : "The daemon does not answer"} />
            <Show when={queue()?.machine}>
              <strong class="ls-machine" data-field="machine-name" title="The machine this daemon runs on (machine.name)">
                {queue()?.machine}
              </strong>
            </Show>
            <span class="ls-hostaddr" title="The daemon this page talks to">
              {location.host}
            </span>
          </span>
          <void-button
            data-action="theme"
            size="sm"
            aria-label={theme() === "light" ? "Switch to the dark theme" : "Switch to the light theme"}
            title={theme() === "light" ? "Switch to the dark theme" : "Switch to the light theme"}
            aria-pressed={theme() === "light"}
            on:void-click={() => setTheme(theme() === "light" ? "dark" : "light")}
          >
            <Show when={theme() === "light"} fallback={<Icons.sun />}>
              <Icons.moon />
            </Show>
          </void-button>
        </div>
      </void-nav-bar>

      <main class="ls-main">
        {/* Notes appear in a strip of their own above the page's head, so they cover nothing that is read. */}
        <void-toast-container position="top-right" class="ls-notes" />
        <Show when={!online()}>
          <void-alert color="error">
            <span>The daemon cannot be reached. Trying again every few seconds; what you see below may be out of date.</span>
          </void-alert>
        </Show>
        <Show when={newBuild()}>
          <void-alert color="info" data-card="new-version">
            <span class="ls-row">
              <span>
                {newBuild() === "busy"
                  ? "New version available. The page reloads by itself when the dialog or the text you are typing is closed."
                  : "New version available, but this page still runs the old one after a reload. Reload again, or clear the browser's cache for this page."}
              </span>
              <span class="ls-grow" />
              <void-button data-action="reload" size="sm" on:void-click={reloadNow}>
                Reload
              </void-button>
            </span>
          </void-alert>
        </Show>

        <Switch fallback={<Main />}>
          <Match when={jobID()}>
            <JobView id={jobID()} />
          </Match>
          <Match when={route() === "#/submit"}>
            <Submit />
          </Match>
          <Match when={route() === "#/states"}>
            <States />
          </Match>
          <Match when={route() === "#/disk"}>
            <Disk />
          </Match>
          <Match when={route() === "#/usage"}>
            <Usage />
          </Match>
        </Switch>

        <p class="ls-foot">
          <Show
            when={queue()?.outputs_enabled}
            fallback={<>This page has no login. Results shown here are numbers, booleans and short ids only; the tools' own output stays on the test machine.</>}
          >
            <span data-field="outputs-note">
              This page has no login, and outputs.serve is on: job logs and result files can be read by anything that can reach this address. The results tables show numbers, booleans and short ids only.
            </span>
          </Show>
          <Show when={queue()?.version}>
            {" "}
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
      </main>
    </div>
  );
}
