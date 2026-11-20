import { Match, Show, Switch, onCleanup, onMount } from "solid-js";
import { useTheme } from "@voidable/ui-solid";
import { follow, online, queue, route } from "./store";
import { Main } from "./Main";
import { JobView } from "./JobView";
import { Submit } from "./Submit";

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

  return (
    <div class="ls-app">
      <void-nav-bar sticky bordered>
        <div class="ls-nav">
          <a class="ls-brand" href="#/">
            Nexus
          </a>
          <span class="ls-muted">{location.host}</span>
          <span class="ls-grow" />
          <void-button data-action="queue"
            variant={route() === "" || route() === "#/" ? "filled" : "outline"}
            size="sm"
            on:void-click={() => (location.hash = "#/")}
          >
            Queue
          </void-button>
          <void-button data-action="submit-a-job"
            variant={route() === "#/submit" ? "filled" : "outline"}
            size="sm"
            on:void-click={() => (location.hash = "#/submit")}
          >
            Submit a job
          </void-button>
          <label class="ls-inline">
            <span class="ls-muted">Light</span>
            <void-switch
              size="sm"
              checked={theme() === "light"}
              aria-label="Light theme"
              on:void-change={(e: CustomEvent<{ checked: boolean }>) => setTheme(e.detail.checked ? "light" : "dark")}
            />
          </label>
        </div>
      </void-nav-bar>

      <main class="ls-main">
        <Show when={!online()}>
          <void-alert color="error">
            <span>The daemon cannot be reached. Trying again every few seconds.</span>
          </void-alert>
        </Show>
        <Show when={queue()?.open_listen}>
          <void-alert color="warning">
            <span>
              No authentication: this page and the API are reachable by anything that can reach this address. Anyone who can open
              this page can submit, cancel and reorder jobs.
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
        </Switch>

        <p class="ls-foot ls-muted">
          This page has no login. Results shown here are numbers, booleans and short ids only; the tools' own output stays on
          the test machine.
        </p>
      </main>
      <void-toast-container position="bottom-right" />
    </div>
  );
}
