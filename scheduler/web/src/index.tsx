import { render } from "solid-js/web";
import "@voidable/ui";
import "@voidable/theme";
import "./app.css";
import { App } from "./App";
import { watchBusy } from "./busy";
import { reloadOnNewBuild } from "./store";

const root = document.getElementById("root")!;
reloadOnNewBuild(watchBusy(root).busy);
render(() => <App />, root);
