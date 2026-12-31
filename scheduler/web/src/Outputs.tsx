// The job view's read-only look at a job's output: a step's log (with follow), the files in
// its results directory, and the engine's journal while its engine runs. It shows only when
// the daemon serves outputs (outputs.serve); otherwise the job view says nothing about it.
import { For, Show, createEffect, createSignal, flush, onCleanup } from "solid-js";
import { api, ApiError, type JobDetail, type OutputListing } from "./api";
import { queue, toast } from "./store";
import { size } from "./format";
import { Empty, Icons, Panel, Rel, copyText, listen } from "./ui";

// showFiles makes the next job page open its Output panel on the files.
let filesFirst = false;
export const showFiles = () => void (filesFirst = true);

const TAIL = 200;
const KEEP = 512 * 1024; // what a followed log keeps in the page

function CopyText(props: { text: () => string; what: string }) {
  return (
    <void-button
      data-action="copy"
      size="sm"
      aria-label={`Copy ${props.what}`}
      title={`Copy ${props.what}`}
      ref={listen("void-click", async () => toast((await copyText(props.text())) ? `Copied ${props.what}` : "Copying is not allowed here; select the text instead", "info"))}
    >
      <Icons.copy />
      Copy
    </void-button>
  );
}

// the step a log is first shown for: the running one, else the latest that started
function firstStep(j: JobDetail): string {
  const steps = j.run.steps ?? [];
  const running = steps.find((s) => s.outcome === "running");
  return (running ?? steps[steps.length - 1])?.name ?? "";
}

function StepLog(props: { job: JobDetail }) {
  const [step, setStep] = createSignal(firstStep(props.job));
  const [text, setText] = createSignal("");
  const [note, setNote] = createSignal("");
  const [error, setError] = createSignal("");
  const [following, setFollowing] = createSignal(false);
  let box: HTMLPreElement | undefined;
  let abort: AbortController | undefined;
  // the follow of this step just ended: its note says so, and the outcome change that comes
  // with the end of the step (before or after the stream ends, whichever the network is first
  // with) does not load the log again over it
  let followedStep = "";
  const steps = () => props.job.run.steps ?? [];
  const outcome = () => steps().find((s) => s.name === step())?.outcome ?? "";

  const stopFollow = () => {
    abort?.abort();
    abort = undefined;
    setFollowing(false);
  };
  // the new text reaches the page with Solid's next flush: apply it, then scroll
  const toEnd = () =>
    queueMicrotask(() => {
      flush();
      if (box) box.scrollTop = box.scrollHeight;
    });
  const load = async () => {
    if (!step()) return;
    stopFollow();
    followedStep = "";
    setError("");
    try {
      const r = await api.stepLog(props.job.id, step(), TAIL);
      setText(r.text);
      setNote(r.truncated ? `The last ${TAIL} lines, cut at the daemon's byte cap.` : r.offset > 0 ? `The last ${TAIL} lines of ${size(r.size)}.` : `The whole log, ${size(r.size)}.`);
      toEnd();
    } catch (e) {
      setText("");
      setNote("");
      setError((e as ApiError).message);
    }
  };
  const follow = async () => {
    stopFollow();
    setError("");
    setText("");
    setNote("Following: new lines appear as the step writes them.");
    const ac = new AbortController();
    abort = ac;
    setFollowing(true);
    try {
      await api.followLog(props.job.id, step(), TAIL, (t) => {
        const near = !box || box.scrollHeight - box.scrollTop - box.clientHeight < 40;
        setText((old) => (old + t).slice(-KEEP));
        if (near) toEnd();
      }, ac.signal);
      if (abort === ac) {
        setNote("The follow ended: the step is over, or the log did not grow for a while.");
        followedStep = step();
      }
    } catch (e) {
      if (abort === ac) setError((e as ApiError).message);
    }
    if (abort === ac) {
      abort = undefined;
      setFollowing(false);
    }
  };
  onCleanup(stopFollow);
  // load when the step is chosen, and again when its outcome changes (not while following)
  createEffect(
    () => [step(), outcome()],
    () => {
      if (following()) return;
      if (followedStep && followedStep === step()) {
        followedStep = ""; // the follow's own end is on the page: the step's outcome changing is not news
        return;
      }
      void load();
    },
  );

  return (
    <div class="ls-tab" data-field="step-log-tab">
      <Show when={steps().length > 0} fallback={<Empty icon={<Icons.idle />} title="No step has started.">A step's log appears here once it runs.</Empty>}>
        <div class="ls-row">
          <label class="ls-inline ls-small">
            <span class="ls-label">Step</span>
            <select data-busy-ignore data-field="log-step" aria-label="Step" onChange={(e) => { stopFollow(); setStep(e.currentTarget.value); }}>
              <For each={steps()}>{(s) => <option value={s.name} selected={s.name === step()}>{s.name}</option>}</For>
            </select>
          </label>
          <span class="ls-grow" />
          <void-button data-action="log-refresh" size="sm" ref={listen("void-click", () => void load())}>
            Refresh
          </void-button>
          <Show
            when={following()}
            fallback={
              <void-button data-action="log-follow" size="sm" ref={listen("void-click", () => void follow())}>
                Follow
              </void-button>
            }
          >
            <void-button data-action="log-stop" size="sm" color="warning" ref={listen("void-click", stopFollow)}>
              Stop following
            </void-button>
          </Show>
          <CopyText what="the log" text={text} />
        </div>
        <Show when={error()}>
          <void-alert color="error" data-field="log-error">
            <span>{error()}</span>
          </void-alert>
        </Show>
        <Show when={note()}>
          <span class="ls-muted ls-small" data-field="log-note" aria-live="polite">
            {note()}
          </span>
        </Show>
        <pre ref={box} class="ls-code ls-wrap ls-outlog" tabindex="0" role="region" aria-label="Step log; scrolls" data-field="step-log" data-following={String(following())}>
          {text() || (error() ? "" : "The log is empty.")}
        </pre>
      </Show>
    </div>
  );
}

function Files(props: { job: JobDetail }) {
  const [path, setPath] = createSignal("");
  const [list, setList] = createSignal<OutputListing | null>(null);
  const [error, setError] = createSignal("");
  const [open, setOpen] = createSignal("");
  const [view, setView] = createSignal("");
  const [viewNote, setViewNote] = createSignal("");
  const [viewError, setViewError] = createSignal("");
  const [binary, setBinary] = createSignal(false);
  const [tailOnly, setTailOnly] = createSignal(false);
  const [plain, setPlain] = createSignal(false); // a .zst file shown as it is: refused as not text, unless raw
  const join = (a: string, b: string) => (a ? a + "/" + b : b);
  const crumbs = () => {
    const parts = path() ? path().split("/") : [];
    return parts.map((p, i) => ({ name: p, path: parts.slice(0, i + 1).join("/") }));
  };
  const zst = () => open().endsWith(".zst");

  const loadList = async (p: string) => {
    setError("");
    try {
      const l = await api.files(props.job.id, p);
      setList(l);
      setPath(p);
    } catch (e) {
      const err = e as ApiError;
      setList(null);
      setError(err.status === 404 ? "No results directory yet." : err.message);
    }
  };
  const loadFile = async (p: string, tail = tailOnly()) => {
    setOpen(p);
    setViewError("");
    setBinary(false);
    setViewNote("");
    try {
      const r = await api.fileRead(props.job.id, p, { tail: tail ? TAIL : 0, decompress: p.endsWith(".zst") && !plain() });
      setView(r.text);
      setViewNote(r.truncated ? "Cut at the daemon's cap." : tail ? `The last ${TAIL} lines.` : `${size(r.size || r.text.length)}.`);
    } catch (e) {
      const err = e as ApiError;
      setView("");
      if (err.status === 415) setBinary(true);
      else setViewError(err.message);
    }
  };
  createEffect(() => props.job.id, () => { setOpen(""); setView(""); void loadList(""); });
  // the directory changes while the job runs: look again when a step ends
  createEffect(() => (props.job.run.steps ?? []).map((s) => s.outcome).join(","), () => void loadList(path()), { defer: true });

  return (
    <div class="ls-tab" data-field="files-tab">
      <div class="ls-row ls-crumbs" data-field="files-path">
        <button class="ls-linkbutton ls-mono" data-action="files-root" onClick={() => { setOpen(""); void loadList(""); }}>
          {props.job.id}
        </button>
        <For each={crumbs()}>
          {(c) => (
            <>
              <span class="ls-muted">/</span>
              <button class="ls-linkbutton ls-mono" onClick={() => { setOpen(""); void loadList(c.path); }}>
                {c.name}
              </button>
            </>
          )}
        </For>
        <span class="ls-grow" />
        <void-button data-action="files-refresh" size="sm" ref={listen("void-click", () => void loadList(path()))}>
          Refresh
        </void-button>
      </div>
      <Show when={error()}>
        <void-alert color="error" data-field="files-error">
          <span>{error()}</span>
        </void-alert>
      </Show>
      <Show when={list()}>
        {(l) => (
          <Show when={l().entries.length > 0} fallback={<p class="ls-muted ls-small">This directory is empty.</p>}>
            <void-table class="ls-table ls-cards" data-field="files-list">
              <table>
                <thead>
                  <tr>
                    <th>Name</th>
                    <th class="ls-right">Size</th>
                    <th class="ls-right">Changed</th>
                  </tr>
                </thead>
                <tbody>
                  <For each={l().entries}>
                    {(e) => (
                      <tr data-entry={e.name} data-kind={e.kind}>
                        <td class="ls-mono ls-break" data-label="Name">
                          <Show when={e.kind === "dir" || e.kind === "file"} fallback={<span class="ls-muted" title="Links and special files are listed, never opened">{e.name}{e.kind === "link" ? " (link)" : ""}</span>}>
                            <button class="ls-linkbutton ls-mono" data-action={e.kind === "dir" ? "open-dir" : "open-file"} onClick={() => (e.kind === "dir" ? (setOpen(""), void loadList(join(path(), e.name))) : void loadFile(join(path(), e.name)))}>
                              {e.name}{e.kind === "dir" ? "/" : ""}
                            </button>
                          </Show>
                        </td>
                        <td class="ls-right ls-num" data-label="Size">{e.kind === "file" ? size(e.size) : ""}</td>
                        <td class="ls-right" data-label="Changed"><Rel iso={e.modified} /></td>
                      </tr>
                    )}
                  </For>
                </tbody>
              </table>
            </void-table>
            <Show when={l().truncated}>
              <span class="ls-muted ls-small">The list is cut at the daemon's cap.</span>
            </Show>
          </Show>
        )}
      </Show>
      <Show when={open()}>
        <div class="ls-stack" data-field="file-view-card">
          <div class="ls-row">
            <code class="ls-mono ls-break ls-small" data-field="file-view-path">{open()}</code>
            <span class="ls-grow" />
            <CopyText what="the file" text={view} />
            <void-button data-action="file-close" size="sm" ref={listen("void-click", () => setOpen(""))}>
              Close
            </void-button>
          </div>
          <div class="ls-row">
            <Show when={zst()}>
              <label class="ls-inline ls-small">
                <input type="checkbox" data-busy-ignore data-field="file-plain" checked={plain()} onChange={(e) => { setPlain(e.currentTarget.checked); flush(); void loadFile(open()); }} />
                <span>Not decompressed</span>
              </label>
            </Show>
            <label class="ls-inline ls-small">
              <input type="checkbox" data-busy-ignore data-field="file-tail" checked={tailOnly()} onChange={(e) => { setTailOnly(e.currentTarget.checked); void loadFile(open(), e.currentTarget.checked); }} />
              <span>Last {TAIL} lines</span>
            </label>
            <a class="ls-small" data-action="file-raw" href={api.fileRawUrl(props.job.id, open())} download={open().split("/").pop()}>
              Download raw
            </a>
          </div>
          <Show when={viewError()}>
            <void-alert color="error"><span>{viewError()}</span></void-alert>
          </Show>
          <Show when={binary()}>
            <void-alert color="info" data-field="file-binary">
              <span>This file is not text. Download the raw bytes to read it.</span>
            </void-alert>
          </Show>
          <Show when={viewNote() && !viewError() && !binary()}>
            <span class="ls-muted ls-small" data-field="file-note">{viewNote()}</span>
          </Show>
          <Show when={!binary() && !viewError()}>
            <pre class="ls-code ls-wrap ls-outlog" tabindex="0" role="region" aria-label="File; scrolls" data-field="file-view">{view() || "The file is empty."}</pre>
          </Show>
        </div>
      </Show>
    </div>
  );
}

function EngineLog(props: { job: JobDetail }) {
  const [text, setText] = createSignal("");
  const [error, setError] = createSignal("");
  const load = async () => {
    setError("");
    try {
      setText((await api.engineLog(props.job.id, TAIL)).text);
    } catch (e) {
      setText("");
      setError((e as ApiError).message);
    }
  };
  createEffect(() => props.job.id, () => void load());
  return (
    <div class="ls-tab" data-field="engine-log-tab">
      <div class="ls-row">
        <span class="ls-muted ls-small">The last {TAIL} lines of the engine's journal, read while its engine runs.</span>
        <span class="ls-grow" />
        <void-button data-action="engine-log-refresh" size="sm" ref={listen("void-click", () => void load())}>
          Refresh
        </void-button>
        <CopyText what="the engine log" text={text} />
      </div>
      <Show when={error()}>
        <void-alert color="error"><span>{error()}</span></void-alert>
      </Show>
      <pre class="ls-code ls-wrap ls-outlog" tabindex="0" role="region" aria-label="Engine log; scrolls" data-field="engine-log">{text() || (error() ? "" : "Nothing in the journal yet.")}</pre>
    </div>
  );
}

// JobOutputs is the panel; it renders nothing while the daemon does not serve outputs.
export function JobOutputs(props: { job: JobDetail }) {
  const first = filesFirst ? "files" : "log";
  filesFirst = false;
  const engineRuns = () => queue()?.engine?.job === props.job.id;
  return (
    <Show when={queue()?.outputs_enabled}>
      <Panel card="outputs" title="Output" meta="read only, from the daemon's disk" flush>
        {/* the tabs are built again when the engine's tab comes or goes */}
        <Show when={engineRuns() ? "engine" : "plain"} keyed>
          {(kind) => (
            <void-tabs value={first}>
              <void-tabs-list>
                <void-tabs-trigger value="log">Step log</void-tabs-trigger>
                <void-tabs-trigger value="files">Files</void-tabs-trigger>
                {kind === "engine" ? <void-tabs-trigger value="engine">Engine log</void-tabs-trigger> : null}
              </void-tabs-list>
              <void-tabs-content value="log">
                <StepLog job={props.job} />
              </void-tabs-content>
              <void-tabs-content value="files">
                <Files job={props.job} />
              </void-tabs-content>
              {kind === "engine" ? (
                <void-tabs-content value="engine">
                  <EngineLog job={props.job} />
                </void-tabs-content>
              ) : null}
            </void-tabs>
          )}
        </Show>
      </Panel>
    </Show>
  );
}
