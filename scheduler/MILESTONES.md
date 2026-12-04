# Nexus milestones

Nexus is a mechanical experiment queue for the inference test machine (<test-machine>). Agents, a CLI
and a web page submit jobs; a daemon reconfigures the model server, runs approved benchmark steps, posts
numbers-only results and restores the baseline. No AI agent sits in the loop.

**Where it runs.** The daemon runs on the test machine itself, beside the model server, and serves its API
and web page at `http://<test-machine>:8377`. The CLI and the MCP bridge run on other machines and talk to
that address. It is the same binary on both sides.

**How to read this file.** Each milestone has an exit test: it is done only when that test passes. Boxes are
ticked when the item is finished and checked, not when it is started. The status table is updated whenever a
milestone changes state.

Last updated: 2026-11-19.

## Status

| # | Milestone | State | Needs |
|---|---|---|---|
| 0 | Prototype (Python) | Done | Nothing. Reference only; not shipped. |
| 1 | Core: daemon, queue, runner, CLI | Done (offline exit test passed 2026-11-19) | Nothing. |
| 2 | MCP bridge | Built and tested; exit test not yet run | A fresh agent session to try it, after milestone 4. |
| 3 | Queue controls | Done (exit test passed 2026-11-19) | Nothing. |
| 4 | Deploy and live trial on the test machine | Not started | A free slot on the test machine (about 1 hour); milestones 1 to 3. |
| 5 | Web UI at `http://<test-machine>:8377` | In progress | Milestone 1's API; milestone 4's deployment to be visible at that address. |
| 6 | Switch-over | Not started | Milestone 4; other sessions told to submit jobs. |
| 7 | Ship to a second machine | Not started | A second machine to try it on. |
| 8 | Machine settings in jobs | Not started | Milestone 4. |
| 9 | Named states | Built and tested offline | A deploy between jobs, then a state made and applied on the test machine. |
| 10 | Prometheus metrics | Built and tested offline | A scrape job on the machine's Prometheus (not part of this project). |
| 11 | Server block for other model families | Done (proven on the test machine 2026-11-20) | Nothing. |
| 12 | Images built on the machine | Done (proven on the test machine 2026-11-20) | Nothing. |

Open decisions are listed at the end.

## 0. Prototype (Python) — done

A working Python version of the queue, used to settle behaviour before the Go build. It is the reference for
the cases to port and is not committed.

- [x] Job format, validation and the approved-tool list
- [x] Server variant rendered from the baseline unit (two of three hand-made variants match byte for byte; the
      third differs only in where new flags sit)
- [x] Runner against a fake machine: install, health wait, steps, guard, journal counts, restore and verify
- [x] 35 offline tests pass
- [x] Findings carried into the Go build: stop, clear the failure counter, start without blocking, then poll;
      halt on fatal errors until cleared; an unreachable machine returns the job to the queue; a job cannot
      change the server's host or port

## 1. Core: daemon, queue, runner, CLI

One static Go binary, `nexus`, following the owner's Go service guide (hexagonal layout, its library
stack, `mise.toml`).

- [x] Module layout: `cmd/`, `internal/config`, flat `internal/domain`, `internal/infra/...`
- [x] Go pinned with mise; builds with `CGO_ENABLED=0`; migrations and default config embedded
- [x] Config from XDG paths with `nexus config init`; a missing key gives an error naming it
- [x] Clients reach a remote daemon through a configured base URL
- [x] Job document: owner, priority, server variant (edits to the baseline: image tag, flags, volumes), steps,
      guards, notification topic
- [x] Validation in the domain service: approved tools only, argument rules, flag and path patterns, no host
      or port changes
- [x] Variant rendering and a diff against baseline (`nexus render`)
- [x] Job store in SQLite with migrations; job state machine
- [x] Machine-control port with a local adapter (the normal one: the daemon runs beside the model server),
      an SSH adapter and a fake adapter
- [x] Runner: one main-lane job at a time (background-lane jobs run beside it, section 13); install
      variant; restart sequence; health and properties check; steps as subprocesses; memory guard;
      timeouts; journal counts; restore and verify the baseline
- [x] Same-configuration jobs run back to back without a restart
- [x] Crash recovery; halt on fatal errors, with `unhalt`
- [x] Numbers-only ntfy posts, split into valid parts
- [x] REST API on a configured listen address (loopback by default);
      `nexus daemon`; client verbs `add`, `list`, `status`, `cancel`, `validate`,
      `render`
- [x] The prototype's 35 cases ported; end-to-end daemon tests
- [x] The daemon waits for a listen address that does not exist yet (`listen_wait`, retry with a growing
      pause), so the user unit needs no wait for the listen address
- [x] A tool in the approved list can set environment variables (for example where its cases are)

**Exit test:** `go test ./...` passes offline, and an example job runs through the daemon against the fake
machine and the mock server with the baseline restored. Reported: binary size, static-build check, idle
memory.

## 2. MCP bridge

- [x] `nexus mcp`: a stdio bridge to the daemon's API, with no logic of its own
- [x] Tools: submit, validate, render, list, status and results, cancel, reprioritize, pause, resume, wait for
      change, describe the job format
- [x] Tool descriptions complete enough to write a valid job without other documentation
- [x] Results carry numbers, booleans and short ids only
- [x] End-to-end tests through MCP: submit, run, status, results; a hostile job rejected; cancel; pause
- [x] `.mcp.json` snippet in the README
- [x] Tools for the queue controls: move, requeue, run order, dry-run submit

**Exit test:** a fresh agent session, given only the MCP server, submits a valid job and reads its results.

## 3. Queue controls

- [x] Priority: integer, −100 to 100, default 0; higher first, then position, then installed configuration, then submit time
- [x] `reprioritize` while pending; refused on running or finished jobs; never pre-empts
- [x] Priority outranks same-configuration batching (tested)
- [x] `move`: top, bottom, before, after, within a priority level
- [x] `requeue` a failed or cancelled job as a new attempt
- [x] `pause` and `resume`; the runner finishes the current job, restores the baseline and waits
- [x] Dry-run submit: validate, render, and say where the job would land
- [x] Change endpoint (long-poll or server-sent events)
- [x] `order`: the pending jobs in run order, with a mark where the model server will be restarted
- [x] `pause-job` and `resume-job` (CLI, REST, MCP `job_pause` and `job_resume`, page): graceful at the end of
      the current unit (from `progress.json`) or `--now`; hold the server or yield it; state `paused`; resume
      re-runs the step with the same `--out` and counts it; survives a daemon restart; cancel while paused
- [x] Pause, "Keep running" and Resume on the job's own page as well as on the queue's page
- [x] Graceful pause by request file for tools that run several things at once (`pause: file`): the
  queue writes `pause.request`, the tool finishes what runs and exits 75 (a clean pause); `pause_wait`
  (default 30 min) then a stop by signal, recorded as forced; a withdrawn pause and a resume remove the
  file; status and the page say what is waited for and for how long
- [x] A job that yielded the server resumes in its turn (priority, position, submit time), not ahead of
  the queue; a job that holds the server still runs next; the order view marks it "resumes"
- [x] The answer to `pause-job` says what will happen when the step has reported no progress yet

**Exit test:** the ordering tests pass, including priority against batching and a move followed by a restart
of the daemon.

## 4. Deploy and live trial on the test machine

Installing the daemon on the test machine, and the parts that cannot be checked offline.

- [ ] Binary, benchmark scripts and cases copied to the test machine; config written with the baseline unit's
      sha256, the listen address and the local machine adapter
- [ ] systemd user unit installed; it waits for the listen address before listening
- [ ] API answers at `http://<test-machine>:8377` from the development laptop; CLI and MCP work against it
- [ ] `nexus render` of a real variant matches the hand-made unit used on 2026-11-19
- [ ] Baseline job (no server change) runs; ntfy posts arrive
- [ ] Variant job runs: restart sequence works on the real unit; health answers only after the model has
      loaded; the server's configuration line is recorded
- [ ] Journal counts match a manual count over the same window
- [ ] Baseline restored and verified (sha256, slots and context) after the queue empties
- [ ] Guard trip tested with a harmless threshold
- [ ] Cancel during a step restores the baseline
- [ ] Daemon killed mid-job: recovery restores the baseline and marks the job
- [x] A new version is deployed without interrupting the job in progress: each step runs as a transient
      systemd user unit under a small supervisor; on SIGTERM the daemon leaves it running; the next daemon
      takes it over (no resume, no restart, the model server untouched, each notification once), reads the
      result of a step that ended meanwhile, or falls back to the resume path. `daemon stop --with-job`,
      `nexus version`, the running build in `status` and on the page. Tested offline with detached
      processes and with systemd user units on the development laptop.
- [x] Deploy without interruption checked on the test machine: restart the service during a real job
  Note: checked on the test machine on 2026-11-20: a running step kept its process through two
  restarts of the daemon.
- [x] The SSH form of the machine adapter assumes no POSIX login shell on the far side: every command
  travels as one shell-neutral word and is run by `bash` (tested with fish as the login shell)
- [x] Gufo's `event=configured` line is the last one since the restart, not the first

**Exit test:** two jobs with different server variants and one baseline job run unattended in priority order,
and the machine ends on the verified baseline.

## 5. Web UI

Served by `nexus daemon` at `http://<test-machine>:8377`, embedded in the binary (the owner's Go
frontend guide: `web/`, Vite, the `ui` build tag). Built with SolidJS and the Voidable component library
(`@voidable/ui`, `@voidable/theme`), styled only through its tokens.

- [x] Main screen: queue state with pause and `unhalt`; what is installed on the server; the running job with
      step, elapsed time and guard readings; pending jobs in run order with a marker where a restart will
      happen; the last 50 finished jobs
- [x] Actions: cancel, reprioritize, move (drag or buttons), requeue, pause, resume
- [x] Job detail: document, rendered variant and diff, step results, journal counts, numbers-only results table
- [x] Submit form: paste, validate, dry-run, submit
- [x] Live updates from the change endpoint
- [x] Uses Voidable components and tokens throughout; light and dark follow the theme
- [x] Warns in the log and on the page when the listen address is not loopback (there is no authentication); both warnings were removed later
- [x] Tests for the UI's API paths
- [x] The build agent has driven the page itself in a real browser with Playwright, step by step, reading a
      screenshot after each step: empty queue, submit (validate, dry-run, submit), a rejected job, run order
      with the restart marker, reprioritize, move, pause and resume, a running job updating live, cancel,
      a failed job and requeue, halt and `unhalt`, job detail, the open-address warning, light and dark,
      a narrow window, keyboard-only use, and a daemon restart with the page open
- [x] That walk-through kept as a repeatable Playwright suite with a `mise` task
- [x] Screenshots of each step reviewed before the page is shown to the owner
- [x] `GET /v1/jobs/{id}/render` for the job page; pending entries carry their server configuration
- [x] `/ui/health` and `/ui/` say so when the binary was built without the page
- [x] Node and pnpm pinned with mise; `mise run release:ui` builds the static binary with the page inside
- [x] Notes (toasts) appear in a strip above the page's head, cover nothing that is read, and expire
- [x] A confirmation that restarts Gufo now (Apply, Make default, editing the installed state) names
  what is being served and says that clients of the model server are cut off
- [x] An open page picks up a new build after a deploy: `ui_build` in the queue state, one reload by
  itself on the same route when nothing is being typed, a notice otherwise, never a reload loop;
  `index.html` is not cached and the hashed assets are immutable

**Exit test:** a job is submitted, reordered, run and inspected from the page alone, at
`http://<test-machine>:8377`.

## 6. Switch-over

- [ ] systemd user unit installed and enabled
- [ ] Other agent sessions given the MCP entry and told to submit jobs, not send requests by message
- [ ] The hand-run driver scripts and the separate Python notifier retired
- [ ] Python prototype removed
- [ ] README: job format, CLI, MCP, safety rules, install
- [ ] Code committed

**Exit test:** one full night of experiments runs from queued jobs with no agent driving them.

## 7. Ship to a second machine

- [ ] Binary copied to another machine; `config init`; daemon and MCP work there
- [ ] "Install on another machine" section of the README followed as written, with nothing missing

**Exit test:** a job runs from the second machine against the same test machine.

## 8. Machine settings in jobs

A job can set firmware and power settings for its run, the same way it sets a server variant: allowlisted,
range-checked, guarded, and restored and verified afterwards.

Settings the test machine exposes to Linux (read on 2026-11-19):

| Setting | Where | Values | Baseline on mains |
|---|---|---|---|
| Sustained, fast and fastest package power limits | firmware attributes `ppt_pl1_spl`, `ppt_pl2_sppt`, `ppt_pl3_fppt` | 35–85, 40–95, 50–115 W on mains; lower ranges on battery | 60 / 70 / 85 |
| APU and platform fast limits | `asus-nb-wmi`: `ppt_apu_sppt`, `ppt_platform_sppt` | not yet read | not yet read |
| Platform profile | `platform_profile` | quiet, balanced, performance | performance |
| Fan curve | `asus_custom_fan_curve` hwmon, 8 points per fan | temperature and duty pairs | firmware curve |
| Battery charge limit | `BAT0/charge_control_end_threshold` | 0–100 % | 60 |
| CPU energy preference, governor, boost | cpufreq | per driver | performance, performance, on |
| GPU power level | `power_dpm_force_performance_level` | auto, low, high, manual | auto |
| GPU memory limit | `ttm` `pages_limit` | pages | 29,884,416 (114 GiB) |

Settings that exist only in the firmware setup screen (the GPU memory carve-out, Secure Boot) need a reboot
and are not part of this milestone.

- [ ] A `machine` block in the job document: named settings only, each with a range read from the firmware
      at run time, never a path or a command
- [ ] Baseline values recorded before the first change; restored and read back after the job, on failure,
      on cancel and on daemon start
- [ ] A settings guard while any setting is off baseline: temperature limit, battery discharging, mains lost,
      time limit; a trip restores the baseline and fails the job
- [ ] Refuses to run a settings job on battery unless the job says so; records the power source and the
      limit read-backs with every step
- [ ] Actual package power sampled during the job and reported with the results (the limits shown are not
      always the power delivered: seen on battery on 2026-11-19)
- [ ] Jobs with the same machine settings and server variant run back to back without resetting
- [ ] Write access through a udev rule that gives one group write access to exactly the named sysfs files;
      the daemon stays unprivileged and there is no root helper (decided 2026-11-19)
- [ ] Shown in the web UI: current settings against baseline, and the guard's readings

**Exit test:** a job runs a benchmark at a raised power limit and the machine ends on the verified baseline;
a forced guard trip restores the baseline within one sample interval.

## 9. Named states

What the machine runs while the queue has no experiment. The queue is for experiments, and a job's
configuration stays its own `server` block on the baseline unit. A state is a named, managed Gufo
configuration for the rest of the time (general serving with a set number of slots, say). States are rows
in the database: created through the API or from the operator's seed files, any number, none in the program.

- [x] States in the database: name, description, the edits of a job's `server` block, checked by the same
      rules; rendered sha256, slots and context shown; no state, name or limit in the code
- [x] `nexus state list | show | set | remove | apply | default | import | log`, REST (`/v1/states`,
      `/v1/state/...`) and MCP (`state_list`, `state_get`, `state_set`, `state_remove`, `state_apply`,
      `state_set_default`); lists page and work with no states
- [x] A default state (a pointer, or none): where the runner restored the baseline (queue emptied or paused,
      after a failed or cancelled job, after a halt is cleared) it installs the default and verifies it by its
      rendered sha256 and by the slots and context its own unit asks for; with no default the baseline unit is
      restored as before
- [x] `state apply`: now when the queue has no work; refused while it works, or once when it next empties with
      `--when-idle`; what is applied stays until the next job; `--baseline` applies the baseline unit
- [x] A state has no end: no steps, timeout, progress or history entry; installed once and left alone. A log
      of state changes (when, what, from, to, by)
- [x] A state that cannot be installed (image missing, health, props) is marked, reported once and passed
      over; the next choice is taken, in the end the baseline unit
- [x] Removal refused for the default, the installed state and one about to be applied
- [x] Seeds: `states.d/*.yaml` beside the configuration and `state import FILE`; a seed only adds and never
      overwrites or brings back what was changed or removed through the API, unless `--replace`; `state show`
      says whether a state came from a seed
- [x] Page: "Serving · NAME · since", the Gufo figure names the state and whether it is the default, a States
      view with the diff, Apply, Make default, Edit and Remove with a confirmation that says what restarts,
      and the log of changes
- [ ] On the test machine: a serving state made, applied and set as the default; a job takes the machine and
      the default returns
- [x] A refused state says "invalid state" and "by a state" (it said "job")

**Exit test:** with a default state set, a variant job and a cancelled job each end with the machine on the
verified default state, and nothing restarts while the queue stays empty.

## 10. Prometheus metrics

So that the machine's other telemetry (package power, temperatures, memory, Gufo's own metrics) can be joined
with the job, step and span that ran at the same moment.

- [x] `GET /metrics` on the daemon's listener, Prometheus text format, the official Go client with its own
      registry (process metrics only, no Go runtime metrics); `metrics.enabled` (default on)
- [x] Join keys, value 1 and present only while true: `nexus_job_running_info`,
      `nexus_span_running_info`, `nexus_installed_info`, `nexus_build_info`
- [x] Queue, job and step gauges; counters for finished jobs, steps and spans, Gufo restarts (with a
      histogram of restart time), guard trips, notifications and Gufo log events
- [x] Label values are ids only (the span reader's rule); job-labelled series exist only for the running job;
      the number of series does not grow with the number of jobs (tested)
- [x] README: every metric and label, a scrape job, and PromQL for shading, joining and power per span
- [ ] Scraped by the machine's Prometheus; one dashboard panel joined with a real job
  Note: the machine's Prometheus scrapes the daemon since 2026-11-20; the dashboard panel is still to do.

**Exit test:** a power graph of a real run is cut per span with the documented query.

## 11. Server block for other model families

What a job (or a state) needs to run a model that is not the baseline's: memory settings of the unit,
units that must not run beside it, and a tool whose flags resemble one another.

- [x] `service` in a server block: allowlisted `[Service]` settings (`limits.service_settings`; the
  program has a value rule for `MemorySwapMax`, `MemoryHigh`, `MemoryMax`, `TimeoutStartSec`), replaced
  in place or added to the section, shown in the diff, part of the configuration's identity
- [x] `companions` in a server block: allowlisted units (`limits.companions`) stopped after the variant
  is installed and before the wait for the server, verified inactive; started again and verified active
  when the machine leaves that configuration; a companion that does not start again halts the runner
  (`companion_restore`), one that does not stop fails the job (`companion_stop`); recorded in the run
- [x] Both work in states as well as in jobs
- [x] Tool flags: with a tool's `flags` listed, a job's flag is resolved as the tool's parser does
  (exact, else a unique abbreviation) before it is compared with the injected, forbidden and
  restricted flags; without the list, `allow` names flags that are their own; the refusal says which
  rule fired
- [x] `nexus format --tools` prints what each tool accepts, with the values of restricted flags;
  the README says how to add a model label
- [x] Checked end to end offline: another model, slots and context, flags removed; the check after the
  restart expects the variant's own slots and context; protected flags stay protected
- [x] On the test machine: a job for the second model family runs with its memory setting and with
  the companion unit stopped, and the baseline and the companion are back afterwards
  Note: done on 2026-11-20: another model family (image 0.33.0, six sessions at 102,400, a `[Service]`
  setting, the companion stopped) was installed in 31 s and ran; the queue went on to a baseline-model
  job with the companion started again.

**Exit test:** a job for the second model family runs unattended and the machine ends on the verified
baseline with the companion unit active.

## 12. Images built on the machine

So that model-server images can be built from source on the test machine, as queue jobs, and then be
chosen by jobs and states.

- [x] `image_tag` accepts the tags of locally built images: `limits.local_image_tags` (anchored patterns)
  under `limits.local_image_name`; such a tag renders `Image=<name>:<tag>` and `Pull=never`; any other
  tag behaves as before; with no name configured the feature is off
- [x] A local image is never pulled and is refused when absent: the runner asks the machine's image
  store before it touches the unit and fails the job with `image_absent` without a restart; submit,
  validate and dry run say so as a warning (they do not refuse, so a job can wait behind its build)
- [x] `run.image_id` for every job (job page, `status`), and `image` (12 digits) on
  `nexus_job_running_info`
- [x] A tag that was built again is another configuration: the server is restarted although the unit is
  the same, and the run record and the job's page say that the tag was rebuilt
- [x] `"server": "stopped"`: the model server (and the units that belong to it) stopped for a job whose
  tools are all marked `needs_server: false`; verified inactive, no health wait; the usual restore
  afterwards, verified; `builds_images` marks a build tool
- [x] Tests in the domain, the service over the fake machine, end to end and on the page; README and the
  example configuration
- [x] On the test machine: a build job runs with the model server stopped and leaves an image; a job
  runs from it; the baseline is back and verified afterwards
  Note: done on 2026-11-20: a build job ran with the server stopped and the server was restored; a job
  then ran on a locally built `rel-` tag with `Pull=never` and its image id recorded.

**Exit test:** an image built from source by a queue job serves a job's experiment, and its id is in that
job's record.

## 13. Background lane

So that the test machine stays busy: downloads and model moves (tools `model_fetch` and `model_store`)
run beside the one-at-a-time GPU jobs, without touching the model server.

- [x] Job field `lane`: `"main"` (the default, as before) or `"background"`; a job without it is unchanged
- [x] A background job's `server` is left out or `"any"` (a new value: the server is neither changed,
  restarted nor checked); `baseline`, `stopped` and edits are refused for it, and `"any"` is refused for
  a main job
- [x] Every step's tool of a background job is in `limits.background_tools` (default `model_fetch`,
  `model_store`); refused at submit, validate and dry run otherwise
- [x] `limits.background_slots` (default 1, from 1 to 8) background jobs run at once, beside the one main
  job; they start in priority then submit order, as the main lane does
- [x] Progress, heartbeat and stall detection, guards, spans, notifications (the lane is in the start and
  the finish messages of a background job), results under `results_root/<id>/`, cancel, pause and
  resume, reprioritize, move, order and requeue work as in the main lane
- [x] Global `pause` pauses both lanes: what runs finishes, nothing new starts
- [x] The lane is stored with each job (migration 004, existing jobs read as main); after a daemon restart
  a background job is taken over, or resumed (a resume is counted), as a main job is
- [x] `nexus list` shows a LANE column; `status` shows the background jobs that run and how many wait
- [x] Tests: domain rules, store, service over the fake machine (a background job beside a main one, the
  slot limit, pause of both lanes, cancel, pause and resume, restart), configuration, end to end
- [ ] On the test machine: a `model_fetch` job runs beside a GPU job, and the server is not restarted for it

**Exit test:** a weight download queued as a background job finishes while a benchmark job runs on the
server, and neither waits for the other.

## 14. Stall detection and the page's lanes

So that a step whose tool stops moving is noticed, and so that the page shows the background lane.

- [x] `limits.stall_minutes` (default 15; 0 off; from 0 to 1440): a running step whose tool reports progress
  and whose `done` or `current` has not changed for that long is flagged stalled, in either lane
- [x] One notification `nexus step stalled JOB/STEP` (priority 4; `job`, `step`, `done`, `total`,
  `minutes_since_change`, `lane`) and one `nexus step resumed progress JOB/STEP` (priority 3) when
  progress moves again; a stall is announced once, also across a restart
- [x] Metric `nexus_step_stalled` (1 while stalled, 0 while it moves; `job_id`, `step`), for both lanes
- [x] `stalled_since` on the step's record and in `progress` (status, job_get, the queue's progress, and
  each background job's progress)
- [x] Job field `stall_fail_min` (a step, 1 to 1440 whole minutes): a step stalled that long is stopped as a
  timeout is, with outcome and error `stalled` (the job fails and the baseline is restored)
- [x] Steps whose tool reports no progress are never checked; documented in the README
- [x] Page: the background lane shows its running jobs with their own bars and the pending background
  jobs in the pending list with a "background" marker; the queue summary shows background running,
  pending and slots; a stalled step shows a "stalled N min" badge (text, not colour alone)
- [x] Page checks: the accessibility checks (axe-core) run on the new elements; walk-through test 29
  runs a stalled main job, a stalled and a waiting background job on a daemon of its own
- [x] Unit tests: domain (`stall_fail_min` parsing, progress movement), configuration bounds, service
  (flagged then resumed, check off, no progress, stopped by `stall_fail_min`, background stall in the
  queue state), metrics
- [ ] On the test machine: a real tool's stall is posted and shown on the page (not done in this change)
- [x] Per-tool stall threshold: a tool's `stall_minutes` in `tools` (absent: `limits.stall_minutes`; 0: off
  for that tool; 1 to 1440). A step's `stall_fail_min` needs the check on for its tool. Documented in the
  README ("Stalled steps") and in `config.example.yaml`. For a tool whose progress unit is a whole SWE-bench
  task (5 to 135 minutes), a fixed 15 minutes fired constantly
- [x] A step taken over after a restart starts its stall clock at the takeover (later of the takeover and
  the progress file's modification time); a flag from before the restart is dropped without a message
- [x] The background lane starts after a restart that takes a running main step over (the lane used to wait
  for that job to end); a background job that cannot start logs at debug level why (no slot, paused, halted)
- [x] A request whose context ended (client gone, shutdown) maps to 503 (cancelled) or 504 (timed out) and is
  logged at debug level, not as "unhandled domain error" at error level

## 15. GPU clocks

So that a job or a step can pin a GPU's clocks and be compared with another at `auto`, with the vendor in one adapter.

- [x] Job and step field `gpu_clocks` (`"auto"` or `performance_level` and clocks named as the device names
  them, each an MHz value or a list); the step's replaces the job's; any clock implies the device's pin
  level; unmentioned clocks stay free; `gpu_settle_s`
- [x] Vendor-neutral port in `internal/domain/gpu.go` (`GPUClockReader`: Describe, Read; `GPUClockControl`:
  Apply, Restore; sentinels `ErrGPUUnavailable`, `ErrGPUClockMismatch`, `ErrGPUApply`); clock names, MHz
  levels and performance levels are data from `Describe`, not constants
- [x] One check for REST, MCP and the command line against the device's description (unknown clock, MHz not
  offered with the levels it offers, level not offered, clocks with another level, 1 to 10000 MHz, not in
  the background lane, refused when `gpu_clocks.driver` is `none`)
- [x] Runner (main lane): baseline at start; apply after the server is healthy, read back, settle, sample at
  1 Hz into `gpu_clocks.jsonl` (`clocks` map); restore and verify after every outcome; an applied mark that
  survives a restart; `gpu_clocks_mismatch`, `gpu_clocks_apply`, and halt `gpu_clocks_restore` with an urgent ntfy
- [x] Step record `gpu_clocks` (requested, applied, summary `clocks`, samples); queue state `gpu_clocks`
  (`clocks`, `domains`); `nexus status` line; metrics `nexus_gpu_clocks_applied` and
  `nexus_gpu_clock_mhz{domain}`
- [x] Adapters in `internal/infra/gpu/`: `amdgpu` (sysfs reads and root-helper writes over the machine's
  command channel, local or ssh), `fake`, `none`; chosen by `gpu_clocks.driver` in `cmd/daemon` only
- [x] Root helper `nexus-amdgpu-clocks` (stdlib only, static): `set`, `restore`, `show`; its own device scan;
  five files and checked values; symlinks stay inside the device directory; fixed sysfs root, no environment
  or flags; every write logged to the system journal; install and sudoers steps in the README
- [x] Build tasks: `mise run release:ui` builds the page and both binaries; `build:web` and `build:go` exist
- [x] Page: a GPU clocks row with a "pinned" badge on the queue page; per-step setting and summary on the
  job page, readable at 390 px
- [x] Tests: helper, domain validation, adapters (amdgpu over a fake sysfs, fake, none), service over the
  fake GPU (including a device with other clock names), configuration, metrics, end to end, Playwright
- [ ] On the test machine: the helper is installed, a pinned and an auto step run in one job, and the clocks read back as requested

## 16. A tool's temporary failure yields

A tool that exits with a status that means "run me again when the host is back" (75, EX_TEMPFAIL, for a
benchmark whose external container host disappeared) must not fail the step and run the aggregate after it.

- [x] `yield_exits` in a tool's entry (1 to 255, at most 8, no duplicates; default none); `limits.max_tool_yields`
  (default 3, 1 to 20)
- [x] A status in `yield_exits` with no pause asked for ends the step as `yielded` (not failed, `exit` kept, no
  `error`); the later steps do not run; the job is paused with the server given up, as `pause-job --yield` does
  (baseline and GPU clocks restored, other jobs run; a background job frees its slot); it keeps its priority and
  position. A status 75 that answers a pause request (`pause: file`) is still a clean pause
- [x] `resume-job` puts the job back in line; it installs its server again and runs the same step again with the
  same `--out`; the steps before it do not run again
- [x] The record: `yield_reason` (`tool_exit`) and `yield_exit` on the step and the pause, `yields` on the job's
  run; the `yield_limit` error (step and job; the job stops) after more than `max_tool_yields` yields of one job
- [x] ntfy `step yielded JOB/STEP` (priority 4), metric `nexus_steps_finished_total{outcome="yielded"}`, the page
  (row, job view, badge)
- [x] Pause wording: a main job's hold says the main lane is held and names `--yield`; a background job's pause
  says its slot is freed and the main lane continues (no `server` in its ntfy post); the page says
  "Main lane held by paused job ID"
- [ ] A "wait until" trigger that resumes a yielded job by itself (the host answers again, a time of day). Future
  work: today `resume-job` is by hand

## 17. Server journal per job

People who analyse runs pulled the model server's journal by hand for each job's window. The runner saves it.

- [x] Port `ServerJournaler` (`ServerJournal` and `Zone`): the machine writes `server-journal.log.zst` in the
  job's results directory (journalctl, then zstd level 12, a temporary name, a rename), capped by
  `limits.server_journal_max_mib`; only a size and a flag come back. Shell adapter (local and SSH), fake
- [x] Window: from the install or restart (or the first step when the server is reused), to the job's end before the
  restore, on the machine's clock; the start is kept on the job record, so a daemon restart keeps it
- [x] `run.server_journal` (path, since, until, load_in_window, bytes, truncated, error); a failure never fails the
  job; metric `nexus_server_journal_captures_total{outcome}`; `server_journal.enabled`
- [x] Page: a "Server journal" line in the job view (window, load or no load, size, copyable path, truncated or error)
- [x] Tests: configuration, service over the fake machine (window rules, daemon restart, failure, cap, background,
  stopped, disabled), adapters (the command line in both forms, refusals, failure codes), metrics, end to end,
  Playwright
- [ ] On the test machine: a job's journal is saved, `zstd -dc` reads it, and it holds the model load and the memory
  reservations logged at load

## Later, not scheduled

- Firmware-setup settings that need a reboot (the GPU memory carve-out), driven through the network KVM
- Other model servers and other machines behind the machine-control port (an Ansible adapter is possible)
- Authentication. Today the page and API are open to anything that can reach the listen address
- Importing results into a dashboard

## Open decisions

| Decision | Options | Needed by |
|---|---|---|
| Where the project lives | In this repository under `docs/inference/nexus/` (current) or its own repository | Milestone 6 |
| Module path | Plain `nexus` (current) or a host-qualified path | Milestone 6 |
| Licence | Apache-2.0 (`LICENSE`) | Milestone 6 |
| Queue library | A plain SQLite table (current plan, for editable priority and reordering) or the guide's queue library | Milestone 1 |
