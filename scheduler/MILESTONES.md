# Nexus milestones

Nexus is a mechanical experiment queue for the inference test machine (head.example.internal). Agents, a CLI
and a web page submit jobs; a daemon reconfigures the model server, runs approved benchmark steps, posts
numbers-only results and restores the baseline. No AI agent sits in the loop.

**How to read this file.** Each milestone has an exit test: it is done only when that test passes. Boxes are
ticked when the item is finished and checked, not when it is started. The status table is updated whenever a
milestone changes state.

Last updated: 2026-11-19.

## Status

| # | Milestone | State | Needs |
|---|---|---|---|
| 0 | Prototype (Python) | Done | Nothing. Reference only; not shipped. |
| 1 | Core: daemon, queue, runner, CLI | In progress | Nothing. |
| 2 | MCP bridge | In progress (built with 1) | Nothing. |
| 3 | Queue controls | In progress (built with 1) | Nothing. |
| 4 | Live trial on the test machine | Not started | A free slot on the test machine (about 1 hour); milestones 1 to 3. |
| 5 | Web UI | Not started | Milestone 1's API. |
| 6 | Switch-over | Not started | Milestone 4; other sessions told to submit jobs. |
| 7 | Ship to a second machine | Not started | A second machine to try it on. |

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

- [ ] Module layout: `cmd/`, `internal/config`, flat `internal/domain`, `internal/infra/...`
- [ ] Go pinned with mise; builds with `CGO_ENABLED=0`; migrations and default config embedded
- [ ] Config from XDG paths with `nexus config init`; a missing key gives an error naming it
- [ ] Job document: owner, priority, server variant (edits to the baseline: image tag, flags, volumes), steps,
      guards, notification topic
- [ ] Validation in the domain service: approved tools only, argument rules, flag and path patterns, no host
      or port changes
- [ ] Variant rendering and a diff against baseline (`nexus render`)
- [ ] Job store in SQLite with migrations; job state machine
- [ ] Machine-control port with an SSH adapter and a fake adapter
- [ ] Runner: one job at a time; install variant; restart sequence; health and properties check; steps as
      subprocesses; memory guard; timeouts; journal counts; restore and verify the baseline
- [ ] Same-configuration jobs run back to back without a restart
- [ ] Crash recovery; halt on fatal errors, with `unhalt`
- [ ] Numbers-only ntfy posts, split into valid parts
- [ ] REST API on loopback; `nexus daemon`; client verbs `add`, `list`, `status`, `cancel`, `validate`,
      `render`
- [ ] The prototype's 35 cases ported; end-to-end daemon tests

**Exit test:** `go test ./...` passes offline, and an example job runs through the daemon against the fake
machine and the mock server with the baseline restored. Reported: binary size, static-build check, idle
memory.

## 2. MCP bridge

- [ ] `nexus mcp`: a stdio bridge to the daemon's API, with no logic of its own
- [ ] Tools: submit, validate, render, list, status and results, cancel, reprioritize, pause, resume, wait for
      change, describe the job format
- [ ] Tool descriptions complete enough to write a valid job without other documentation
- [ ] Results carry numbers, booleans and short ids only
- [ ] End-to-end tests through MCP: submit, run, status, results; a hostile job rejected; cancel; pause
- [ ] `.mcp.json` snippet in the README

**Exit test:** a fresh agent session, given only the MCP server, submits a valid job and reads its results.

## 3. Queue controls

- [ ] Priority: integer, −100 to 100, default 0; higher first, then position, then submit time
- [ ] `reprioritize` while pending; refused on running or finished jobs; never pre-empts
- [ ] Priority outranks same-configuration batching (tested)
- [ ] `move`: top, bottom, before, after, within a priority level
- [ ] `requeue` a failed or cancelled job as a new attempt
- [ ] `pause` and `resume`; the runner finishes the current job, restores the baseline and waits
- [ ] Dry-run submit: validate, render, and say where the job would land
- [ ] Change endpoint (long-poll or server-sent events)

**Exit test:** the ordering tests pass, including priority against batching and a move followed by a restart
of the daemon.

## 4. Live trial on the test machine

The parts that cannot be checked offline.

- [ ] SSH wrapper and its known-hosts file moved to a durable place; config written with the baseline unit's
      sha256
- [ ] `nexus render` of a real variant matches the hand-made unit used on 2026-11-19
- [ ] Baseline job (no server change) runs; ntfy posts arrive
- [ ] Variant job runs: restart sequence works on the real unit; health answers only after the model has
      loaded; the server's configuration line is recorded
- [ ] Journal counts match a manual count over the same window
- [ ] Baseline restored and verified (sha256, slots and context) after the queue empties
- [ ] Guard trip tested with a harmless threshold
- [ ] Cancel during a step restores the baseline
- [ ] Daemon killed mid-job: recovery restores the baseline and marks the job

**Exit test:** two jobs with different server variants and one baseline job run unattended in priority order,
and the machine ends on the verified baseline.

## 5. Web UI

Served by `nexus daemon` on loopback, embedded in the binary (the owner's Go frontend guide).

- [ ] Main screen: queue state with pause and `unhalt`; what is installed on the server; the running job with
      step, elapsed time and guard readings; pending jobs in run order with a marker where a restart will
      happen; the last 50 finished jobs
- [ ] Actions: cancel, reprioritize, move (drag or buttons), requeue, pause, resume
- [ ] Job detail: document, rendered variant and diff, step results, journal counts, numbers-only results table
- [ ] Submit form: paste, validate, dry-run, submit
- [ ] Live updates from the change endpoint
- [ ] Refuses to serve on a non-loopback address unless config allows it; says so on the page
- [ ] Tests for the UI's API paths; a manual checklist for the page

**Exit test:** a job is submitted, reordered, run and inspected from the page alone.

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

## Later, not scheduled

- Machine settings as job variants (for example firmware power limits, with their own guard and restore)
- Other model servers and other machines behind the machine-control port (an Ansible adapter is possible)
- Authentication, for serving beyond loopback
- Importing results into a dashboard

## Open decisions

| Decision | Options | Needed by |
|---|---|---|
| Where the project lives | In this repository under `docs/inference/nexus/` (current) or its own repository | Milestone 6 |
| Module path | Plain `nexus` (current) or a host-qualified path | Milestone 6 |
| Queue library | A plain SQLite table (current plan, for editable priority and reordering) or the guide's queue library | Milestone 1 |
