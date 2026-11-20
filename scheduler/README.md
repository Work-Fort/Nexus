# nexus: the experiment queue

nexus runs inference experiments on a test machine from job documents, with no agent in
the loop. A job says which server configuration it wants and which experiment tools to run.
The daemon restarts the model server (Gufo) with that configuration, runs the tools under a
memory guard, posts the numbers to ntfy, and puts the original configuration back.

It is one static binary, `nexus`:

- `nexus daemon`: the runner, the REST API and the MCP endpoint (a systemd user service).
- `nexus mcp`: a stdio bridge so an agent can drive the queue through MCP.
- `nexus add`, `list`, `status`, ...: command-line verbs. Each is a call to the daemon.

## Build

Go is pinned in `mise.toml`. Use mise so the pinned version is the one that builds:

```
cd docs/inference/nexus
CGO_ENABLED=0 mise exec -- go build -trimpath -ldflags "-s -w" -o ~/.local/bin/nexus .
```

Or `mise run build:go`, which writes `build/nexus`. The binary needs nothing beside it
at run time: the database migrations and the starter configuration are built in. Do not
commit binaries.

## Install on another machine

1. Copy the `nexus` binary to `~/.local/bin/`.
2. Run `nexus config init`. It writes `~/.config/nexus/config.yaml` with every key
   explained. Fill in the keys marked REQUIRED: the model server's URL, the baseline unit's
   sha256, the SSH wrapper script, the results directory and the tool allowlist (with
   absolute paths to the experiment scripts on that machine). Then run
   `nexus config check`. A missing key is named in the error.
3. Install the user service and start it:

   ```ini
   # ~/.config/systemd/user/nexus.service
   [Unit]
   Description=nexus experiment queue

   [Service]
   ExecStart=%h/.local/bin/nexus daemon
   Restart=on-failure
   # On stop, the runner restores the baseline server before it exits. Give it time.
   TimeoutStopSec=25min

   [Install]
   WantedBy=default.target
   ```

   ```
   systemctl --user daemon-reload
   systemctl --user enable --now nexus.service
   ```
4. For agents, add the MCP entry (see "MCP" below).

Nothing about a machine is compiled in. Every key can also come from the environment:
`NEXUS_` plus the key in capitals, with `__` between levels
(`server.base_url` is `NEXUS_SERVER__BASE_URL`).

Files: configuration in `~/.config/nexus/`, the SQLite database in
`~/.local/share/nexus/`, results under `results_root` from the configuration.

## Write a job

A job is one JSON document. See `examples/`.

```json
{
 "id": "ram16g",
 "owner": "research",
 "priority": 10,
 "notes": "free text for people; never posted",
 "server": {"flags": {"--cache-ram-bytes": "17179869184", "--log-level": "debug"}},
 "steps": [
  {"tool": "compaction_cost", "args": ["exp3", "--cases", "w102-k3wjpm", "--reps", "1", "--arms", "ii"]}
 ],
 "guards": {"min_mem_available_gib": 6, "step_timeout_min": 120, "job_timeout_min": 240},
 "notify": {"topic": "nexus", "spans": true}
}
```

- `id`: letters, digits, `.`, `_`, `-`, at most 48. It names the results directory and the
  `--config-tag` of every step. An id is never reused. Leave it out to get one assigned.
- `priority`: an integer from -100 to 100, default 0. Higher runs first. Equal priorities run
  in the order they were submitted, except that a job whose server configuration is already
  installed goes first among its equals. Priority never interrupts a running job. It can be
  changed while the job is pending (`nexus reprioritize ID N`).
- `server`: `"baseline"`, or edits to the baseline unit:
  - `image_tag`: for example `"0.35.0"`. The image must already be on the test machine.
  - `flags`: flags of the `gufo serve` line. A value replaces the flag's value in place. A
    flag the baseline does not have is added at the end of the command. `null` removes a
    flag. `true` adds a flag that takes no value.
  - `volumes`: host path (`~/.local/share/gufo/...`) to container path; add `:ro` for
    read-only.

  A job never supplies a whole unit file. `nexus render JOB.json` shows what would be
  installed.
- `steps`: each names a tool from the allowlist in the configuration and its arguments. The
  queue adds `--out`, `--config-tag`, `--server-flags` and `--base-url` itself; a job may
  not pass them. A step may set `timeout_min`.
- `guards`: a step is stopped if the test machine's `MemAvailable` falls below
  `min_mem_available_gib` (default 6), or a time limit passes (defaults: 180 minutes per
  step, 720 per job).
- `notify`: `spans: false` posts only the start and the finish of the job.

`nexus format` prints the format with the tools and limits this daemon allows.

## Commands

```
nexus add JOB.json           check the job and queue it (- reads standard input)
nexus validate JOB.json      check only
nexus render JOB.json        print the variant unit and its diff; changes nothing
nexus list [--state S] [--owner O] [--json]
nexus status [ID]            the queue's state, or one job with step results and spans
nexus cancel ID              pending: removed. running: step stopped, baseline restored
nexus reprioritize ID N      change a pending job's priority
nexus pause | resume         the runner finishes the current job, restores, waits
nexus unhalt                 clear the halt flag after a fatal error has been looked at
nexus format                 the job format, allowlisted tools and limits
nexus config init | check | path
nexus daemon                 run the queue
nexus mcp                    the MCP bridge (stdio)
```

`--addr host:port` names another daemon; `--config FILE` another configuration file.

## REST API

The daemon listens on a loopback address only (default `127.0.0.1:7391`). The command line
and the MCP tools use the same operations, so any session on the machine can also use plain
HTTP. `/docs` shows the full API; `/openapi.json` is the schema.

```
POST /v1/jobs                  submit (the job document is the body)
POST /v1/jobs/validate         check only
POST /v1/jobs/render           the variant unit and its diff
GET  /v1/jobs?state=&owner=&limit=&offset=
GET  /v1/jobs/{id}             state, step results, log counts, results path, spans
POST /v1/jobs/{id}/cancel
PUT  /v1/jobs/{id}/priority    {"priority": N}
GET  /v1/queue                 paused, halted, what is installed, current job and step
POST /v1/queue/pause | resume | unhalt
GET  /v1/job-format
GET  /v1/health
```

## MCP

Add this to a Claude Code session's `.mcp.json`:

```json
{
  "mcpServers": {
    "nexus": {
      "command": "nexus",
      "args": ["mcp"]
    }
  }
}
```

`nexus mcp` relays MCP between the agent and the daemon. The tools run in the daemon,
with the same checks as the REST API.

| Tool | What it does |
|------|--------------|
| `job_format` | Describes the job document: fields, allowlisted tools, limits, defaults |
| `job_validate` | Checks a job without queueing it |
| `job_render` | Shows the unit a job would install and its diff against the baseline |
| `job_submit` | Checks a job and queues it |
| `job_list` | Lists jobs; filter by state and owner |
| `job_get` | One job: state, step results, exit codes, log counts, results path, spans |
| `job_cancel` | Cancels a pending or running job |
| `job_reprioritize` | Changes a pending job's priority |
| `queue_status` | Paused or halted, what is installed, the current job and step |
| `queue_pause` | The runner finishes the current job, restores the baseline, waits |
| `queue_resume` | Resumes a paused queue |

An example exchange (tool call, then the result's text):

```
job_submit {"job": {"owner": "research", "priority": 5, "server": {"flags": {"--cache-ram-bytes": "17179869184"}},
            "steps": [{"tool": "compaction_cost", "args": ["exp1", "--cases", "w102-k3wjpm", "--reps", "1"]}]}}
-> {"id":"job_0b0e...","state":"pending","priority":5,"owner":"research", ...}

job_get {"id": "job_0b0e..."}
-> {"id":"job_0b0e...","state":"done","run":{"restarted":true,"steps":[{"name":"01-compaction_cost-exp1",
    "outcome":"ok","exit":0,"spans":9}],"journal":{"counts":{"capture_refused:byte_capacity":2},"byte_capacity":2},
    "results":"/home/.../queue-results/job_0b0e..."},"spans":[{"step":"01-compaction_cost-exp1",
    "name":"exp1-w102-k3wjpm-rep1-B-none@job_0b0e...","data":{"stall_s":12.412,"summary_s":9.87, ...}}]}

job_submit {"job": {"owner": "research", "steps": [{"tool": "bash", "args": ["-c", "id"]}]}}
-> error: invalid job: step 1: the tool is not in the allowlist (compaction_aggregate, compaction_cost, run_bench)
```

## What the runner does

1. Takes the pending job with the highest priority (see `priority` above). If the server
   already runs that job's configuration, it does not restart it.
2. Otherwise it writes the variant unit, restarts the server and waits for `/health`. If the
   server does not come up, the job fails, the baseline is restored and the next job runs.
3. Runs the steps one after another. A step that exits with an error is recorded and the
   next step still runs. A guard trip, a time limit or a cancel stops the job.
4. Counts `capture_refused` and `snapshot...` log lines by reason, and `byte_capacity`
   lines, in the server's journal for the time the job ran.
5. Posts to ntfy: job started, each finished span, each finished step, job finished. A
   failure posts at priority 4. Posts wait in the database until ntfy takes them.
6. When the queue is empty, on `pause`, on a stop signal and after a guard trip, it restores
   the baseline unit and checks its sha256 and `/props` (slots and context).

A job moves through these states: `pending`, `installing`, `running`, `collecting`,
`restoring` (only when its end forces a restore), then `done`, `failed` or `cancelled`.

If the daemon is killed, the next start looks at the job it left unfinished. A tool marked
`resumable` is run again with the same `--out` (the experiment scripts skip finished spans);
otherwise the job is marked failed. A step process that outlived the daemon is killed first.

## Safety rules

- **One daemon.** A lock on the database allows only one. The lock dies with its process.
- **The unit must be ours.** The runner touches the unit only if it is the baseline (by
  sha256) or a variant this runner installed. If someone else changed it, the runner changes
  nothing, posts an urgent message and halts.
- **The baseline must verify.** If the backup or the restored unit has the wrong sha256, or
  `/props` is wrong after the restore, the runner posts an urgent message (priority 5) and
  halts. The API stays up; jobs wait until someone runs `nexus unhalt`.
- **Nothing from a job reaches a shell unchecked.** Flag names must match `^--[a-z0-9-]+$`,
  values `^[A-Za-z0-9_./:=,+-]+$`, image tags `^[0-9]+\.[0-9]+\.[0-9]+$`. Volume host paths
  must be under an allowed directory with no `..`. `--host` and `--port` cannot be changed.
  The unit travels as base64. Tools are started with an argument list, never through a
  shell. The checks are in one place, so REST, MCP and command-line input get the same ones.
- **Private data stays local.** ntfy posts, API results and MCP results hold numbers,
  booleans and short ids only; every other string from experiment output is dropped. The
  daemon's log holds ids, states and numbers. The tools' own output stays in the step log
  under the results directory.

Error codes on a job: `image_missing`, `install_sha_mismatch`, `service_failed`,
`health_timeout`, `props_mismatch`, `step_failed`, `guard` (memory), `guard_unreadable`
(memory could not be read), `timeout`, `cancelled`, `invalid_job`, `crash_not_resumable`,
`too_many_resumes`. Halt codes: `foreign_unit`, `backup_sha_mismatch`,
`backup_read_mismatch`, `restore_sha_mismatch`, `restore_health`, `restore_props_mismatch`,
`remote_error` (the test machine could not be reached).

## Layout

```
main.go                  entry point
cmd/                     command wiring: root, daemon, mcpbridge, client verbs
internal/config/         configuration (koanf) and XDG paths
internal/domain/         types, job rules, unit rendering, result cleaning, ports
internal/service/        the job service and the runner
internal/infra/sqlite/   the store and its migrations
internal/infra/httpapi/  REST handlers
internal/infra/mcp/      MCP tools
internal/infra/machine/  the test machine: SSH adapter and a fake
internal/infra/gufo/     the model server's /health and /props
internal/infra/notify/   ntfy, a file sink, and the outbox
internal/infra/steprun/  experiment tools as subprocesses
internal/infra/results/  span files
tests/e2e/               end-to-end tests (their own module)
```

## Tests

```
mise exec -- go test -p 2 ./...                           # about 20 seconds
cd tests/e2e && mise exec -- go test -p 2 -count=1 ./...  # about 20 seconds
```

The tests never contact a test machine. A local directory stands in for it, a small Python
mock server stands in for Gufo, and the SSH adapter's remote commands run under a local
stand-in for the wrapper script with stub `systemctl`, `journalctl` and `podman`
(`testdata/`). The end-to-end tests build the binary, run `nexus daemon` as a
subprocess, and drive it over REST, the command line and `nexus mcp`. Scratch files go
to `$TMPDIR`.
