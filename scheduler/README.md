# nexus: the experiment queue

nexus runs inference experiments on a test machine from job documents, with no agent in
the loop. A job says which server configuration it wants and which experiment tools to run.
The daemon restarts the model server (Gufo) with that configuration, runs the tools under a
memory guard, posts the numbers to ntfy, and puts the original configuration back.

The scheduler is part of Nexus's one static binary, `nexus`, beside the VM service:

- `nexus daemon`: runs the scheduler (the runner, the REST API and the MCP endpoint, on port
  8377) and the VM service (on port 9600) in one process, a systemd user service. Each half
  can be turned off: the scheduler runs when `scheduler.enabled` is true, the VM service unless
  `vm-enabled` is false. It runs on the test machine itself, beside the model server.
- `nexus mcp`: a stdio bridge so an agent can drive the queue through MCP.
- `nexus add`, `list`, `status`, ...: command-line verbs. Each is a call to the daemon.

The bridge and the verbs run on any machine and reach the daemon at its URL
(`http://<test-machine>:8377`). It is the same binary on both sides.

**Configuration keys in this document** are keys of the `scheduler:` section of nexus's
configuration file, `~/.config/nexus/config.yaml`. `listen` here is `scheduler.listen` in the
file, and every YAML example below goes under `scheduler:`, indented:

```yaml
vm-enabled: false          # the VM service's keys are at the top level (see the repository's README)
scheduler:
  enabled: true
  listen: 127.0.0.1:8377
  server:
    base_url: http://127.0.0.1:8080
```

**There is no authentication.** Anything that can reach the daemon's listen address can
submit, cancel and reorder jobs. The default listen address is loopback; `listen` takes any
`host:port`, and who can reach it is up to you.

With the optional `outputs.serve` switch on, that open API also serves the text of job logs and
result files (see "Reading job outputs"). It is off by default, and everything that can reach the
listen address can read what it serves.

## Build

Go, Node and pnpm are pinned in the repository's `mise.toml`. Use mise so the pinned versions are
the ones that build. From the repository's root (not `scheduler/`):

```
mise run build                  # builds scheduler/web/dist with Vite (mise run scheduler:build:web),
                                # then go build -tags ui: build/nexus with the page inside (and helpers)
mise run build:release          # the same, static and stripped, with the VM service's page too
NEXUS_VERSION=<commit sha> mise run build:release   # to stamp the version the binary reports
```

There is one `nexus`: the root package of the repository, with the VM service and the scheduler.
If you need AMD GPU clock pinning, see `amdgpu-clocks/` (or install the separate
`nexus-virt-amdgpu-clocks` AUR package) and configure `gpu_clocks.driver: external`. A plain `go build .`
at the root gives a binary without the web UI. The released `nexus` is one static file that needs
nothing beside it at run time: the database migrations, the starter configuration and the page are
built in. Do not commit binaries or `web/dist`.

## Install

### On the test machine (the daemon)

1. Copy the `nexus` binary to `~/.local/bin/`. Copy the experiment scripts and their
   cases too: the steps run there, as subprocesses of the daemon.
2. Run `nexus config init`. It writes `~/.config/nexus/config.yaml` with every key
   explained, all under `scheduler:` and with `scheduler.enabled: true`. On a machine without
   containerd and Kata, add `vm-enabled: false` at the top level, so that `nexus daemon` runs
   the scheduler alone. Fill in (keys of the `scheduler:` section):
   - `listen`: the address and port the daemon serves on (default `127.0.0.1:8377`). It also
     takes a list, to serve on several addresses at once; the first is the primary (`url`
     defaults from it):

     ```yaml
     scheduler:
       listen:
         - 192.0.2.10:8377
         - 127.0.0.1:8377
     ```

     Every address serves the same API with the same rules. `daemon --scheduler-listen ADDR`
     replaces the whole list with one address (`--listen` is the VM service's). `nexus config check` prints every address; in its
     `--json` output `listen` is the primary and `listen_all` the whole list.
   - `server.base_url`: the model server on loopback.
   - `baseline.unit_sha256`: `sha256sum` of the model server's unit as it should normally be.
   - `machine.kind: local` (the default).
   - `machine.name` (optional): what the page header and the notifications call this machine;
     default the OS hostname. A short name (`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`). The page
     shows it beside the connection dot, and every ntfy message body carries it as
     `"machine": "<name>"`.
   - `results_root`, and `tools`: the allowlist, with absolute paths to the scripts on this
     machine. A tool's `env` sets variables such as the directory its cases are in.

   Then run `nexus config check`. A missing key is named in the error.
3. Install the user service and start it. The unit is the repository's
   `dist/nexus.service`, one unit for the whole daemon (the VM service and the scheduler):

   ```ini
   # ~/.config/systemd/user/nexus.service
   [Unit]
   Description=Nexus daemon (VM service and cluster scheduler)
   After=containerd.service
   Wants=containerd.service

   [Service]
   Type=simple
   ExecStart=%h/.local/bin/nexus daemon
   Environment=PATH=%h/.local/bin:/usr/local/bin:/usr/bin:/bin
   Restart=on-failure
   RestartSec=5
   # A stop leaves a running step alone (it runs in a unit of its own) and is quick.
   # "nexus daemon stop --with-job" stops the step and restores the baseline first,
   # and a stop between a job's steps waits for a restore: give those time.
   TimeoutStopSec=25min

   [Install]
   WantedBy=default.target
   ```

   ```
   cp dist/nexus.service ~/.config/systemd/user/
   systemctl --user daemon-reload
   systemctl --user enable --now nexus.service
   loginctl enable-linger "$USER"    # once: the service then starts at boot, without a login
   ```

   Without containerd the `After=` and `Wants=` lines do nothing. A signal stops both halves
   of the daemon; so does `nexus daemon stop`, and so does either half ending: a scheduler
   that cannot keep its listen address stops the VM service with it, and the other way round.
   If the VM service cannot start (no containerd, for example), the daemon exits with its error
   before the scheduler starts: set `vm-enabled: false` on a machine without it.

   The unit needs no wait for the listen address. If that address comes up after the daemon
   starts (a VPN or a late interface), the daemon handles it itself: if the address cannot be bound yet, it tries again (after 1,
   2, 4, 8, then every 15 seconds) for `listen_wait` (default 3 minutes) and only then gives
   up; `Restart=on-failure` then starts it again. A port that is in use fails at once. With
   several addresses, every one must be up within `listen_wait`; if one fails, the daemon
   closes the others and stops with an error that names it.

### Deploying a new version

A new version is deployed without interrupting the job in progress:

1. Copy the new binary beside the old one and rename it over it (`mv`, which is atomic):
   the running daemon and a running step's supervisor keep the old file.
2. `systemctl --user restart nexus.service`.
3. `nexus version` prints the client's build; `nexus status` (`version`) and the
   foot of the page show the build of the daemon that is running.

Why this is safe: the daemon starts each step as a transient systemd user unit
(`nexus-step-<job>-<n>-r<resumes>.service`), in a control group of its own, so stopping
the daemon's service does not reach it. The step runs under a small supervisor (`nexus
step-exec`, part of the same binary) that leaves the exit code in
`<results>/<job>/<step>.status.json`. The unit's name and that path are stored in the
database before the step starts. On SIGTERM the daemon leaves the step running and exits
within seconds. The next daemon finds the step and:

- **still running:** takes it over. No resume is counted, nothing is restarted or
  reinstalled, the model server's unit is not touched, and notifications go on from where
  they were (each is posted once). The step record counts this in `attached`.
- **ended meanwhile:** reads its exit code and goes on with the next step.
- **gone without a result:** the old path: the step is run again and a resume is counted
  (only for tools marked `resumable`).

`nexus daemon stop` stops the daemon the same way as SIGTERM. `nexus daemon stop
--with-job` is the only stop that also ends the running step and restores the baseline
(`cancel` does that for a job without stopping the daemon).

**Guards while the daemon is down.** The memory guard is the daemon's: for the seconds of a
restart the step is not guarded against low memory. A time limit still holds: the step's
unit has `RuntimeMaxSec` (the step's timeout plus a minute), and the supervisor enforces the
same limit itself. If the daemon stays down longer, nothing else happens: the step runs to
its end or its time limit, and its result waits in the status file.

**How steps are started** is `runner.step_launch`: `auto` (the default: `systemd` when a
systemd user manager answers, else `detached`), `systemd`, `detached` (a process in a
session of its own: enough where the daemon is not a systemd service; used by the tests) or
`child` (a child of the daemon, as before this design: a stop of the daemon stops the step),
or `container` (each step in a containerd workload, `runner.default_image` unless the build
profile names an image). Build profiles with `runtime: containerd` or `kata` need `container`.

**The first deploy of this design.** A job started by an older daemon is a child of that
daemon: restarting it stops the step once, and the new daemon resumes the job by the old
path. Do that deploy between jobs. From then on, a new binary takes over jobs started by
the previous one.

### On every other machine (clients)

1. Copy the same `nexus` binary to `~/.local/bin/`.
2. Tell it where the daemon is: `export NEXUS_SCHEDULER__URL=http://<test-machine>:8377`, or
   `scheduler.url` in `~/.config/nexus/config.yaml`, or `--url` on the command line. Clients
   need no other configuration (and no `scheduler.enabled`: that is for the daemon).
3. For agents, add the MCP entry (see "MCP" below).

A connection attempt gives up after 5 seconds, a call after 30 (a wait for change after 90). The error says whether
the name did not resolve, the connection was refused, or no answer came in time.

### Other arrangements

`machine.kind: ssh` runs the daemon on another machine and reaches the test machine through
a wrapper script (`machine.ssh_wrapper`); the steps then run where the daemon is. The
wrapper is called with one argument, the command for the far side, and must pass it to
`ssh` unchanged (`ssh HOST "$1"`). The command has the form
`bash -c 'eval "$(echo BASE64 | base64 -d)"'`: one quoted word with no quotes inside, which
every login shell reads the same way, so the account on the test machine may have fish (or
anything else) as its login shell. It needs `bash` and `base64` on the far side's `PATH`.
Nothing in nexus runs through a login shell otherwise: tools and `systemctl` are
started with an argument list, and the local machine kind calls `bash -c` itself.
`machine.kind: fake` uses a local directory as the machine, for tests and dry runs.

Nothing about a machine is compiled in. Every key of the `scheduler:` section can also come
from the environment: `NEXUS_SCHEDULER__` plus the key in capitals, with `__` between levels
(`scheduler.server.base_url` is `NEXUS_SCHEDULER__SERVER__BASE_URL`,
`scheduler.gpu_clocks.settle_seconds` is `NEXUS_SCHEDULER__GPU_CLOCKS__SETTLE_SECONDS`).
The scheduler reads no other `NEXUS_` variable: `NEXUS_DB`, `NEXUS_LISTEN` and the rest are
the VM service's (they set its top-level keys). A scheduler key at the top level of the file
is refused, naming it: it would be read by no one.

Files: configuration in `~/.config/nexus/` (`config.yaml`, shared with the VM service, and
the scheduler's `machines.yaml` and `states.d/`), the SQLite database in
`~/.local/share/nexus/nexus.db` (the VM service keeps its own database and logs in
`~/.local/state/nexus/`), results under `results_root` from the configuration.

`scheduler.db` can also name a PostgreSQL database (16 or later): `postgres://user:password@host/name`,
best set as `NEXUS_SCHEDULER__DB` so the password is in no file. The daemon then writes no
database and no lock file. Several daemons may be pointed at one database, but only one leads it
at a time: it holds a session advisory lock on a connection of its own, so connect to the server
itself or to a pooler in session mode. The others wait, without listening, and one of them takes
over when the leader stops. Each leader gets a higher epoch, and every write of a job, a step or a
step's log checks it before it commits; a daemon that lost the lock commits nothing more, answers
503 on `/v1/health`, and exits with an error. Bundles, results and step logs
are files unless `blobs.backend` is `database` (next section).

### Results and bundles in the database

With `blobs.backend: database` a machine that runs its own jobs needs no second place to back up:
bundles, and the logs, outputs and spans of ended jobs, are kept in `db`, be it SQLite or
PostgreSQL. The default is `filesystem`. It needs a restart.

```yaml
scheduler:
  results_root: ~/.local/share/nexus/results   # still needed: where running jobs write
  blobs:
    backend: database
    max_job_mib: 4096   # the default
```

- **Running jobs still write files.** Tools need a directory, so a job's results are under
  `results_root` while it runs. About two minutes after it ended, and after its files last changed,
  they are stored and then deleted from there. Jobs that ended before the switch are moved too.
  Every read (logs, `follow`, files, artifacts) finds a job in either place.
- **What stays on disk.** A job with more than `max_job_mib` of files, with a file the daemon may
  not read or a name that is not UTF-8, or whose files cannot be deleted, keeps its files; the log
  says so once. Of links only the name is stored.
- **Bundles** have no directory on the host, so their `path` is empty and a tool cannot be run from
  one: `sync` them to a machine with the `filesystem` backend for that. Bundles staged as files
  before the switch are not moved; stage them again. The limit of 256 MiB is the same.
- **Going back** to `filesystem`: results in the database stay readable, and new ones are files.
  Bundles have to be staged again.
- **Size.** The database grows by what the jobs leave. `builds.retention_days` and
  `builds.max_artifacts_gib` remove artifacts from it as they do from disk. SQLite uses the freed
  space again but does not shrink its file.

A [stateless cloud broker](#stateless-cloud-brokers) keeps results in object storage and refuses the
setting.

Scripts that back up the machine should not read the configuration file for paths: an empty
`db` means the default, and the file says `""`. `nexus config check` prints the resolved
paths (the database and its `-wal` and `-shm` siblings, `results_root`, the baseline backup,
the seed directory), and `nexus config check --json` prints them in one object. To find
the database, run `nexus config check --json | jq -r .paths.db`.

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
- `lane`: `"main"` (the default: one job at a time, with the model server) or `"background"`: a job
  that runs beside the main lane and never touches the model server. See "The background lane".
  A job with a `build` block is in lane `"build"`: see "Builds".
- `priority`: an integer from -100 to 100, default 0. Higher runs first. Within a priority,
  jobs that were moved by hand (`nexus move`) come first, in the order given; then a job
  whose server configuration is already installed; then the order of submission. Priority
  never interrupts a running job. It can be changed while the job is pending
  (`nexus reprioritize ID N`), which also forgets any move.
- `server`: `"baseline"`, `"stopped"` (see "Images built on the test machine"), `"any"` (a background
  job only: the server is neither changed nor checked), or edits to the baseline unit:
  - `image_tag`: for example `"0.35.0"`: that release of the baseline's image. The image
    must already be on the test machine. A tag that matches `limits.local_image_tags`
    (`"main-0123456789ab"`, say) names an image built on the test machine instead.
  - `flags`: flags of the `gufo serve` line. A value replaces the flag's value in place. A
    flag the baseline does not have is added at the end of the command. `null` removes a
    flag. `true` adds a flag that takes no value.
  - `volumes`: host path (`~/.local/share/gufo/...`) to container path; add `:ro` for
    read-only.
  - `service`: settings for the unit's `[Service]` section, for example
    `{"MemorySwapMax": "0"}`. Only the settings in `limits.service_settings` (by default
    `MemorySwapMax`, `MemoryHigh`, `MemoryMax` and `TimeoutStartSec`), each with a checked
    value: a size in bytes with an optional `K`, `M`, `G` or `T`, a percentage or
    `infinity`; for the timeout a time such as `1200`, `20min` or `infinity`. A setting the
    baseline has is replaced in place; a new one is added to the section.
  - `environment`: variables for the unit's `[Container]` section, for example
    `{"OMP_NUM_THREADS": "8"}`, rendered as one `Environment=NAME=VALUE` line each, sorted by
    name. Only names that match a pattern in `limits.environment_names` (a list of regular
    expressions, anchored by the program; empty by default, which refuses every variable).
    A value is a string of letters, digits and `_ . , : = / + -`, at most 256 characters:
    no spaces, quotes, `$` or backslashes. `null` removes a variable the baseline sets. A
    variable the baseline has is replaced in place; a new one is added to the section.
  - `companions`: other units that belong to the model server and must not run beside this
    configuration, for example `{"gufo-draft-mlock.service": "stop"}`. `stop` or `keep`
    (the default). Only units named in `limits.companions`. See "Companion units" below.

  The settings, the environment and the stopped companions are part of the configuration's
  identity: two jobs with the same edits run back to back without a restart, and a job that
  differs in any of them gets a restart.

  A job never supplies a whole unit file. `nexus render JOB.json` shows what would be
  installed.
- `steps`: each names a tool from the allowlist in the configuration and its arguments. The
  queue adds `--out`, `--config-tag`, `--server-flags` and `--base-url` itself; a job may
  not pass them. A step may set `timeout_min`, `stall_fail_min` (see "Stalled steps") and `disk`
  (see "The free-space guard").
- `guards`: a step is stopped if the test machine's `MemAvailable` falls below
  `min_mem_available_gib` (default 6), or a time limit passes (defaults: 180 minutes per
  step, 720 per job).
  - The **step's** limit (`step_timeout_min`, or the step's `timeout_min`) counts from the
    step's start in this run. A step that yields and runs again starts its own clock.
  - The **job's** limit (`job_timeout_min`) counts only the running time: the server's install
    and the time its steps run. Time paused, yielded, waiting for a resume or pending after a
    yield does not count, and a pause spends none of the budget: a job resumed after 25 hours
    of pause still has what it had left. The running time is kept with the job and survives a
    restart of the daemon. A job whose budget is used up when it starts again (a resume, or a
    takeover after a restart) gets one minute, so it is never stopped at the moment it starts.
  - A job stopped by its limit fails with `timeout`; its `run.error_detail` says the limit and
    the running time used, for example "job time limit 720 min reached (721 min running, not
    counting 1510 min paused or waiting)". The job list (`GET /v1/jobs`, `nexus list --json`) carries
    the same text as `error_detail` on each job that has one (absent otherwise); the page shows it
    in the history row, as the tooltip of the error and as a muted second line.
- `notify`: `spans: false` posts only the start and the finish of the job.
- `labels`: up to 32 free `key: value` pairs for the submitter's own bookkeeping, for example
  `{"flow/item": "wi_123", "team": "build"}`. A key is 1 to 63 characters of letters, digits,
  `.`, `_`, `/` and `-`; a value is a string of at most 256 characters. Nexus gives them no
  meaning: they come back with the job (`GET /v1/jobs/{id}`, the list, `job_get`, `job_list`),
  stay on a requeued job, select jobs in the list (`GET /v1/jobs?label=team=build&label=flow/item`,
  `nexus list --label team=build`, `job_list` with `labels`: `k=v` for a value, `k` for the key
  alone, every selector must match) and select the jobs a webhook subscription gets events for
  (see "Webhooks").

`nexus format` prints the format with the tools and limits this daemon allows;
`nexus format --tools` prints, as text, what each tool accepts.

### A job for another model

A job can run a model other than the baseline's by editing the flags that name it. Flags
the other model does not take are removed with `null`:

```json
"server": {
 "flags": {
  "--model": "/models/other/Other-Q4.gguf", "--served-model-name": "other",
  "--sessions": 6, "--context": 102400,
  "--speculative": null, "--dflash-model": null, "--temperature": null
 },
 "service": {"MemorySwapMax": "0"},
 "companions": {"gufo-draft-mlock.service": "stop"}
}
```

After the restart the runner compares the server's `/props` with the slots and the context
of the unit it rendered (6 and 102,400 here), not with the baseline's. `--host` and
`--port` (`limits.protected_flags`) cannot be changed or removed. `nexus render` shows
the unit, the diff and the units that are stopped while it is installed.

### Images built on the test machine

Model-server images can be built from source on the test machine, by a queue job, and then
used by other jobs and by states.

**Configuration.** `limits.local_image_name` is the local repository such images live
under (`localhost/gufo-runtime`); `limits.local_image_tags` lists anchored patterns for
their tags (`"^(main|pr)-[0-9a-f]{12}$"`). With an empty name (the default) the feature is
off and `image_tag` takes releases only.

**Using one.** `"server": {"image_tag": "main-0123456789ab"}` renders
`Image=localhost/gufo-runtime:main-0123456789ab` and, right below it, `Pull=never`
(Quadlet's name for podman's `--pull never`; a `Pull=` line of the baseline is replaced).
Every other tag keeps the baseline's image name and pull policy. A job cannot name the
repository itself.

**Never pulled, refused if absent.** Before the runner touches the unit it asks the
machine's image store for the image (`podman image inspect`, which reads the local store
only). If it is not there, the job fails with `image_absent`: nothing is written and
nothing is restarted. `nexus validate`, `add` and `add --dry-run` (and the page and the
MCP tools) check the same thing when the job is submitted and print a warning; they do not
refuse, so a job can be queued behind the job that builds its image. The order view (`nexus order`, the page's Pending list, `image_absent` in `/v1/queue/order`) and the dry run mark such a job "image not built yet" until the image is in the store. The runner's check is
the one that counts. A release image that is missing fails with `image_missing`, as before.

**What ran.** For every job the run record has `image_id`: the id the store had for the
unit's image tag when the model server was started for it (64 hexadecimal digits; shown
as `sha256:...` on the job's page and in `nexus status ID`). The running job's metric
carries its first 12 digits as the label `image`. A tag can be built again: two jobs with
the same `image_tag` but different image ids are not the same configuration. When a job
finds its unit installed but the tag now names another image than the one the server was
started from, the server is restarted; the run record says `image_rebuilt: true` and the
job's page "yes: the image tag was rebuilt since Gufo was last started". The order view's
restart marks are computed from the job documents alone and do not foresee this.

The id is read from the image store, not from the running container. For a server this
daemon did not start itself (the baseline that was running when the daemon came up), it is
the id the tag had when the daemon first looked.

**Building one.** The build tool is an entry in `tools` like any other, marked for what
it is:

```yaml
tools:
  build_gufo:
    argv: [/path/to/build-gufo-image]
    needs_server: false     # it does not use the model server
    builds_images: true     # it puts images into the machine's store
```

A job whose tools are all marked `needs_server: false` may say `"server": "stopped"`:

```json
{"owner": "kaz", "server": "stopped",
 "steps": [{"tool": "build_gufo", "args": ["--ref", "main"]}]}
```

The model server is then stopped for the job, so the build has the machine's memory and
cores:

- The baseline unit is put back first if a variant or a state is installed (no restart for
  that). The service is stopped and checked to be inactive and not answering; if it is
  still there the job fails with `server_not_stopped`. Nothing waits for health.
- Every unit in `limits.companions` is stopped with it: they belong to the model server.
- The steps run. The memory guard and the time limits apply as for any job.
- Afterwards the usual restore happens: the next job's configuration, or the default state,
  or the baseline, is started and verified; companions are started again and checked. A
  daemon that was killed during the build does the same when it comes back.
- Two such jobs in a row stop the server once.

`"stopped"` is refused for a job with any tool that needs the server, and for states. The
queue state has `server_stopped: true` while it lasts, the page shows "Stopped" in the
Gufo figure, the run record has `server_stopped: true`, and the metric's `server_kind` is
`stopped`. `builds_images` is a mark only (it is shown by `nexus format --tools`); it
changes nothing by itself.

### Companion units

Some units belong to the model server without being it: one that locks a second model's
files in memory, say. A configuration for another model may need such a unit gone. The
daemon's configuration names the units that may be stopped (`limits.companions`); a job or
a state lists the ones it wants stopped.

- After the variant is installed and the model server is restarted, and before the wait for
  its health, each listed unit is stopped (`systemctl --user stop`) and checked to be
  inactive. A unit that does not stop fails the job with `companion_stop`; the baseline is
  restored and the queue goes on.
- A stopped unit stays stopped across jobs with the same configuration.
- When the machine leaves the configuration (another job's variant, a state, the baseline),
  each unit this runner stopped is started again and checked to be active. A unit that does
  not start again is a failed restore: the runner halts with `companion_restore` and posts
  an urgent message, as for a baseline that does not verify.
- The runner only starts what it stopped itself. The list is stored, so a daemon that was
  killed starts them again when it restores the baseline.
- The job's run record lists the units that were stopped for it (`stopped_companions`), and
  `GET /v1/queue` lists the ones stopped now.

### Tool flags a job may pass

(A tool's entry may also set `stall_minutes`, its own stall threshold: see "Stalled steps", and
`yield_exits`, the exit statuses that mean "run me again": see "A tool that asks to be run again".)

A tool's entry in the configuration says which flags the queue sets itself (`inject`),
which a job may never pass (`forbid`) and which may only take listed values (`restrict`).
A tool's argument parser accepts abbreviations (`--mod` for `--models`), so the queue has
to know what a job's flag means before it compares it with those lists.

- **With `flags`** (recommended): list every long flag of the tool. A job's flag is then
  resolved the way the tool does it: an exact name wins, otherwise the flag must abbreviate
  exactly one flag of the tool. The resolved name is what is compared. A flag that
  abbreviates several (`--mod is ambiguous: it abbreviates --model and --model-label and
  --models`) or none is refused. So `--model` is accepted beside a forbidden `--models`,
  and `--ou` is refused because it means the queue's `--out`.
- **Without `flags`**: any flag that could abbreviate an injected, forbidden or restricted
  flag counts as that flag. `--model` is then refused beside a forbidden `--models`, and the
  message says so: `--model is a prefix of --models, which is forbidden; if it is a flag of
  its own, list the tool's flags (flags) or this one (allow) in the tool's configuration`.
  `allow: ["--model"]` accepts exactly that name. `allow` cannot open a flag that is itself
  injected or forbidden.

The same holds for the `--flag=value` form and for restricted flags.

```yaml
tools:
  compaction_cost:
    argv: [python3, -I, /path/to/compaction_cost.py]
    inject: {"--out": out, "--config-tag": job_id, "--server-flags": server_flags, "--base-url": base_url}
    forbid: ["--models"]
    restrict: {"--model-label": [qwen, qwen-nothink]}
    restrict_optional: true
    flags: ["--model", "--models", "--model-label", "--cases", "--reps", "--arms",
            "--out", "--config-tag", "--server-flags", "--base-url"]   # all of the tool's flags
```

**Adding a model label.** A restricted flag takes only the values listed for it. To let
jobs use a new label, add it to the tool's `restrict` list in
`~/.config/nexus/config.yaml` on the test machine (for each tool that takes the flag),
run `nexus config check`, and restart the daemon (a running job is left alone, see
"Deploying a new version"). `nexus format --tools` shows the lists the running daemon
uses:

```
compaction_cost
  first argument         exp1 exp3
  --model-label          if given, one of: qwen qwen-nothink
  set by the queue       --base-url --config-tag --out --server-flags
  forbidden              --models
```

## Expressions: gates and rules in CEL

A job, a step and the configuration may state a condition as one
[CEL](https://cel.dev) expression, the small expression language Kubernetes uses for its
validation rules. An expression is a pure function of the variables it is given: it cannot
read a file, start a process or reach the network, and it has no loops that can run away. Four
places take one:

| Where | When it is evaluated | Effect |
|---|---|---|
| `start_when` (a job) | each time the queue chooses the next job, while the job is pending | the job is passed over until it gives `true` |
| `steps[].skip_when` | before the step starts (and before it waits for a resource) | `true` skips the step; a skipped step counts as passed |
| `steps[].pass_when` | after the step's tool exited 0 | `false` fails the step with the error code `pass_when_false` and the expression in the job's `error_detail` |
| `validation.rules[]` (the configuration) | when a job is submitted | a rule that gives `false` refuses the job with its `message` |

Every expression must give a boolean. It is type-checked when it is compiled: at submit for a
job, and by `nexus config check` and at daemon start for a rule. A mistake is refused with
its line and column (`1:14: undeclared reference to 'peerz'`). The compiled form is cached.

### Variables

Each variable is a map. A field that does not exist is an evaluation error; test for one with
`has(x.f)` or `'f' in x`. Only numbers, booleans and short id-like strings reach an expression,
as everywhere else in nexus. `job_format` (MCP) and `GET /v1/job-format` list them under
`expressions`.

| Expression | Variables |
|---|---|
| `start_when` | `machine` (name, labels, memory_available_gib, queue: running, idle, paused or halted); `peers` (by peer name: `up`, `labels`); `job` (id, owner, priority, kind) |
| `skip_when` | `step` (name, tool, index); `steps` (the steps before this one, by name: outcome, exit_code, duration_s); `engine` (name, health, image_tag); `machine` (name, labels); `job` (id, owner, priority, kind, attempt) |
| `pass_when` | `result` (below); `step` (name, tool, exit_code, duration_s); `engine`; `machine`; `job` |
| a validation rule | `job`: the parsed job (id, owner, priority, lane, kind, notes, steps, server, guards, notify, gpu_clocks) |

`steps`, in `skip_when`, holds the steps that come before this one, by step name (the name the
job page shows, such as `01-bench-run`): `steps['01-bench-run'].outcome` (`ok`, `failed`,
`skipped` and so on), `.exit_code` (absent for a step that never ran) and `.duration_s`. A step
that fails does not stop the steps after it, so their gates are still evaluated, and a later
`skip_when` can read the failure (`steps['01-bench-run'].outcome == 'failed'`). A step that was
not run because the job was stopped (a time limit, a cancel) has no gate result.

`engine.health` is `healthy`, `unhealthy` or `stopped`; `engine.name` is `baseline` or the
engine's name. `result` holds the step's final progress report (`done`, `total`, `unit`,
`current`, `has_progress`) and the aggregates of its result spans: `spans` (how many), `sum`,
`min`, `max` and `mean` (each a map from a numeric span field to a number) and `last` (the last
span's numbers, booleans and short ids).

`start_when` sees only readings that are made in the background and kept: the machine's
available memory and the peers' state (a peer is `up` when it answers its queue; its labels are
those of `peers.list` under the peer's own). The queue never waits for a machine to answer. A
reading that has not been made yet is simply missing, so an expression that uses it waits.

### start_when

A job whose `start_when` is not true waits, and it does not block the jobs behind it: the queue
takes the first pending job, in the usual order, whose `start_when` is true or absent. The job
page, `nexus status ID`, `job_get` and the pending list say why it waits: the expression is
false, or it could not be evaluated (the error is the waiting reason; the queue goes on). The
expression is evaluated again each time the queue looks, so a changed reading starts the job.

### The cost limit

Expressions are bounded by cost, not by time, so the bound is the same on every machine. Each
operation costs about one unit. An expression is refused when its worst case, counting every
list, map or string whose size it does not state as 100 items, costs more than the limit, and an
evaluation that goes over the limit is stopped with an error. The limit is `expressions.cost`
(default 100000) and the longest text `expressions.max_length` (default 1000 characters).
Only the standard language and the strings extension are enabled.

### Examples

```yaml
# config.yaml
validation:
  rules:
    - expr: "job.priority <= 5 || job.owner == 'admin'"
      message: "only admin may submit above priority 5"
    - expr: "job.steps.all(s, size(s.args) <= 40)"
      message: "a step takes at most 40 arguments"
```

```json
{"owner": "me", "start_when": "machine.memory_available_gib > 24.0 && peers['periph'].up",
 "steps": [
  {"tool": "bench", "args": ["run"], "pass_when": "result.spans >= 3 && result.max.ttft_s < 2.0"},
  {"tool": "bench", "args": ["probe"], "skip_when": "steps['01-bench-run'].outcome != 'ok'"}
 ]}
```

## Jobs that wait for other jobs: start_after

A job may list the jobs it needs first, for example a model fetch that a benchmark reads:

```json
{"owner": "me", "start_after": ["fetch-model"],
 "steps": [{"tool": "bench", "args": ["run"]}]}
```

`nexus add --after fetch-model JOB.json` sets the same list (repeat `--after` for more ids); the
web page's submit form has a "Start after" field.

- **At submit** each id must be a job that exists, pending, running, paused or finished (a
  requeued job counts by its newest attempt), and not the job itself. A list that closes a cycle
  is refused with the ids on the loop. A list has 1 to 50 distinct ids.
- **Waiting.** The job waits while any listed job is not finished, and it does not block the jobs
  behind it, as with `start_when`. The job page, `nexus status ID`, the pending list, `job_get`
  and `job_list` show `dependencies` (each job's id and state) and `dependency_wait`
  ("waiting for job fetch-model").
- **Done.** When every listed job is `done` the job may start; its `start_when` still applies.
- **Failed or cancelled.** If a listed job ends `failed` or `cancelled`, the job does not run. It
  ends `cancelled` with the error code `dependency_failed`, the dependency's id and state in
  `error_detail` ("job fetch-model ended failed"), and the usual notice is posted. The same
  happens to the jobs that wait for it, down the chain.
- **Requeue.** A requeued dependency (`fetch-model.r2`) stands in for the job it retries: the jobs
  waiting for it wait again, and are not cancelled while the new attempt may still finish. A job
  that was already cancelled stays cancelled; requeue it too.

## Webhooks: job events pushed to receivers

Instead of polling `GET /v1/jobs`, a program can have the daemon push job events to it. The
events follow [Standard Webhooks](https://www.standardwebhooks.com): each is a signed `POST`
of a JSON body.

### Subscriptions

An admin subscribes a receiver; subscriptions are kept in the database, not the
configuration file:

```sh
nexus admin webhooks add --url https://receiver.example/hooks/nexus --label flow/item --event job.finished --owner flow
nexus admin webhooks list
nexus admin webhooks rm wh_0123456789abcdef
```

- `--url`: an `http://` or `https://` URL. Requests time out after 10 s and never follow a
  redirect (a 3xx is a failed attempt).
- `--label k[=v]` (repeatable): only the jobs whose labels match every selector; none: every job.
  The VM events carry the VM's labels, set when it is created, so the same selectors pick VMs.
- `--event TYPE` (repeatable): only these event types; none: every type, the VM events
  included. The types are the job events `job.submitted`, `job.started`, `job.step_finished`,
  `job.artifacts_ready` and `job.finished`, the VM lifecycle events `vm.created`, `vm.started`,
  `vm.stopped`, `vm.deleted` and `vm.moved`, and the VM hold events `vm.held`, `vm.released`,
  `vm.paused` and `vm.resumed`. A subscription that only wants job events lists them, so it
  gets no VM event.
- `--secret-file F`: the signing secret, `whsec_` and the base64 of 24 to 64 bytes. Without it a
  secret is generated and shown once (or written to `--secret-out F`, mode 0600).
- `--owner SUBJECT`: a principal subject (an API key's or a certificate's) that may replay this
  subscription and read its deliveries without `node:admin`, so a receiver can catch up on its
  own. It can do nothing else with the subscription, and never sees its secret.

The secret is write-only: the create answer is the only place it appears. The list, a get,
the logs and the delivery records never carry it.

The routes are `POST /v1/admin/webhooks` (`{"url", "secret"?, "label_filter"?: ["k=v", "k"],
"events"?: [...], "owner"?}`), `GET /v1/admin/webhooks`, `GET` and `DELETE /v1/admin/webhooks/{id}`,
`GET /v1/admin/webhooks/{id}/deliveries` and `POST /v1/admin/webhooks/{id}/replay?after=ID`. With
an auth policy they need `node:admin`, for every method, `GET` included; without one, as every
`/v1/admin/` route, they answer only on loopback. The exception is a subscription's owner: it
may call `replay` and `deliveries` of that subscription (with its API key also from another
host when there is no policy); for any other subscription, or any other route, it gets 403.

### Events

| Type | When | Its own data |
|---|---|---|
| `job.submitted` | a job is queued (also a requeue) | `priority`, `lane`, `attempt`, `retry_of` |
| `job.started` | the job enters `running` (again after a resume) | `attempt`, `lane`, `runtime` and `cloud_pool` (below) |
| `job.step_finished` | a step ends (not when it is paused or yields) | `step_index`, `step`, `tool`, `outcome`, `exit_code` (absent when none; `0` is sent), `error`, `skip_when` and `pass_when` (`"true"`, `"false"` or `"error: ..."`, when the step has the gate) |
| `job.artifacts_ready` | once per build job, after its artifacts are kept and before its end state | `commit`, `artifact_bytes`, `artifacts`: `[{name, bytes, sha256, url}]` (`url` is the download, `GET /v1/jobs/{id}/artifacts/content?name=...`) |
| `job.finished` | the job ends | `state` (`done`, `failed` or `cancelled`), `error`, `error_detail`, `runtime` and `cloud_pool` (below) |

`runtime` is the build profile runtime the job started with (for example `podman` or
`cloud:burst`), absent for the default runtime and for jobs that are not builds; `cloud_pool` is the
pool of a cloud job (`burst`), absent for a local job. They are the Proto `JobStarted` and
`JobFinished` fields of the same names.

Every event's data also has `meta` (`{"source": "nexus", "subject": "<job id>"}`), `job_id`,
`owner`, `labels`, `state`, `at` and `links`: `{"api": "/v1/jobs/{id}", "web": "/#/job/{id}"}`. The links (and artifact URLs) start with
the configuration's `public_url` (the base URL people reach the daemon at, for example through a
proxy); without it they are relative.

```http
POST /hooks/nexus
webhook-id: msg_0123456789abcdef_000000000042
webhook-timestamp: <unix seconds of this attempt>
webhook-signature: v1,<base64 signature>
Content-Type: application/json

{"type": "job.finished", "timestamp": "2026-12-16T18:00:00.123Z",
 "data": {"meta": {"source": "nexus", "subject": "j1"}, "job_id": "j1", "owner": "flow",
          "labels": {"flow/item": "wi_123"}, "state": "done",
          "at": "2026-12-16T18:00:00.123Z", "links": {"api": "...", "web": "..."}}}
```

The data of each event is the matching `workfort.nexus.v1` message of
[Work-Fort/Proto](https://github.com/Work-Fort/Proto) (`JobSubmitted`, `JobStarted`,
`JobStepFinished`, `JobArtifactsReady`, `JobFinished`) in snake_case ProtoJSON: fields at their
zero value (empty strings, `0`, `false`, empty lists) are left out, and the 64-bit sizes
(`bytes`, `artifact_bytes`) are JSON strings. Go receivers can decode a body with
`wire.UnmarshalStandardWebhook`. The admin routes answer with `WebhookSubscription` and
`WebhookDelivery` messages the same way.

The signature is the base64 HMAC-SHA256, keyed with the secret's bytes, of
`webhook-id.webhook-timestamp.body`; any Standard Webhooks library verifies it.

### Delivery

- Each event is stored for each subscription that wants it, with its exact body, and queued
  in the daemon's database: it is delivered in the background and survives a restart.
- `job.started`, `job.artifacts_ready` and `job.finished` are not lost to a daemon stop between
  the job's change and the queueing of its event: the change marks the event due in the same
  database write, and the daemon queues every due event that was not queued when it starts (and
  every 30 s while queueing fails). Such an event may come late, or (after a stop at the wrong
  moment) twice; `job_id` and `type` identify it.
- Any 2xx is delivered. Anything else (an error, a timeout, a redirect) is tried again after
  5 s, then twice as long each time up to 1 h, for up to 24 h; then the event is given up. A
  retry sends the same `webhook-id` and body (the timestamp and signature are new), so a receiver
  can drop duplicates: delivery is at least once.
- `410 Gone` disables the subscription: nothing more is sent to it (delete it and add it again
  to start over).
- `webhook-id`s increase per subscription (the zero-padded number at the end), also as strings.
  An event that is retried may arrive after a later one; the id gives their order.
- Sent events are kept for `webhooks.retention` (default `168h`). A receiver that was down asks
  for what it missed with `POST /v1/admin/webhooks/{id}/replay?after=<the last webhook-id it
  has>` (`nexus admin webhooks replay ID --after ...`): every kept event after it is sent again,
  in order. Without `after`, every kept event.
- `GET /v1/admin/webhooks/{id}/deliveries` (`nexus admin webhooks deliveries ID`) lists the
  newest attempts: `webhook_id`, `type`, `attempted_at`, `status_code`, `error` (a cause such as
  `http_status_503`, `timeout` or `connection_refused`, never the URL), `next_retry_at` and
  `replay`.

```yaml
scheduler:
  public_url: https://nexus.example.com
  webhooks:
    retention: 168h
```

In a cluster each daemon keeps its own subscriptions and sends the events of its own jobs.

## A second server: an engine for a job

Gufo is the baseline server. A job may instead ask for one of the configured **engines**:
llama-server (configured by flags) or any other container image (configured by environment
variables, see "An engine configured by environment variables"). The
queue stops Gufo as it does for `"server": "stopped"`, starts llama-server in a container for the
job, waits until it answers, runs the steps against the same base URL (`server.base_url`, port
8080 in the example), and at the end of the job stops it and starts Gufo again. The engine is off
until the configuration has an `engines` block; a job that names an engine that is not in it is
refused with `engine_not_configured` (the message lists the configured engines).

### Named engines

`engines` is a map; a job's `server.engine` names one entry. The entry's name is its `name:` key,
or, without it, the map key with `_` replaced by `-`. So the block `engines.llama_server` is the
engine `llama-server`, and jobs that say `"engine": "llama-server"` work unchanged. Names are
lowercase letters, digits and `-`. Each entry has its own unit, image, port, models root and rules.

### The job

```json
{"owner": "kaz",
 "server": {"engine": "llama-server",
            "image_tag": "12d47ba-r2",
            "flags": {"--model": "inkling-2-mini/Inkling-2-Mini-Q4_K_M.gguf",
                      "-md": "inkling-2-mini/draft-Q8_0.gguf",
                      "--ctx-size": "131072", "--parallel": "4",
                      "--flash-attn": "on", "--alias": "inkling-2-mini"},
            "memory_gib": 100},
 "steps": [{"tool": "multi", "args": ["exp1"]}]}
```

- `engine`: the name of a configured engine (`"llama-server"` here).
- `image_tag` (required): the tag of the engine's image on the test machine; the image is
  `image_name:image_tag` of the configuration. "nexus render" and the dry run warn when it is
  not there.
- `flags`: only the flags of `allowed_flags`. A value is a string. A flag the queue sets itself
  (`--host`, `--port`, `--no-webui`), a download (`--hf*`, `-hf*`, `--model-url`, `-mu`), a file
  or directory that is not a model (a log, a prompt cache, a LoRA, a template, a key) and
  `--api-key*` are refused, and a configuration that allows one does not load. A flag of `model_flags` takes a path
  relative to the models root (`family/model.gguf`; no leading `/`, no `..`, no empty part).
- `memory_gib`: optional, 1 to 1024; the container's memory limit (`--memory Ng`).
- `volumes`, `service`, `environment`, `companions` are refused: a job cannot add a mount or an
  environment variable to the engine.
- `"server": {"engine": ...}` is for the main lane. A background job and a state (see "States")
  cannot use it: `nexus state set` points to the `engine-state` command instead. See "Engine states" for
  named settings of an engine that a job can refer to.

The run record has `engine`, `engine_image` (the image reference), `image_id` and `server_flags`:
the llama-server command line the job ran with (`llama-server --host 0.0.0.0 --port 8080
--no-webui` and the job's flags, sorted by name). No host path is in it; the models root is not
part of the record. The same text is the page's and `nexus render`'s "command line".

The command the queue runs for the job above, with the configuration of the starter file's block
(models root `/path/to/models`):

```
podman run --rm --device /dev/kfd --device /dev/dri/renderD128 <extra_run_args> --memory 100g \
  -v /path/to/models:/models:ro -p 127.0.0.1:8080:8080 localhost/llamacpp-image:12d47ba-r2 \
  llama-server --host 0.0.0.0 --port 8080 --no-webui \
  --alias inkling-2-mini --ctx-size 131072 --flash-attn on \
  --model /models/inkling-2-mini/Inkling-2-Mini-Q4_K_M.gguf --parallel 4 -md /models/inkling-2-mini/draft-Q8_0.gguf
```

A job writes its model paths relative to the models root; in the command they are joined to
`container_models` (`--model /models/inkling-2-mini/...`), so the container's working directory
does not matter. The record and the page show that command: container paths, never a host path.

### The configuration

```yaml
engines:
  llama_server:
    unit: nexus-llama-server      # the transient user unit the engine runs in (".service" is added)
    image_name: localhost/llamacpp-image
    models_root_host: ~/models        # read-only mount; ~ is the daemon user's home
    container_models: /models
    container_port: 8080
    publish: ["127.0.0.1:8080:8080"]
    devices: [/dev/kfd, /dev/dri/renderD128]
    extra_run_args: ["--init"]        # fixed arguments of podman run, set by the operator only
    health_path: /health
    health_timeout_min: 30            # 1 to 120: model files of 17 to 52 GB load slowly
    allowed_flags: ["--model", "-m", "-md", "--draft-model", "--ctx-size", "--parallel", "-np", "--flash-attn",
                    "--alias", "--spec-draft-n-max", "--cache-ram", "--load-mode", "--metrics", "--slots"]
    model_flags: ["--model", "-m", "-md", "--draft-model"]
    flag_ranges: {"--parallel": [1, 8], "-np": [1, 8]}   # optional
```

Defaults: `unit` `nexus-llama-server`, `container_models` `/models`, `container_port` 8080,
`health_path` `/health`, `health_timeout_min` 20 (it must be 1 to 120). `flag_ranges` is
optional: for a flag in it a job's value must be an integer from low to high (inclusive), or the
job is refused when it is submitted, validated or dry-run; a flag in it must be allowed and not a
model flag. The daemon refuses to start if the unit is the
baseline's own service or a companion, or if `allowed_flags` has a forbidden flag.
`nexus format --tools` lists the engine and its flags.

`--rpc` is forbidden unless the engine lists `allowed_rpc_peers`, a list of distinct `host:port`
endpoints (port 1 to 65535; IPv6 as `[::1]:50052`). A job then sets `server.flags["--rpc"]` to a
comma separated subset of them, so one engine serves a 2-node (one peer) and a 3-node (two peers)
sweep. The list is also in `GET /v1/engines`. It is not for an engine with a `worker:` block (that
sets `--rpc` itself) or role `worker`.

```yaml
    allowed_rpc_peers: ["192.0.2.2:50052", "192.0.2.3:50052"]
# job: "flags": {"--rpc": "192.0.2.2:50052,192.0.2.3:50052"}
```

### An engine configured by environment variables

An entry with `params: env` takes `env` instead of `flags`: the job gives variables and the
queue passes each one as `-e NAME=value` to `podman run` (no shell anywhere). The block below
uses generic names:

```yaml
engines:
  env_engine:                       # the engine "env-engine"
    params: env                     # flags (the default) or env
    unit: nexus-env-engine
    image_name: localhost/example-engine
    models_root_host: /path/to/models
    models_mount: job_dir           # root (the whole models root) or job_dir
    container_models: /models
    container_port: 8731            # may differ from the host port in publish
    publish: ["127.0.0.1:8080:8731"]
    health_path: /health            # probed at server.base_url, the HOST address and port
    health_timeout_min: 60          # 1 to 120
    command: []                     # optional; {port} is the container port; none by default for env
    allowed_env:                    # name -> one rule
      EXAMPLE_CTX: {range: [1024, 1048576]}     # an integer in the range
      EXAMPLE_MODE: {pattern: "^(fast|slow)$"}  # a regular expression, the whole value
      EXAMPLE_TEMP: {positive_number: true}
      EXAMPLE_LEVEL: {enum: [low, high]}        # one of the listed values
    forbidden_env: [EXAMPLE_FETCH_URL, "EXAMPLE_DOWNLOAD*"]  # always refused; a trailing * is a prefix
    env_path_vars: [EXAMPLE_MODEL_FILE]   # values are paths relative to the job's models_dir
    extra_mounts:
      - {from: tokenizer, to: /tokenizer}  # relative to the job's models_dir; always read-only
```

A job:

```json
{"owner": "kaz",
 "server": {"engine": "env-engine", "image_tag": "v1", "models_dir": "family/variant",
            "env": {"EXAMPLE_CTX": "65536", "EXAMPLE_MODE": "fast",
                    "EXAMPLE_MODEL_FILE": "weights/model.bin"},
            "memory_gib": 64},
 "steps": [{"tool": "multi", "args": ["exp1"]}]}
```

- A variable must be in `allowed_env` and pass its rule. A name in `forbidden_env` is refused with
  an error that says so, even when a pattern would match. A value with a newline, NUL or more than
  256 characters is refused; at most 40 variables, and `"env": {}` is the same as leaving `env` out.
- A rule is exactly one of `pattern` (a regular expression for the whole value), `range`
  (`[low, high]`, integers), `positive_number` or `enum` (`[value, ...]`: one to 100 strings,
  numbers or `true`/`false`). The same rules serve `allowed_env` and `allowed_config`. An `enum`
  is compared as text for an environment variable (`4` and `"4"` are the same) and typed for a
  config setting: a string matches a string and a number matches a number, so `4` is not `"4"`.
  `nexus config check` refuses an empty list or a value that is not a scalar.
- `env_path_vars` are resolved like `model_flags`: relative to the job's models directory, joined
  under `container_models` (`EXAMPLE_MODEL_FILE=/models/weights/model.bin`); an absolute path or
  `..` is refused.
- `models_mount: job_dir`: the job gives `models_dir`, relative to `models_root_host` (no `..`,
  not absolute). Only that directory is mounted, read-only, at `container_models`. The daemon
  checks on the machine at submit and again at start that it exists and, with symlinks followed,
  lies inside the root; otherwise the job is refused with `engine_models_dir`. With `root` the
  whole root is mounted and `models_dir` is not allowed.
- `extra_mounts` add read-only mounts of directories under the job's `models_dir`, checked the
  same way. Nothing a job writes can reach the machine.
- Ports: the container listens on `container_port`; `publish` maps the host port. The health probe
  and the steps use the host address of `server.base_url`, never `container_port`.
- A flag given as an empty string (`"--jinja": ""`) is refused: use `true` for a flag without a
  value.

### An engine configured by a file

Some servers take no tuning flags or environment at all, only `server --config FILE`, with every
serving setting inside that file. An entry with `params: config_file` renders that file from the
job: the job's settings are part of its record and of its variant, not a file somebody switched on
the machine by hand. The block below uses generic names ("a server that reads its settings from a
YAML file"):

```yaml
engines:
  config_engine:                    # the engine "config-engine"
    params: config_file
    unit: nexus-config-engine
    image_name: localhost/example-config-engine
    models_root_host: /path/to/models
    container_port: 8731
    publish: ["127.0.0.1:8080:8731"]
    health_timeout_min: 60
    command: [server, --config, "{config}"]    # {config} is container_path
    config_file: {container_path: /etc/engine/config.yaml, format: yaml}   # yaml is the only format
    config_base:                    # optional: the operator's defaults, any keys, any value kinds
      server: {log-level: info}
    allowed_config:                 # dotted path pattern -> one rule (the rules of allowed_env)
      models.*.max-num-seqs: {range: [1, 16]}   # a * is exactly one segment, never two
      models.*.dtype: {pattern: "^(auto|fp8)$"}
      server.log-level: {pattern: "^(info|debug)$"}
    config_path_keys: [models.*.path]           # values are paths relative to the models root
```

A job (or an engine state) gives a `config` object, which is deep-merged over `config_base`:

```json
{"owner": "kaz",
 "server": {"engine": "config-engine", "image_tag": "v1",
            "config": {"models": {"main": {"max-num-seqs": 8, "path": "family/model.bin"}}}},
 "steps": [{"tool": "multi", "args": ["exp1"]}]}
```

- Every setting the job gives (a leaf of the object, addressed by its dotted path such as
  `models.main.max-num-seqs`) must match an `allowed_config` pattern and pass its rule, or the job
  is refused when it is submitted, validated or dry-run, with the path in the message. A key that
  no pattern names (a download directory, an API key) is refused: nothing is allowed by default.
- The file is typed: a `range` or `positive_number` rule takes a JSON number (`4`), not a string
  that looks like one (`"4"`), which would be written as a quoted YAML string; a `pattern` rule
  is checked on the text of a string, number or boolean.
- A setting is a string, a number or `true`/`false`; a list or `null` is refused, and so is a
  setting that would replace a list or a group of `config_base`. A key is a non-empty name of
  printable characters, at most 128 bytes, without `/`; it may contain dots (a served model named
  `qwen3.8-flash-next` is one key). Paths are matched as lists of keys, never joined and split
  again, so a `*` matches any one key and the key `a.b` does not match the pattern `a.b`; a
  message quotes such a key: `models."qwen3.8-flash-next".max-num-seqs`. The object is at most 8
  levels deep with at most 100 settings; a value has at most 256 characters and no line break.
  `"config": {}` is the same as leaving it out. The patterns of `allowed_config` and
  `config_path_keys` are dotted names of letters, digits, `_` and `-`, or `*`.
- `config_path_keys` are resolved like `env_path_vars`: relative to the models root (or the job's
  `models_dir`), joined under `container_models` (`/models/family/model.bin`); an absolute path or
  `..` is refused. They need no rule. The paths are resolved after the merge, on the whole
  object, so a value that comes from `config_base` is resolved the same way as the job's, and
  `config check` refuses a base value that is absolute, has `..` or is not a string.
- `nexus config check` holds `config_base` to the same rules: a value under a path an
  `allowed_config` pattern names must pass that rule. The base may hold any other key, but the
  rendered file is shown in the job's record, so keep secrets out of it.
- The merged object is written as YAML with sorted keys, every string in double quotes and a fixed
  number format, so the same settings are the same bytes. It is written to the job's results
  directory (`engine-config.yaml`) and mounted read-only at `container_path`; `{config}` in
  `command` is replaced by that path.
- The file's sha256 is part of the variant's identity: two jobs with the same settings share a
  variant, different settings are another one. An engine state with a `config` has it in its hash
  (a job's `config` override is merged key by key; `null` removes a setting).
- The record shows the file: `run.engine_config` (`path`, `format`, `sha256`, `text`) in the job,
  `config_file` in the render, the "Config file" tab of the job page, `nexus status ID`, and
  the MCP `job_get` and `job_render`. The job document takes `config` in the submit form like any
  other field.

`nexus render JOB.json` (and `add --dry-run`, the REST render and the MCP `job_render`) shows
everything a job on an engine runs, for every kind of engine: the whole `podman run` command
(`run_command`: image, devices, ports, extra arguments, mounts, variables and the command after
the image, with `{config}` replaced), one option to a line, and for an engine with a config file
the rendered file with its path and sha256. The host's paths are written `<models root>` and
`<job dir>`; the job's id shows as `JOB-ID` until it has one.

### The served model

After the health path answers, the queue reads `/v1/models` of the engine and records the model id(s)
as `served_models` in the run record (an engine that cannot be read gives `served_models_note`; this
is a warning, never a failure). The job page, `nexus status ID`, `nexus list` and the MCP
job view show them, for every engine. The run record's `engine_mounts` lists the mounts (all
read-only, the source relative to the models root).

### What the runner does

1. Install: stops Gufo as a stopped job does (and the companions), then starts the engine's unit
   with `systemd-run --user --collect` around `podman run`, every word of the command quoted.
2. Waits for `health_path`, for at most `health_timeout_min`. `engine_exited` if the unit ends
   first, `engine_health_timeout` if the limit passes; a cancel during the wait ends the job as
   cancelled. In both failures the engine is stopped and Gufo comes back.
3. Runs the steps. The memory, GPU and disk guards are the same as for any job.
4. At the end (done, failed or cancelled): stops the unit, waits until it is gone and the port no
   longer answers, then restores Gufo as after a stopped job. If the engine does not stop, the
   runner halts (`engine_not_stopped`) rather than start Gufo beside it.

The engine is stopped and Gufo restored whichever way the job ends: when a step fails or exits
non-zero, when the job is cancelled, or when it times out, as well as when it is done.

### The engine's container

Stopping a transient unit ends the `podman run` process, not necessarily the container: podman
keeps the container's monitor in a systemd scope of its own, so a container that does not
stop on SIGTERM (a server that ignores it, or one that is still unloading a model) went on
running, with `--rm` never reached, after the unit was gone. Gufo was then restored beside
it and every later job shared the machine's memory with it. The queue therefore does not take
the unit's stop for the engine's stop.

- Every engine container has a name, `<container_prefix>-<job id>` (default
  `nexus-engine-<job id>`, characters a name does not take replaced by `-`), and the labels
  `nexus.engine=<engine name>` and `nexus.job=<job id>`.
- The unit also carries `ExecStopPost=podman rm -f --time 0` for that name and a `TimeoutStopSec`
  of `stop_timeout_s`, so the container goes with the unit however the unit ends (a kill too).
  `stop_timeout_s` bounds the whole stop: systemd sends SIGTERM when the stop starts, kills the
  container's CLI when the seconds are up, and the removal that follows kills the container at once,
  so an engine that ignores SIGTERM (llama-server with `--rpc`) is hard-killed about
  `stop_timeout_s` seconds after the stop starts, not after twice that.
  `--cgroups=split` was tried and the container still outlived the unit; an explicit removal by
  name is what ends it. (`--sdnotify` was not used: it changes when the unit counts as started, not
  what happens at its stop.)
- Stopping the engine, in order: stop the unit; list the containers; for each of the queue's
  (the label, or a configured prefix) `podman stop -t stop_timeout_s NAME`; if it is still listed
  `podman rm -f NAME`; list again and check that none is left. The run record's `engine_stop` says
  how it went: `clean` (nothing left after the unit stopped), `stopped` (the container outlived
  the unit and `podman stop` ended it), `forced` (`podman rm -f` was needed) or `failed`, and
  `engine_container` names the container. The job page shows both.
- A container that cannot be removed halts the queue with `engine_stop_failed`; `halted_detail`
  (queue state, MCP, the page) names it. Gufo is not started while a container of the queue's
  exists: the restore, the baseline check ("baseline verified") and the state install all refuse.
  `nexus unhalt` stops and removes the container first, before any job runs, and its answer
  says so; if it still cannot be removed the queue halts again.
- A sweep removes containers no job owns: when the daemon starts and before each engine starts
  (a stop of the engine always removes every container of the queue's). The container of the job
  a restarted daemon takes over is spared, and goes when that job ends. Each removal is a log line,
  a notification and an entry in the queue state's `engine_sweeps` (kept ten, shown for a day) that
  the Gufo card lists. A container with no label and no prefix that runs an engine's image is
  only reported in the log, once, and never touched.
- A listing that fails when the daemon starts is a log line (the daemon starts), and a
  listing that fails while an engine stops is an error like any other machine error.

New keys of an `engines` entry: `stop_timeout_s` (1 to 600, default 30: the seconds a container
gets on SIGTERM before SIGKILL, counted from the start of the stop and not added to any other wait) and `container_prefix` (lower case letters, digits and dashes,
default `nexus-engine`).

Every engine job starts the engine fresh: two jobs in a row do not share a running server.
A pause with hold keeps the engine running; a pause that yields stops it and starts Gufo, and the
resume starts the engine again. A restart of the daemon keeps the engine of a running or held
job; an engine that no job owns is stopped, with a log line, before Gufo is restored. The idle
restore and "daemon stop --with-job" stop the engine first. The server journal of an engine job
is the engine unit's.

The queue page's Gufo card says "Gufo stopped · llama-server running for job X", with the image
tag and a health dot (read at most every few seconds). The job view says Engine, with the flags or
NAME=value settings, `models_dir`, the read-only mounts, the served model, the image and the
command line (container paths). The submit page has a help text and an example for each
configured engine. The pending list says "server change" instead of "Gufo restart" when an engine
job is ahead.

### The clients

The served model name is the job's `--alias`. The engine answers on the same base URL as Gufo
(`:8080` in the example) with the OpenAI-compatible API, so existing OpenAI-compatible client
tools run against it unchanged. `/metrics` is available when the job passes `--metrics`, and
`/slots` when it passes `--slots` (both must be in `allowed_flags`).

### Safety rules and limits of this first version

- A job cannot choose the image name, a mount, a device, an environment variable, the port or the
  network: they are the configuration's. The models are mounted read-only.
- A job's flag values are never passed through a shell, and a value that starts with `-` is
  refused unless it is a number.
- States (the idle machine) are Gufo only. Engine states are named settings for jobs, never run while idle.
- No reuse: the engine is started for each job and stopped after it, so a model loads each time.
- "The port is free" is judged by the engine's health path no longer answering, not by a bind.
- `models_root_host` is expanded with the daemon user's home; with an ssh machine kind that is the
  daemon's home, not the machine's: write an absolute path there.
- The engine's output is in the journal of its unit; the results directory has only the counts.

## A job on two machines

A job's engine can run on one machine with a worker on another: the model server on the
**head**, a helper (for example a llama.cpp RPC server) on the **peripheral**. A cluster job
takes the same lease on every member of a cluster at once, with a worker on each (see "A cluster
job: every member at once"). The job lives on
the head's daemon, in the head's queue. Each daemon only touches its own machine: the head asks
the peripheral's daemon, over its API, to start and stop the worker.

```
head daemon                                   peripheral daemon
  job (pending)  -- POST /v1/worker/leases -->  lease job (pending in its queue)
                 <-- granted: worker is up ---  lease job runs: the worker's unit is started
  engine starts with --rpc <link>:<port>        the main lane is held by the lease
  steps run      -- heartbeat every 30 s -->
  end of job     -- DELETE the lease -------->  worker stopped and swept, baseline back
```

### The lease

A lease is a job of the peripheral's own queue: its server is a worker engine, it has
`"steps": []`, and it holds the peripheral's main lane while it lasts. So it gets everything a
job gets: the ledger (kind `worker`, the head's job id as its step), the verified stop and sweep
of the container, the journal capture, the energy readings, and the takeover after a daemon
restart. The head's job holds no lane of the head while it waits: other jobs of the head run
meanwhile.

- **Order.** A pending lease is taken at the next job boundary, ahead of the queue's jobs (a
  running job is never interrupted; a job of this machine whose own worker is up goes first). A reservation of another owner on the peripheral goes first.
  The head's job shows `waiting for NAME's lane (after its current job)` and stays pending.
- **Ends.** The head releases it (a normal end: the lease job is `done`); a person cancels it on
  the peripheral (`cancelled`); the heartbeat stops for the time-to-live (`failed`,
  `lease_expired`: the head's daemon died or the control path is gone); the worker stops
  answering (`failed`, `worker_exited`). A pending lease that nobody renews is dropped.
- **Times.** `peers.lease.ttl_s` (120) and `heartbeat_s` (30, at most half the ttl) are the
  head's and are sent with the request (a value under 10 s is not sent: the peripheral's own
  applies); `grant_wait_min` (360): how long the job waits for the lane, then it fails with
  `worker_lane_timeout`; `retry_window_min` (10): how long an unreachable peripheral is retried
  at the start, then `worker_unavailable`; `link_timeout_s` (20): how long the head waits for the
  worker on the link.
- **Error codes of the head's job:** `worker_unavailable`, `worker_lane_timeout`,
  `worker_refused` (the peripheral said no: the reason is in `error_detail`), `worker_failed`,
  `worker_no_peer` and `worker_ambiguous_peer` (a `peer_selector` that matches no peer, or
  several), `worker_exited`, `worker_link_down` (the control path answers but the worker is not reached on
  the link: the job fails with no step run and the lease is released), `lease_expired`.
- The job's record has `run.worker`: the peer, the lease job's id, `waiting`, `granted`,
  `released` or `failed`, where the engine reached the worker, and, once the lease is over, the
  peripheral's account (how the worker stopped, the seconds it held the lane, its energy, its
  journal). The worker's journal is saved in the job's results directory as `worker-journal.log`.
- Two machines can take each other's workers: see "Both roles on both machines". A daemon never
  takes a worker from itself: a lease whose holder is this machine is refused (`worker_refused`).

### When something fails, pauses or restarts

| What happens | What the lease and the job do |
|---|---|
| The **peripheral's daemon restarts** and is back within the time-to-live | The lease job is taken over like any job that a restart interrupts (the worker is kept when it still answers, else started again). The head's heartbeats find it again, `unreachable` clears, and the head's job goes on. Nothing is failed. |
| The **head's daemon restarts** and is back within the time-to-live | The head takes over its own job, finds the lease it holds in its record (one lease per job, no second one) and heartbeats it again. |
| The **peripheral is gone for longer than the time-to-live** (reboot, power) | The head's job fails with `worker_unavailable` (the detail says the peer's daemon did not answer), its engine stopped. When the peripheral comes back, the lease job it finds is not renewed: it ends as `lease_expired`, or as released when the head can reach it first. There is **no automatic retry**: `requeue-job` makes a new job (`ID.r2`) with a new lease (`ID.r2.w`). |
| **Cancel** of the head's job | The head stops its engine and then releases the lease at once: the peripheral stops the worker and restores its baseline in seconds (the lease job ends `done`), not after the time-to-live. |
| **Pause, holding the server** (the default; graceful or `--now`) | The engine stays up, so the lease and the worker stay. The head keeps heartbeating through the pause, as long as it lasts: the peripheral's lane stays held. |
| **Pause with `--yield`** (graceful or `--now`), a tool's `yield_exits`, or `--yield` on a job already paused | The head's engine goes down, so the lease is released: the peripheral stops the worker and its lane is free for others. The job's worker line says `released`. |
| **Resume** of a job that yielded | The job is back in line; the head asks for a **new lease** (id `ID.w2`, then `.w3`; `transitions` counts them) and the job runs again when the worker answers. While it waits it stays paused and says it waits for the peer's lane. If the lane is not free in `grant_wait_min`, or the peer does not answer in `retry_window_min`, the job fails with `worker_lane_timeout` or `worker_unavailable`. A cancel while it waits withdraws the lease. |

The journal of the worker, `worker-journal.log`, holds the journals of all the job's leases, one
after the other.

### The lease record

The lease is a small record with the fields of a Kubernetes `Lease` (`coordination.k8s.io`), under
plain names. Nothing of Kubernetes is used: the peripheral's daemon is the one holder of the
lane's state, so there is no election and no compare-and-swap, only a holder that renews or
does not.

| Kubernetes | Here | Meaning |
|---|---|---|
| `holderIdentity` | `holder` | The head's machine and job, `machine/job` (given in the request; it names the lease on the peripheral's page). |
| `acquireTime` | `acquired_at` | When the lease took the peripheral's lane and the worker answered (absent while it waits). |
| `renewTime` | `renewed_at` | The last heartbeat the peripheral answered (on the peripheral: the last it received, or the request's time). |
| `leaseDurationSeconds` | `duration_s` | The seconds without a heartbeat after which the peripheral ends the lease (`peers.lease.ttl_s`). |
| `leaseTransitions` | `transitions` | How many leases the head's job held before this one: 0 for the first, one more for each lease taken after a pause that yielded the server (the lease id ends in `.w`, `.w2`, `.w3`). |

They are in the lease status the peripheral answers (`GET /v1/worker/leases/{id}`, with `state`,
`worker_up` and the rest), in the head job's `run.worker` (the same names), in the peripheral's
`GET /v1/queue` `lease` object (the lease that holds its lane), in the Worker line of
`nexus status JOB`, and in the Worker line of the job page.

What is not taken over: a Kubernetes lease is renewed by compare-and-swap against the object's
version and another holder may take it over after it expires. Here a lease that expires is
ended and its worker stopped (`lease_expired`); a head that comes back asks for a new lease,
which is a job of its own in the peripheral's queue. `leaseTransitions` also does not count
holders: a lease never changes hands, so `transitions` counts the head job's leases.

### Configuration

On the **peripheral** (`config.example.yaml` has all of it):

```yaml
peers:
  accept_workers_from: [head, 10.0.0.1]   # the head: host names or addresses, one each
engines:
  rpc_worker:
    role: worker                    # only a lease starts it; a job cannot name it
    unit: nexus-rpc-worker
    image_name: localhost/llamacpp-image
    container_port: 50052
    publish: ["10.0.0.2:50052:50052"]  # the worker has no authentication; the host part of publish is the address it is reachable on
    command: [ggml-rpc-server, --host, 0.0.0.0, --port, "{port}"]  # 0.0.0.0 inside the container only; rpc-server in older llama.cpp
    stop_timeout_s: 10
    allowed_flags: ["--threads"]
```

On the **head**:

```yaml
peers:
  list:
    - {name: periph, url: "http://periph:8377", link: 10.0.0.2}
engines:
  llama_rpc:
    unit: nexus-llama-rpc
    image_name: localhost/llamacpp-image
    publish: ["127.0.0.1:8080:8080"]
    stop_timeout_s: 10              # llama-server with --rpc ignores SIGTERM: do not hold the lease for 30 s of waiting
    worker:
      peer: periph
      engine: rpc-worker
      port: 50052
      attached_when: {head_log_not_matches: "Failed to connect to", worker_log_matches: "Accepted client connection", within_s: 60}
```

A key under `engines` uses underscores (`llama_rpc`, `rpc_worker`); a job and a `worker.engine` name
the same engine with dashes (`llama-rpc`, `rpc-worker`).

**Did the engine take the worker?** llama.cpp connects to its RPC workers only when it starts, and
when it cannot it logs `Failed to connect to <address>` and serves alone: the job would pass
without the second machine. `worker.attached_when` checks both ends after the engine answers its
health and before the steps begin. `head_log_not_matches`: a line of the head engine's log of this
start that matches fails the start at once. `worker_log_matches`: a line of the worker's log that
was not there before the engine started must appear within `within_s` (default 30); the head
reads the worker's live log from the peripheral (`GET /v1/worker/leases/{id}/journal` answers for a
lease that runs with the end of its worker's log, for a lease that ended with the journal saved;
it is the lease's own worker only, and only for the addresses of `accept_workers_from`). Either
key alone is enough. The values above are llama.cpp's: on success its server prints nothing about
RPC, so the head's log can only show the failure, and `ggml-rpc-server` prints `Accepted client
connection` for each connection of a head. The job fails with `worker_not_attached` and the line
(or what was missing) in `error_detail`. The same rule keeps an engine from being reused
with the wrong worker: the engine is started with the lease it is given, and a resume that takes
another lease (after a pause that yielded the server) or a takeover that finds an engine started
with none starts it again, because the engine could not be told of the new worker. A restart of the
daemon with the same lease keeps the engine.

Instead of a name, `worker` may give `peer_selector: "role=peripheral"`, a label selector (see
"Several machines") that exactly one peer must match when the lease is asked for. It is
matched against the peers of `peers.list` that have a `link`, by their labels: those of the
`peers.list` entry (`labels: {role: peripheral}`), under the peer's own `machine.labels`, which
the head reads from its queue and which win key by key (a peer that does not answer has the
labels of the file). No match fails the job with `worker_no_peer`, several with
`worker_ambiguous_peer`; the detail lists the peers and their labels. The chosen peer is the one
in the job's `run.worker.peer`, and a retry of an unreachable one goes to the same peer. Give
`peer` or `peer_selector`, not both. `config check` validates the selector and the labels, and
warns when no peer of `peers.list` with a link matches by the labels of the file.

The job names the engine and may set the worker's image tag and flags (the worker's flags are
checked against the worker engine's `allowed_flags`, like an engine's):

```json
{"server": {"engine": "llama-rpc", "image_tag": "t1",
            "flags": {"--model": "fam/m.gguf"},
            "worker": {"image_tag": "w1", "flags": {"--threads": "2"}}}}
```

The rendered command (`render`, the job page) ends with `--rpc <periph>:50052`; at run time the
engine gets the peer's `link` address. An engine state may hold the worker block too.

### Both roles on both machines

Each of two machines can be a head (its engine has a `worker` on the other) and a peripheral (it
takes the other's leases) at once. Give each daemon the worker engine, `accept_workers_from`, the
other machine in `peers.list`, and a head engine whose `worker.peer` names the other. Give the two
daemons different `machine.name`s.

```yaml
# on box-a (10.0.0.1); the other machine has the same with the addresses swapped
machine: {name: box-a}
peers:
  accept_workers_from: [10.0.0.2]
  list:
    - {name: box-b, url: "http://box-b:8377", link: 10.0.0.2}
engines:
  llama_rpc:
    unit: nexus-llama-rpc
    image_name: localhost/llamacpp-image
    worker: {peer: box-b, engine: rpc-worker, port: 50052}
  rpc_worker:
    role: worker
    unit: nexus-rpc-worker
    image_name: localhost/llamacpp-image
    container_port: 50052
    publish: ["10.0.0.1:50052:50052"]   # on its own link address (10.0.0.2 on the other machine)
    command: [ggml-rpc-server, --host, 0.0.0.0, --port, "{port}"]
```

On the other machine (10.0.0.2) `machine.name` is `box-b`, `accept_workers_from` is `[10.0.0.1]`,
the peer is `box-a` with link `10.0.0.1`, and the worker is published on `10.0.0.2`.

**The risk.** A has a job with a worker on B and B has one with a worker on A, queued at the same
time. Each machine's lane is free, so each grants the other's lease, and each lane is then held by
the other's lease while its own job waits for it. Neither job could start.

**The rule.** The request that was made first goes first. A machine does not take a lease that
arrived after its own two-machine job asked for its worker; the other machine, whose lease
arrived first, takes this machine's lease at once, so its job runs first, and the deferred lease
is taken when that job is over. When the two requests are within 3 s of each other, the machine
whose `machine.name` sorts first defers. Each machine compares on its own clock, and the order of
the names is the same on both, so exactly one of them defers. When a lease and the job that would defer it have both waited longer than a minute, both machines
are stuck, and the names alone decide (the first name defers), so that two machines that measured a
gap near the 3 s differently never wait for each other; a job that asked recently never counts as
stuck, so a stream cannot keep an older lease waiting. A steady stream of two-machine jobs
on one machine does not starve the other: its lease waits for the job that asked first, not for
the jobs that were queued behind it. Two more parts keep it safe in every order of the submits: a
job whose worker is already up goes first at its machine's next boundary, ahead of any lease; and
a machine does not take any lease while its own job's lease is already taken on the peer (it asks
the peer). The jobs run one after the other, none fails, and a restart of either daemon while they
wait changes nothing: the rule reads the queue, which survives. A running job is never
interrupted, and a machine with no two-machine job in line takes leases as before.

**What an operator sees.** On the machine that goes second, the job says
`waiting for box-a's lane (after its own two-machine job)`: box-a has one of its own going first.
A job whose worker is up and that waits for its own machine says `worker up on box-b · waiting for
own lane (after its current job)`, or `(held by box-b's lease)` while a peer's lease holds it.
`nexus config check` prints an `info:` line naming the rule on a daemon with both roles.

### Rehearsing on one machine

Two daemons on one host can play head and peripheral (the worker's binary is `ggml-rpc-server` in
current llama.cpp, `rpc-server` in older versions): `examples/rehearsal/` has both
configurations (own ports, state directories, `machine.name`, engine units, the worker published
on 127.0.0.1, GPU clocks off) and the steps. Nothing assumes one daemon per host: the units, the
state directories with their lock files and the results directories are per daemon, the
metrics are on each daemon's own listener, and every engine container carries the label
`nexus.instance` with its daemon's `machine.name`, so the sweep of leftover containers of one
daemon leaves the other's alone. A container with no such label (an older version started it) is
swept only by a daemon whose configuration has the engine its `nexus.engine` label names,
and never when `machine.adopt_unlabeled` is false (the default is true, so a single daemon
behaves as before; set false for a daemon that shares its host). Give the two daemons different machine names. What the two share on one host is
the host's: the baseline model server and its unit, the images, the models and the GPU. Set
`baseline.manage: false` on a daemon that must not touch the baseline (the rehearsal configs do):
it never stops, restarts or rewrites the baseline server or its unit, it refuses a job that
would (a variant, or `"server": "stopped"`), and the operator stops the baseline server by hand
when an engine needs its port or the GPU.

**A machine without a model server.** `baseline.manage: false` with no `engines` block is a
machine that runs no model server at all: a storage machine (`disk.tiering` with `serve` or
`accept_into`), a build machine (`builds`), or a cluster member that only takes builds and holds.
It needs no `server` block, no `baseline.unit_sha256`, no `tools` and no engine, and
`memory.baseline_gib` is refused there (nothing claims it). `nexus config check` says "info:
no model server". Such a machine takes builds, leases, a cluster job's holds (`"server":
"stopped"` is accepted there, as there is nothing to stop) and tiering moves; a job with steps
needs a tool of its allowlist as anywhere, and with none it is refused, saying so. Its queue answer has `no_model_server:
true`, and its queue page shows "Model server: None" in place of the Gufo figure.

```yaml
listen: 0.0.0.0:8377
baseline:
  manage: false        # with no engines: no model server
results_root: ~/nexus/results
ntfy: {topic: build-b}
memory: {capacity_gib: 128, reserved_gib: 8}
builds: {workspace_root: /srv/ram/nexus, slots: 2, profiles: {...}}
peers: {accept_workers_from: [head]}
cluster: {role: member}
```

### Trust and the two paths

- **Who may take the lane.** `peers.accept_workers_from` is an explicit list of IP addresses and
  host names, never a network and never "whatever arrives on an interface". A name is looked up
  with the system's standard resolver when a request is checked, and its addresses are kept for
  60 s; a request from an address that is not in the kept set makes one fresh lookup before it
  is refused, so an address change takes effect on the next request. A name that does not
  resolve refuses the request with an error that names the entry (and the daemon logs it); no
  lookup runs on a timer or in the scheduler or heartbeat loops. A lease request is accepted
  only when the connection's own remote address is allowed (headers are not read, so none can
  open the door); anything else gets 403 and nothing is stored. Empty (the default): the daemon
  takes no worker, and the configuration refuses a worker engine. List the head on the control
  network and its address on the link; loopback only for a test.
- **The control path** (the lease, its heartbeat, the release, the page's proxy) uses the peer's
  daemon `url`. **The data path** (the engine's `--rpc`, the health check of the worker) uses the
  peer's `link`. They can differ: a private link carries the model's traffic, the ordinary
  network carries the control. A lease carries no command line, only the worker engine's name,
  image tag and flags.
- The proxy is read-only unless `peers.allow_write` (see "Machines"); the lease API is separate
  and takes its own address list.
- The worker's health is a TCP connection to its port; give the engine `health_path` to ask an
  HTTP path instead.

### Where it shows

- **The page**: the job page has a Worker line (peer, state, lease link, address, the
  peripheral's account), a pending job says it waits for the peer's lane, and the peripheral's
  queue shows a banner while a lease holds its lane (`GET /v1/queue` has `lease`, and
  `current_worker` for the head's job); a lease is also a row in the peripheral's job list.
- **The client and the MCP bridge**: name the machines in `machines.yaml` as their daemons'
  `machine.name` says (the head's `peers.list` name for the peripheral too), and one client sees
  both. `nexus list --machine all` shows the head's job with `worker on PEER` and the
  peripheral's lease job with `lease for HEAD/JOB`; `nexus status JOB` on the head prints the
  Worker line (peer, state, lease id, holder, acquired, renewed, ttl, transitions); on the
  peripheral, `nexus --machine PERIPH status JOB.w` prints which head job the lease is for and
  the command to look at it. In the MCP bridge, `job_get` of the head's job has `run.worker`
  with the lease id (call `job_get` again with `machine` set to the peer); `job_get` of a lease
  has `lease_for` `{machine, job}`; `queue_status` of the peripheral has `lease`. A lease has no
  step, so `logs` says so and where the worker's journal is (`worker-journal.log` in the head
  job's results).
- **The ledger**: the peripheral's lane is busy with kind `worker` and the head's job id as the
  step, so the Usage report counts the time and the energy of the helper on the machine that
  spent it.
- **REST** on the peripheral (guarded by the address list): `POST /v1/worker/leases`,
  `GET /v1/worker/leases/{id}`, `POST .../{id}/heartbeat`, `DELETE .../{id}` and
  `GET .../{id}/journal`. They are the daemons' own protocol, not for clients: a job document
  with `lease` is refused by `POST /v1/jobs`.

## The background lane

Downloads and model moves take hours, use the network and the disk, and need neither the GPU
nor the model server. A job with `"lane": "background"` runs beside the main lane, so the machine
stays busy while a benchmark runs:

```json
{
 "id": "fetch-weights-01",
 "owner": "kaz",
 "lane": "background",
 "steps": [{"tool": "model_fetch", "args": ["--repo", "ORG/MODEL", "--revision", "SHA"]}],
 "guards": {"min_mem_available_gib": 2, "step_timeout_min": 600, "job_timeout_min": 720}
}
```

The arguments are the tool's own (here, placeholders). A background job:

- has no `server` (or `"server": "any"`): the model server is never stopped, started, restarted,
  checked or waited for by it, and it never takes the server or the restore. `baseline`, `stopped`
  and edits are refused for it; `"any"` is refused for a main job.
- may run only the tools in `limits.background_tools` (default `["model_fetch", "model_store"]`).
  Any other tool is refused at submit, validate and dry run.
- runs with the same steps, guards, time limits, progress, spans, notifications, cancel, pause and
  resume as a main job. Its start and finish messages say `lane: background`.

Up to `limits.background_slots` background jobs run at once (default 1, from 1 to 8), beside the one
main job. They are ordered by priority and then submit order, as the main lane is. A background job
does not change the order of the main lane, and it does not keep a server state from being applied
(the state's switch is about the server).

- **Pause.** `nexus pause` pauses both lanes: the jobs that run finish, and no new job starts in
  either lane. `resume` lets both go on. `pause-job` on a background job works as on a main one, with
  one difference: a background job holds no server, so its `--yield` or hold choice changes nothing. A
  paused background job frees its slot at once (another background job may take it), and the main lane
  carries on; the reply says "this job's background slot is freed while it is paused (resume-job takes a
  slot again when one is free); the main lane continues", and the `job paused` post has `lane:
  background` and no `server`. `resume-job` starts the job again as soon as a slot is free.
- **Halt.** Which lanes a halt holds depends on its code. A halt that concerns only the model server
  holds only the main lane: its baseline's backup, restore or check (`remote_error`,
  `restore_sha_mismatch`, `restore_health`, `restore_props_mismatch`, `backup_sha_mismatch`,
  `backup_read_mismatch`), its install (`install_sha_mismatch`, `service_failed`, `health_timeout`,
  `props_mismatch`, `image_missing`, `image_absent`), its companions (`companion_restore`) and an
  engine that did not come up (`engine_health_timeout`, `engine_exited`, `engine_not_configured`,
  `engine_models_dir`). Background jobs and builds never touch it, so they keep starting. Every other
  code holds every lane: anything that may leave a server running and holding memory (an engine or
  model server that did not stop, `engine_not_stopped`, `server_not_stopped`; a unit someone else
  installed, `foreign_unit`), a container that cannot be removed (`engine_stop_failed`), the GPU
  clocks (`gpu_clocks_*`), the disk, and any code not listed here. When the engine does not stop after
  another fatal error, the halt takes the engine's code. Background jobs that run carry on to their
  end either way. The queue state's `held_lanes` (the page's halt card, `queue_status`) names the
  lanes held, e.g. `["main"]` or `["main","background","build"]`. `unhalt` lets every lane go on.
- **Restart.** The lane is stored with each job. A background step still running when the daemon
  restarts is taken over, as a main step is; a step that ended meanwhile is read; a step that is gone
  is run again, and a resume is counted, when its tool is resumable. A paused background job stays
  paused until resumed.
- **Status.** `nexus list` has a LANE column (`main` or `background`). `nexus status` lists the
  background jobs that run (`background`: id, state, step, since), the count waiting
  (`background_pending`) and the slots (`background_slots`). The order (`nexus order`) and the
  page's pending list are the main lane's.
- **Configuration.** `limits.background_tools` and `limits.background_slots` (see
  `config.example.yaml`). Changing them takes effect when the daemon restarts.

## Builds

A build job fetches one commit of a repository into a workspace on the machine's RAM disk, runs
the commands of a **build profile** there and keeps the files the profile names as the job's
artifacts. The operator writes the profiles; a job only picks one, with a repository, a ref and
the parameters the profile declares:

```json
{"id": "tool-a-7f3c", "owner": "agent-3",
 "build": {"profile": "rust-release", "repo": "tool-a", "ref": "7f3c0d9e5b1a2c4d6e8f0a1b3c5d7e9f1a2b3c4d",
           "params": {"package": "cli"}},
 "notify": {"topic": "builds"}}
```

A job with a `build` block is in lane `build` (`"lane": "build"` may be given; it needs the
block). Builds are off on a daemon without a `builds` block, and a `builds` block needs a `memory`
block (see "Memory claims"): a build is admitted by what it claims.

```yaml
builds:
  workspace_root: /dev/shm/nexus-builds   # a RAM disk (tmpfs); nexus never mounts it
  slots: 2
  quiet_lanes: [main]
  profiles:
    rust-release:
      repos: {tool-a: "https://git.example.org/team/tool-a.git"}
      repo_patterns: ['^https://git\.example\.org/team/[a-z0-9-]+\.git$']
      refs: ['^main$', '^release/[0-9.]+$']
      params:
        package: {values: [cli, server], default: cli}
        features: {pattern: '^[a-z0-9_,-]{0,200}$', default: ""}
      steps:
        - {name: compile, argv: [cargo, build, --release, --locked, "--features={features}", -p, "{package}"]}
      env: {CARGO_TARGET_DIR: "{workspace}/target", RUSTC_WRAPPER: sccache}
      artifacts: ["target/release/{package}"]
      memory_gib: 24
      timeout_min: 90
```

`config.example.yaml` describes every key. `nexus config check` warns when `workspace_root`
is not on a tmpfs: it only warns (the root may be mounted later), but the runner refuses to
build there, and every build fails with `workspace_not_ram` before anything runs. It refuses a profile whose
placeholders, patterns, globs or numbers are wrong, a claim larger than the machine's memory or
the builds pool, and a tool whose name starts with `@` (the build steps' tool name).
`nexus format` (`job_format`) lists the profiles with their repositories, refs, parameters,
step names, artifact globs and limits; never their commands, environment or wrapper.

### What a job controls, and what it cannot

A build job gives:

- `profile`: a name from `builds.profiles`;
- `repo`, a repository the profile names in `repos`, **or** `url`, which must be `https://` or
  `ssh://`, of letters, digits and `. _ ~ @ : + - /` only (no spaces, quotes, `%`, `..` or
  `::`, so no `ext::` transport, no `file://`, no local path and no leading `-`), and must match
  one of the profile's `repo_patterns`. Only the URLs the operator wrote in `repos` may use
  another form (a local path, say);
- `ref`: a full commit id (40 or 64 hexadecimal digits), or a ref name that matches one of the
  profile's `refs` and has no leading `-` or `.`, no `..`, `//` or `@{`, and does not end in
  `/` or `.lock`;
- `params`: only the profile's parameters, each a value of its `values` or matching its
  `pattern`, and in every case of letters, digits and `_ . / : = , + @ -` only, at most 200
  characters, never starting with `-` (so a value cannot become an option). A parameter
  with no default must be given;
- `timeout_min` (up to the profile's), and the fields every job has: `id`, `owner`,
  `priority`, `notes`, `notify`, `start_when`, `start_after`.

A policy can limit an identity to its own builds with some profiles: see
[Limiting job permissions](../README.md#limiting-job-permissions).

It cannot give the URL of a named repository, the commands, their environment, the working
directory, the artifact globs, the claim or any limit, and `server`, `steps`, `guards`,
`gpu_clocks`, `kind` and `quiet` are refused for it. A placeholder (`{workspace}`, `{ref}`,
`{commit}`, `{artifacts}` or a parameter's name) is replaced inside the one argument that holds
it; nothing is split, joined or read by a shell.

**What the build code can reach.** A build runs code from the repository (`build.rs`,
procedural macros, tests): it runs as the daemon's user, with that user's files, network and
credentials (git credentials, ssh keys, the daemon's own database and results), unless the
profile's `wrapper` puts it in a sandbox (bubblewrap, a separate user). nexus does not
require one; whether to set it is the operator's choice. Credentials for private repositories
are the daemon user's own git and ssh setup: nexus never stores or sends a secret. What
the commands download (crates, say) is theirs; `--locked` in the profile is the operator's
control. Build logs and artifact names come from the repository, so ntfy never carries them.

### Managing build profiles with `build:profile`

`GET /v1/config/builds/profiles` and `GET`/`PUT`/`DELETE /v1/config/builds/profiles/{name}`
manage one profile at a time. They need `build:profile` or `node:admin`, and a change applies
at once, without a restart (running builds keep what they resolved). `PUT /v1/config/builds`,
which holds `workspace_root`, `slots` and the Combine upload settings, stays `node:admin`.

Without `node:admin`, a profile must have an `image` and may not set `wrapper`, `devices`,
`gpus`, `secrets` or `capabilities`, a network other than `""` or `none`, a runtime other than
`""`, `containerd`, `kata` or `cloud:<pool>`, an isolation or runtime below the node's default,
or a mount the allowlist below does not grant that profile. A profile that already holds any of
these can be changed or deleted only by `node:admin`.

The allowlist and the defaults are read from the configuration file only, never from
`/v1/config`:

```yaml
scheduler:
  builds:
    default_isolation: sandbox   # none (default) or sandbox
    default_runtime: kata        # "" (default), containerd or kata
    allowed_volumes:
      - host_path: /srv/build-cache
        read_only: true          # default true: the mount must end in :ro
        allow_subpaths: true     # folders below host_path may be mounted too
        profiles: [app, docs]    # the profiles allowed to use it (required)
```

`/`, `/etc`, `/usr`, `/boot`, `/root`, `/run`, home folders and the containerd and Nexus state
folders (and their parents) are always refused. Symlinks are resolved first, and the resolved
folder is checked when a profile is saved and again when a build step starts.

### What the runner does with a build

Up to `builds.slots` builds run at once, beside the main lane and the background lane, in the
queue's order (priority, then submit order). Each:

1. **Takes a workspace** under `workspace_root`, which must be on a tmpfs (else the job fails
   with `workspace_not_ram` before anything runs). With `keep_workspaces` (the default) a kept
   workspace of the same profile and repository that no build uses is taken (`run.build.reused`),
   so its checkout and build output make the build incremental; otherwise a new one
   (`PROFILE--REPO`, then `.2`, `.3`, ...). Two builds never share one.
2. **Fetches the commit** (the first step, `01-fetch`): `git init` once, `git fetch --depth 1
   --no-tags -- URL REF` with only the https and ssh transports allowed (and a local path only
   for a URL from the profile's `repos`), never a prompt for a password, and `git checkout
   --force --detach`: tracked files follow the commit, untracked build output stays. A full
   commit id must come out as asked. git's output is the step's log; the commit is
   `run.build.commit`. A fetch that fails ends the job with `fetch_failed`.
3. **Runs the profile's steps** (`02-NAME`, ...) in the workspace, as steps run (the step log,
   the time limit, cancel, pause, the memory guard, the takeover after a restart), with the
   profile's environment and behind its `wrapper`. With `runner.step_launch` systemd each step
   is a transient unit with `MemoryMax` (the claim), `MemorySwapMax=0`, `CPUWeight`
   (`cpu_weight`, `idle` by default) and `IOWeight` (`io_weight`, 10): the kernel charges the
   workspace's tmpfs pages to the unit that writes them, so one limit holds the RAM disk and
   the build together, and the build yields the processors and the disk to everything else.
   A step the kernel kills for passing the limit fails the job with `claim_exceeded`; nothing
   else is touched. Without systemd units the daemon warns at start that claims and weights are
   counted, not enforced. A step that fails ends the job (`step_failed`); the later steps are
   skipped.
4. **Keeps the artifacts**: every glob of the profile must match at least one regular file
   inside the workspace; each is copied to `artifacts/` in the job's results directory with its
   size and sha256 (`run.build.artifacts`, `run.build.artifact_bytes`). A glob that matches
   nothing, a symbolic link anywhere on a path, a file over `max_artifact_mib` or a job over
   `max_job_artifacts_mib` fails the job with `artifacts_failed` and keeps none; what went
   wrong is in `artifacts.log` in the results directory.
5. **Gives the workspace back**: kept for the next build of the repository, or removed (with
   `keep_workspaces: false`, or when the fetch failed). The `job done` and `job failed` posts
   have `lane: build` and `build`: the commit, the number of artifacts and their bytes; never a
   name or a line of output.

A build is paused only at once (`pause-job --now`; a graceful pause is refused, as for any
step that reports no progress and is not resumable): its running command is stopped with
everything it started (its systemd unit is stopped), so a paused build holds no process, and
its slot and its claim are freed. A pause asked during the fetch lands when the fetch ends.
`resume-job` runs the stopped command again from its start, in the workspace as it was left
(the files it wrote stay, so an incremental build goes on), when a slot and the claim are
free. Its workspace may meanwhile go to another build; a build that finds its workspace gone
when it starts again begins again with the fetch. A build whose
daemon restarted is taken over like a background job (its running step is found again); one
whose step is gone runs it again. At start, with `keep_workspaces: false`, the daemon removes
every workspace no running build holds. A profile that is gone from the configuration fails its
jobs with `build_profile_gone`. A reservation with `--hold-background` holds the build lane too.
The usage ledger has a `build` lane with one slot per `builds.slots`.

### Containers, GPUs and offline builds

A profile with `image` runs each step in a container of that image (Podman unless `runtime` says
`containerd` or `kata`), with the workspace mounted at its own path and the profile's `volumes`.
`runtime` is `podman` (the default), `containerd` or `kata`; config check refuses any other value.
A `containerd` or `kata` profile needs `runner.step_launch: container`: with any other step
launch, config check refuses the profile (naming it and `runner.step_launch`), and a runner that
meets such a profile anyway fails the step (`spawn_failed`, the build `step_failed`) instead of
running its command on the host. Podman profiles run with every step launch.
Three keys, all off by default, need `image`:

```yaml
    render:
      image: localhost/blender:4
      devices: [gpu]               # gpu, npu, rdma
      capabilities: [gpu.nvidia]   # gpu.amd, gpu.intel, cuda, nvenc, cdi:nvidia.com/gpu, a module
      network: none                # loopback only
```

- `devices`: the machine resolves each class from its own hardware when the step starts: AMD's
  `/dev/kfd` and render nodes and raw `/dev/nvidia*` nodes are passed as devices with the
  caller's groups kept (`--group-add keep-groups`), and NVIDIA's CDI device as
  `nvidia.com/gpu=all`. Not with `runtime: kata`.
- `capabilities`: what a machine must have to run the build, to pick a vendor or a feature.
- Both join the job's own `device_classes` and `capabilities`: a machine without them refuses the
  build when it is submitted, and a cluster head places it on a member that has them.
- `network: none`: the container has only loopback, so the build runs offline. Not with
  `isolation: sandbox` (which reaches its allow list through a network of its own) or
  `runtime: kata`.

With Podman (and `runner.step_launch` systemd, detached or child), each step's container is named
`nexus-step-JOB-N` with the labels `nexus.job` and `nexus.step`, and takes that name over from a
container an earlier run of the step left (`--replace`). Its memory limit is the claim with no
swap (`--memory` and `--memory-swap`), as well as the unit's `MemoryMax`: rootless Podman runs the
container outside the unit's control group. The container is removed (`podman rm -f`) when the
step's unit ends, when the step is stopped (cancel, time limit, pause), and by the next daemon
when a restart left a step without a result. With `runner.step_launch: container` (containerd) the
same keys give the container the devices, the claim as its limit and, for `network: none`, a
network namespace of its own with only loopback up.

### Cloud broker nodes

A node with `cloud.accounts` brokers cloud pools and carries the `cloud-broker` taint, which no
toleration matches. Such a node can sit in a cluster whose shared engine and build-profile
definitions include host-network ones (RDMA engines, say): `config check` and start accept those
definitions, and those engines never run on the broker. Placement never picks a broker for an
engine that uses the host network, joins another network namespace (`container:`, `ns:`, `--pod`),
or sits on any network other than `pasta`, `slirp4netns` or `none` (bridge and named networks,
macvlan and ipvlan included), nor for an RDMA gang rank: the job goes to another node, or waits
with the reason `host-network or shared-netns work refused on a cloud broker`. Should such an
engine reach the broker anyway, it is not started and the job fails with `engine_cloud_broker`;
host-network workloads are refused at launch as well. The broker node itself can't run RDMA:
`rdma.enabled` on it is refused, as is a head engine that pins (`worker.peer`) a worker engine
the broker can't isolate to the broker.

A broker with `local_workloads: false` runs no local work at all and needs neither the VM service
nor the metadata block: see "Broker-only node" in the [top-level README](../README.md#broker-only-node).

### Stateless cloud brokers

With `stateless: true` (it needs `local_workloads: false` and a PostgreSQL `db`) a broker keeps
nothing on its own disk:

- **One leader.** Any number of brokers may share the database; one leads and the others wait.
  A broker that loses the leadership cancels its work at once, fails its health check and exits
  with an error; the database refuses whatever it still tries to write. Run it under something
  that starts it again.
- **Submissions.** What is about to be submitted is stored before the provider is asked. After
  an uncertain answer, a restart or a change of leader the broker looks for the task (for the
  pool's `adopt_wait_seconds`) and takes it over; only if there is none does it submit again,
  under the same name.
- **Logs.** A step's log goes to the database as it is read, and from there to immutable objects
  each time `cloud_logs.segment_kib` (default 1024) has come together and when the step ends. An
  object is read back and compared before the database lets go of its part. All logs together
  hold at most `cloud_logs.max_backlog_mib` (default 256) in the database: at the bound the
  broker reads no more from the provider until some have moved. Nothing is cut off. Reads and
  `follow` see one log, wherever its parts are.
- **Source.** The commit is fetched in memory (`https` and `ssh` URLs, at most 256 MiB, one at a
  time; allow about three times that in memory) and goes straight to object storage. It is
  deleted when the job ends. Symbolic links and submodules are left out. Git's own configuration
  (credential helpers, `insteadOf`, client certificates) is not used.
- **Outputs and spans.** Each output is an object of its own. A step leaves spans as
  `$NEXUS_ARTIFACTS/<step>/spans/<name>.json`, with the step's name in the profile; they are read
  when the job's outputs are collected.
- **Not available:** bundles, local images, and everything that runs on the node itself.

The objects are under the pool's `staging.prefix`, in `<cluster id>/results/<job id>/`; the
cluster ID is made once and kept in the database. Exempt `results/` from any expiry rule of the
bucket. After a pool is removed or its bucket or prefix is changed, the results of its earlier
jobs can no longer be read.

### Cloud profiles and `retries`

A profile with `runtime: cloud:<pool>` runs its steps as one task in the pool's provider
(`docs/byoc-cloud-runtime-design.md`). Its `retries` say how many more attempts a build gets
when an attempt ends with a cloud code that a fresh attempt can fix:

- `cloud_interrupted`: the provider reclaimed the task (a Spot reclaim, say);
- `cloud_capacity`: the task was queued past the pool's `max_queue_minutes`, or started after its
  start deadline;
- `cloud_staging`: an upload or download of the staged source or outputs failed;
- `cloud_lost`: the task vanished at the provider, or was not found after a restart.

```yaml
builds:
  profiles:
    cloud-hello:
      runtime: cloud:burst
      image: "<registry>/<namespace>/toolchain@sha256:<digest>"
      repos: {hello: "https://git.example.org/team/hello.git"}
      refs: ['^main$']
      steps:
        - {name: hello, argv: [sh, -c, "echo hello > {artifacts}/hello.txt"]}
      artifacts: ["hello.txt"]
      memory_gib: 2
      timeout_min: 10
      retries: 2        # up to 3 attempts in all
```

On a node without a cluster head, the attempt's task is terminated and its staged objects are
deleted; after a 30 s backoff the steps after the fetch run
again as a new task named `<first task>-a<n>`, so under a new staging prefix, and the old task can
never be adopted. A `cloud_staging` failure while the outputs were downloaded does not rerun the
task: the outputs stay staged and only the download is tried again. The job keeps the attempts it
retried (`run.build.cloud_attempts`, each with its task and code), and `nexus status` shows them
(`Cloud attempts: 3 (earlier: 1 cloud_interrupted, 2 cloud_capacity), task ...`). When no
retries are left, the job fails with the last attempt's code.

A build job's status keeps the runtime it started with in `run.build.runtime`. A cloud job's status
also has `run.build.remote`, the Proto `JobRemoteStatus` object: `pool`, `provider` and `task_name`
of the task it submitted (the current attempt's), in the Proto wire form, so an empty field is left
out and the `int64` fields are JSON strings.

A job a cluster head placed is never retried by its member: the member reports the code, and the
head places the build again as a new member job (with a new task name), counted against the same
`retries`. So a build is retried in one place only.

Never retried: a cancelled job (a cancel during the backoff ends it cancelled, with no new task),
a step that exits non-zero, `claim_exceeded`, a timeout, `cloud_image_pull`, `cloud_secret`,
`cloud_limits`, `cloud_credentials` and `cloud_credentials_ttl`: those would fail the same way
again.

### Artifacts

A build's artifacts are in `artifacts/` of its results directory, on the machine that built
it, each with its size and sha256 in the job's record (`run.build.artifacts`). They are
kept for `builds.retention_days` (7) after the job ended, and while all of them together stay
under `builds.max_artifacts_gib` (50): past it the oldest jobs' go first. The retention looks
every ten minutes and after each build; the record stays, with `artifacts_removed: true`.

They are listed and downloaded over the API **only with `builds.serve_artifacts: true`**
(off by default): they are files built from a repository's code, and the API has no login, so
anyone who can reach the daemon can read them while it is on. The switch is apart from
`outputs.serve`, which also exposes every log and result file; the build's logs stay under
`outputs.serve`. ntfy never carries an artifact's name or content.

- `nexus artifacts JOB` lists them (name, bytes, sha256); `-o DIR` downloads them into
  DIR under their names (`--name NAME` for one), each through a temporary file that takes its
  name only when its size and sha256 match.
- `GET /v1/jobs/ID/artifacts` lists them; `GET /v1/jobs/ID/artifacts/content?name=NAME` sends
  one as `application/octet-stream`, as an attachment, never sniffed, with its sha256 in
  `X-Artifact-SHA256`. Only a name the job recorded is served, from the job's own directory,
  with the confinement of the output reads (no link on the path, nothing outside the
  directory), and only while the file still has its recorded size. With the switch off both
  answer 403; for a job that is not a build, 409. Each read is a line of the daemon's log
  (`output read`, kind `artifacts` or `artifact`, with the bytes).
- MCP `job_artifacts` lists them (MCP never returns binary).
- `nexus status JOB` adds a Build line (profile, repository, ref, claim, commit, workspace,
  artifacts) and, for any job that waits for memory or the builds, a Hold line; `nexus
  status` adds a Builds line and a Memory line. `nexus build` writes and queues a build
  job; MCP `build_submit` does the same.

### Output sinks

A build job may name an `output_sink` (see `nexus-jobs.md`): after its last step succeeds, the
daemon uploads the declared outputs there before the job ends `done`. The `web-bundle` sink
uploads to the Combine API root at `builds.combine_bundle_url`:

```yaml
builds:
  combine_bundle_url: https://combine.example.org/api/v1
  combine_bundle_tls:                    # optional: the uploader's own client certificate
    cert_file: /etc/nexus/bundle-uploader.crt
    key_file: /etc/nexus/bundle-uploader.key
    ca_file: /etc/nexus/combine-ca.crt   # optional
```

Without `combine_bundle_tls` the uploader presents the daemon's own mTLS certificate
(`auth.mtls`) when mTLS is on. With it, the uploader presents that certificate instead, so the
upload identity is apart from the daemon's server identity and can be granted only the upload
right. `ca_file` verifies Combine's server certificate; it defaults to `auth.mtls.ca_file` when
mTLS is on, else the system roots. `nexus config check` refuses a block whose certificate and
key are not given together, are missing, or do not load as a pair, or whose `ca_file` holds no
certificate. The pair is read again on the next connection after either file changes, so a
renewed certificate needs no restart; a pair that fails to load keeps the last good one in use.
The daemon logs the certificate's subject once at start.

### On the page

With builds, the queue page has a Builds figure (running of the slots, pending, and why the
lane holds its builds: "builds held: quiet job X"), a Build lane panel with each running
build's bar, and the pending builds after the main lane with their hold text. With a memory
block it has a Memory claimed figure: the main lane's claim, the builds', the kept workspaces,
what is free and what is reserved; the Machines overview shows the same for each machine. A
build's view has a Build panel: profile, repository, ref, the commit it built, parameters, the
workspace (new, or kept from an earlier build), and its artifacts with size and sha256, each
a download link while `builds.serve_artifacts` is on. A pending job that waits for memory or a
quiet job says so in its row and its view. The Usage tab has a Build lane panel by day.

### Quiet jobs

A job with `"quiet": true` (the default for the lanes in `builds.quiet_lanes`; a job may say
`"quiet": false`) is one that builds beside it would disturb: a benchmark, whose numbers
builds would skew through the processors, the memory bandwidth and the heat. A build job
cannot be quiet.

- A quiet job that is next in its lane **waits for the running builds to end**: it says
  `waiting for quiet: 2 builds running` (`hold` on the job, the order and the job list), and
  the main lane waits with it (the jobs behind it do not pass it).
- **No build starts** while a quiet job waits for them, is next in the free main lane, or runs:
  the queue says `builds_held: quiet job ID`, and each pending build says why it waits.
- When the quiet job ends, the builds go on. Builds are otherwise always at low priority (their
  CPU and IO weights), so a job that is not quiet still gets the machine first.

### Memory claims

```yaml
memory:
  capacity_gib: 120    # what jobs may claim on this machine
  reserved_gib: 8      # used by services nexus does not schedule (a compile server, say)
  baseline_gib: 40     # what the baseline model server holds while it runs
  pools: {models: 96, builds: 48}   # optional
```

With a memory block, jobs claim memory and start only while what they claim fits. The usable
memory is `capacity_gib` less `reserved_gib`, which is for services nexus does not schedule
(a distributed compile server that runs other machines' compiles here, say).

- **What claims.** The main lane claims what its job's server holds: an engine job its
  `memory_gib`, any other job (and the baseline server while the lane has no job) `baseline_gib`,
  a job with `"server": "stopped"` nothing. A paused job that holds the server keeps its claim.
  Each running build claims its profile's `memory_gib`. Background jobs claim nothing. Kept
  workspaces hold what their files use on the RAM disk.
- **Admission.** A build starts when its claim fits in what is free (and, with `pools.builds`,
  in that pool beside the other builds and the kept workspaces); a main job when its claim fits
  beside the builds (and in `pools.models`). Before a job waits, kept workspaces are removed,
  oldest first (never the one the build would reuse). A job that does not fit waits and says
  why, with the numbers: `waiting for memory: claims 40 GiB, 8.0 GiB free (main 16, builds 40,
  kept workspaces 0.0, reserved 8)`. The build lane then says `builds_held: memory`.
- **Who goes first.** A main job that waits for memory holds new builds back
  (`builds_held: main job ID waits for memory`), and so does the next job of a free main lane
  that would no longer fit beside one more build: models are not starved by a stream of builds.
  A waiting main job keeps the main lane: the jobs behind it wait too. Without pools there is one
  shared capacity, first come first served; pools keep a part for each side. A claim larger than
  the usable memory (or its pool) is refused at submit for a build. A main job whose claim can
  never fit (an engine's `memory_gib` over the usable memory or `pools.models`) does not wait
  for memory: it runs as it would without claims, and the answer to its submit and validate
  (`warnings`, printed by `nexus add`, `add --dry-run` and `validate`) says so: `claim 80 GiB exceeds
  the usable 64 GiB (memory.capacity_gib less reserved_gib): not enforced for this job, which
  runs as without claims`. `nexus config check` warns the same way when `baseline_gib` is
  over `pools.models` (every job on the baseline server would run as without claims).
- **Enforcement.** A claim is a promise: a build is held to it by its memory limit (see "What
  the runner does with a build"), and the memory guard (`min_mem_available_gib`) stays the floor
  under every job, as before.
- **Seeing it.** `GET /v1/queue` (`queue_status`) carries `memory`: `capacity_gib`,
  `reserved_gib`, `usable_gib`, `main` (the job holding the main lane's claim, or `baseline`),
  `main_gib`, `builds`, `builds_gib`, `kept_gib`, `workspaces`, `free_gib` and the pools; and
  `builds` (running), `builds_pending`, `build_slots`, `builds_waiting` and `builds_held`.

Without a memory block nothing is claimed and nothing waits for memory, as before.

### Placing a job

With several machines in `machines.yaml` (see "Several machines"), the client can choose the
machine for a job by the room its memory claim has there:

```
nexus build app main --repo demo --place            # any machine of machines.yaml
nexus -l role=builder build app main --repo demo --place   # only the machines -l matches
nexus add job.json --place
placed on store: 40 GiB free in builds (claims 24), 1 of 2 build slots in use, 0 pending in the build lane
queued build app-main-3 (priority 0)
```

- The client asks every candidate, at once, `POST /v1/claims` with the job document: the machine
  checks the job as a submit would (a machine that would refuse it, say without the build
  profile, is left out and named) and answers what the job would claim there (a build its
  profile's `memory_gib`, a main-lane job its engine's or state's `memory_gib`, else
  `baseline_gib`; a background job nothing) and the room it has in each pool. A machine that does
  not answer within the client's read timeout is left out and named.
- **The choice.** A machine where the job fits now comes first: its claim within the room of its
  pool (`builds` for a build, `models` for a main-lane job; kept workspaces count as free, since
  they are removed for a claim), and for a build a free slot and no quiet job holding builds,
  on a queue that is neither paused nor halted. Among those the most room wins, then the fewest
  pending jobs in the job's lane, then the order of `machines.yaml`. A machine without a memory
  block has no known room: it comes after those where the job fits. A background job goes by
  the pending jobs of its lane alone.
- **When nothing fits now**, the job goes to the machine with the most room anyway and waits
  there; the client says so (`nothing has room for it now; placed on ...; it waits there`).
- Two clients that place at the same moment may pick the same machine: the second job then
  waits there, as any job does. Nothing is reserved between the question and the submit.
- `--place` does not go with `--machine` or `--url`. MCP: `build_submit` and `job_submit` take
  `place: true` (with `selector` to limit the candidates); the answer starts with the same line.
- `GET /v1/claims` is the room without a job: `memory` (the queue's memory block), `models` and
  `builds` (`limit_gib`, `claimed_gib`, `free_gib`: the room for one more job), `evictable_gib`,
  `builds_running`, `build_slots`, `builds_held`, `quiet_hold`, `pending` by lane, `paused` and
  `halted`. The models room is the usable memory less the builds' claims, within `pools.models`,
  less what the job holding the main lane claims (a new job waits for it); the builds room is
  what is free with the kept workspaces removed, within `pools.builds`.

### Cluster: a head and members

`--place` chooses once, at submit, and a job that does not fit anywhere waits on the machine it
was sent to. A cluster binds late instead: one daemon, the **head**, keeps the jobs in a cluster
queue of its own and gives each to a **member** only when the member can start it at once. A
job never waits in a member's queue.

```yaml
# on the head
peers:
  list:
    - {name: build-a, url: "http://build-a:8377"}
    - {name: build-b, url: "http://build-b:8377", worker_port: 50052}   # its worker's port, for a cluster job
cluster:
  role: head
  members: [build-a, build-b]   # names of peers.list
  poll_s: 5                     # how often it looks (and on each submit)
  place_builds: true            # every build goes to the cluster queue, not only those with place
  aged_min: 10                  # a job waiting this long may queue behind a member's jobs (0: never)
  drain_max_min: 120            # a cluster job's drain fails with drain_timeout past this
  preempt_builds: false         # true: a cluster job pauses running builds of preemptible profiles

# on each member
peers:
  accept_workers_from: [10.0.0.5]   # the head's address: only it may place jobs here
cluster:
  role: member
```

Without a `cluster` block nothing changes. A machine may be the head and one of its own
members: list it in its own `peers.list` and `cluster.members`, and its own address in
`accept_workers_from`. It then places on itself through the same admission as on any member.

- **Submitting.** A job with `place: {}`, or `place: {"selector": "role=builder"}` to limit the
  members, goes to the head's cluster queue. With `place_builds`, every build goes there. The
  head checks only what it needs itself (`id` of at most 44 characters, `owner`, `priority`,
  `notes`, `notify`); the members check the rest. A submit is refused when every member that
  answers refuses the job (their reasons are listed) or when the selector matches no member.
  When no member answers, the job is taken and waits. Later, once every member that answers
  refuses it (say its build profile was removed), it fails with `invalid_job` and the members'
  reasons instead of waiting for ever. Until then, a member's refusal is part of its hold text.
  `start_after`, `start_when` and `lease` are refused on a job to place, because a member would
  read them against its own queue.
- **Placing.** Each look, the head asks every member at once `POST /v1/claims` for the job and
  ranks the answers as `--place` does, but strictly. A member fits only if it would start the job
  now: no job pending in that lane, and for a main-lane job a free main lane. Among those that
  fit, a member that keeps a workspace of the build comes first, then the most room. The head
  then asks the best member to admit the job: `POST /v1/cluster/placements` answers 201, or 409
  with a reason if the member took something else meanwhile, and the head tries the next. When
  no member takes the job, it stays on the head as `waiting for a member: build-a (...);
  build-b (...)`.
- **No starvation.** A member whose lane always has jobs waiting, for example from direct
  submissions, would never fit strictly. A job that has waited `aged_min` minutes (from its
  submit, or from when it was put back to be placed again) is therefore offered where its claim
  fits now even with jobs pending in that lane or a busy main lane. The member admits it as
  aged, and it then waits in the member's own order (priority, then age). Room still decides:
  an aged job never goes where its claim does not fit.
- **On a member**, the admission checks the job as a submit would and checks its room under the
  same lock the member's scheduler uses. It then queues an ordinary job, `HEADJOB.pN`, with
  `placed_by: {head, job}`, and holds the job's claim and slot until a lane starts it. The job
  gets the same ntfy notices, ledger and artifacts as any other. Its page says "Placed by
  head/JOB".
- **Following.** On every look, the head reads each placed job's state on its member and shows
  it (member, member job, state, step), and passes a cancel on. It ends its own job when the
  member's job ends, and posts a notice on its own topic with numbers and ids only. On the head,
  the reads of a placed job's outputs (`/v1/jobs/ID/artifacts`, step logs, files, the engine's
  log) go through the read-only peer proxy to the member job, so the member's switches
  (`outputs.serve`, `builds.serve_artifacts`) decide.
- **A lost answer.** An admission whose answer is lost to a network error or a timeout, not a
  409, may still have queued the job. Before offering the job to any other member, the head asks
  that member (`GET /v1/cluster/placed`) whether it holds a job for it. If it does, the head
  adopts that job. If it does not, the head offers the job to the next member. If the member
  does not answer, the job waits and says so. After three unanswered asks, the head gives the
  admission up and places the job elsewhere under a new member job id. It then cancels the
  given-up admission on its member once that member answers, or adopts it if the job is still
  waiting by then. A member also never makes a second copy: an admission for a head job it
  already holds a live job for is answered with that job, whatever member job id it was asked
  for.
- **Failures.** If the head is down, placed jobs keep running and unplaced ones wait. When the
  head starts, it lists on each member the jobs it placed there (`GET /v1/cluster/placed`) and
  adopts any placement it did not record. A member that misses three looks shows `unknown`; when
  it answers again, its state is adopted. A member that answers but no longer has the job ends
  it with `member_lost`. A build that ended for its machine's sake is placed again, on another
  member when one can take it, up to its profile's `retries` (default 1). Those codes are
  `crash_not_resumable`, `too_many_resumes`, `lease_expired`, `workspace_not_ram`,
  `workspace_no_room`, `disk_low`, `disk_unavailable`, `build_profile_gone` and `member_lost`, and
  for a cloud build `cloud_interrupted`, `cloud_capacity`, `cloud_staging` and `cloud_lost`. A
  build that failed for its own sake, such as a failed step or fetch, is not placed again, and
  neither is a model job.
- **Client.** In `machines.yaml`, `head: true` on one machine sends `nexus add` and
  `nexus build` to it when there is no `--url`, `--machine` or `NEXUS_SCHEDULER__URL`. The MCP
  bridge does the same for `job_submit` and `build_submit` without `machine` or `selector`.
  `nexus list --cluster` (MCP `job_list` with `lane: "cluster"`) shows the head's jobs:
  unplaced ones with why they wait, placed ones with their member and their state there.
  `nexus status JOB` adds a `Cluster:` line. The head's queue page has a Cluster panel with
  the jobs and each member's room.

#### A cluster job: every member at once

A job submitted to a head with `place: {"cluster": true}` needs every machine at once, for
example a model spread over all members. It is a main-lane job of the head; it cannot be a
build, go to another lane, or be paused, and it is quiet by nature. A machine that is not a head
refuses it.

```
head                                              each member (but the head itself)
  cluster job pending: placement stops            hold X.h pending in its main lane
    jobs to place say "draining for cluster job X"   its own jobs wait: "held for cluster job HEAD/X"
  asks every member for a hold  -- lease ----->    finishes what runs (main job, builds, background)
  waits, up to cluster.drain_max_min               then takes the hold: worker up, or model server stopped
  every member holds: the job runs  <-- granted --
    its engine gets every member's worker
  job ends: releases every hold  -- DELETE ---->   baseline back, its own jobs go on
  placement resumes
```

- **The drain.** While a cluster job waits or runs, the head places nothing; its jobs to place
  say "draining for cluster job X", then "held for cluster job X". It asks every member for a
  hold, a lease `X.h` whose lease block has `hold: true` (the head does not hold itself when it
  is also a member: the job runs in its own main lane). From the moment a member is asked, it
  starts nothing of its own: its main lane takes no other job, its build and background lanes
  start none, its pending jobs and direct submissions say "held for cluster job HEAD/X", its
  queue answer has `held_for` and its claims answer `held`, so no other head's placement lands
  there either. The hold is taken once nothing runs on the member any more; until then it says
  what it waits for ("draining: main job Y, build Z").
- **The holds.** A hold is a lease (see "A job on two machines"): the same time-to-live,
  heartbeats and `lease_expired`. When the cluster job's engine has a `worker`, each hold runs
  that worker engine on its member; otherwise the member's model server is stopped while it
  holds. When a hold takes a member, the member evicts every workspace no build uses: the kept
  ones and those of builds paused for the hold (a paused build starts again from its fetch when
  it goes on), since a RAM-disk workspace is the memory the cluster job needs. It logs it and the
  head shows it with the member's hold ("evicted 3 workspaces, 41 GiB, for cluster job
  HEAD/X"). Once every member holds, the job takes the head's main lane first. Its engine's
  worker flag gets every member's worker, comma-separated (for llama.cpp, `--rpc
  a:p1,b:p2`): each member's `link` address with its `peers.list` `worker_port`, else the
  engine's `worker.port`.
- **Ends.** When the job ends, the head releases every hold and placement resumes. A drain that
  lasts past `cluster.drain_max_min` (default 120 minutes, also when 0; at most 10080) fails the job with
  `drain_timeout`, listing the members still draining and what they run, and releases every
  hold, granted or not. A member lost while the job runs fails it as a lost peripheral fails a
  two-machine job (`worker_unavailable`, `worker_exited`, `worker_failed`), and the other holds
  are released. A member that refuses its hold (for example one without a cluster block) fails
  the job with `worker_refused`.
- **Preemption.** Off by default: the drain waits for running builds. With
  `cluster.preempt_builds: true` on the head, a member pauses the running builds whose profile
  has `preemptible: true` (`builds.profiles.NAME.preemptible`, default false) when the hold
  arrives (one caught between two steps is paused at the member's next look, once its next step runs), so their slot and claim
  are free at once, and resumes them on the same member when the hold is over; their workspace
  is evicted with the others when the hold takes the member, so they go on from their fetch. Other builds, and model jobs, are always
  waited for.
- **Seeing it.** On the head, the Cluster panel shows the cluster job and each member's hold
  (holding, or draining with what it still runs); `nexus status` adds a `Cluster job X:`
  line, `nexus list --cluster` begins with it, and the job's page has a Cluster job panel.
  On a member, the queue page shows "held for cluster job HEAD/X" and `nexus status` a
  `Held:` line.

#### Cluster links: some members, by bandwidth

A cluster of a few machines is often joined by point-to-point links (USB4 or Thunderbolt cables
carrying RDMA and IP, say): a pair of machines may have no link, one, or several, each with its
own speed. The head can be told the graph, and a cluster job can ask for fewer machines than the
cluster has; the head then holds the members best linked to it, and only those.

```yaml
# on the head (machine.name: head); two machines back to back on two links, a third linked to each
cluster:
  role: head
  members: [node-b, node-c]
  links:
    - machines: [head, node-b]
      links:
        - {name: rear, addresses: [192.0.2.1, 192.0.2.2], rdma_gbps: 42, ip_gbps: 30, measured_at: 2026-12-05}
        - {name: front, addresses: [192.0.2.5, 192.0.2.6], rails: 2, rdma_gbps: 37.3}
    - machines: [head, node-c]
      links:
        - {addresses: [198.51.100.1, 198.51.100.2], ip_gbps: 9.4}
    - machines: [node-b, node-c]
      links:
        - {addresses: [203.0.113.1, 203.0.113.2]}
```

- **The graph.** Each entry of `cluster.links` names two machines, the head's own `machine.name`
  or members of `cluster.members`, and lists the links between them. A link gives the address of
  each machine on it, in the order of `machines` (a host or an address, no port), its `rails`
  (lanes of the link, 1 to 16, default 1, shown only: the numbers are taken as measured on the
  link as configured, never multiplied), and what was measured on it, each optional and one value
  per kind (give the low end of a measured range): `rdma_gbps`, `ip_gbps` (Gb/s, 0 or more) and
  `measured_at` (a date or an RFC 3339 time). `config check` refuses an unknown machine, a link
  between a machine and itself ("a link joins two different machines": a loopback on one machine
  is not part of the graph), a pair listed twice, an address with a port, a negative number, and
  the block on a member. Without `cluster.links` everything is as before.
- **A pair's rate.** A link counts its `rdma_gbps`, else its `ip_gbps`. A pair of machines carries
  the sum of its measured links, since an RDMA connection stripes over every link to the same host
  (two links of 43 and 37 Gb/s carry about 80 together, more than one link of 60). A pair with no
  measured link is known but unmeasured and ranks below every measured pair; a pair with some
  links unmeasured counts the measured ones and is marked "partly measured".
- **Asking for machines.** `place: {"cluster": true, "machines": N}` asks for N machines, the
  head included (from 2 to the head and its members; more is refused at submit). The head runs
  the main engine, as for every cluster job, and chooses N-1 members among those that answer and
  have a link to it (an engine such as llama.cpp RPC connects the head to each worker, so links
  between members do not count): the set whose slowest pair with the head (the bottleneck)
  carries the most, then the one with the highest total, then the earlier members of
  `cluster.members`. With no
  `cluster.links` every member counts as linked, unmeasured, so the first that answer are taken.
  Without `machines` the job takes every member, as before.
- **Only those are held.** The chosen members are drained and held as above; the others keep
  working, and the head goes on placing jobs on them (a job to place says which members are held
  for the cluster job). The choice is made when the drain begins and kept; the job's hold says
  why (`reason`: "member node-b: bottleneck 79.3 Gb/s rdma (2 links)"). While no such set answers (too few
  members answer, or have a link), the job waits in phase `waiting`, says why ("no 3 machines
  with links to head answer now ...: node-c does not answer"), drains nothing and gates nothing,
  and the head looks again at every pass.
- **Routing.** A worker is reached at one address: its member's address on the member's best
  single link to the head, ranked as above link by link (with its `worker_port`), whether the job asked for machines or not; a member with no link in
  the graph is reached at its `peers.list` `link`, as before. The hold records the address and the
  link ("link rear, 42 Gb/s rdma").
- **Seeing it.** The head's Cluster panel lists the graph (each pair with its total, its links,
  addresses, rails, Gb/s and when they were measured) and the cluster job's reason, or why it
  waits; `nexus status` adds a `Cluster links` section (a line per pair, its total first),
  `nexus list --cluster` and the job's lines carry the reason and each worker's link, and MCP
  `queue_status` has `cluster.links` (with each pair's `total`) and the hold's `reason` and
  `waiting`.
- **Live RDMA link health.** Every node with `rdma.enabled` probes its own RDMA ports every
  `rdma.link_health_interval_s` (default 15; `ibv_devinfo` only: no debugfs reads, no module
  changes), publishes them through gossip, and exchanges gossip with its `peers.list`. The head
  overlays these observations onto the configured graph without rewriting it: a link whose
  `rdma_node_guids` / `rdma_pci_addrs` port is missing or not `PORT_ACTIVE` on either end, or
  whose node's last report is older than four intervals (an undocked machine), counts as `down`,
  and becomes `healthy` again once both ends report it active. A link the configuration marks
  `down` stays down; a degraded one stays degraded. Each link shows `configured_health`,
  `health_source` (`config` or `live`) and `health_detail`; see them on `GET /v1/cluster/links`
  and in `cluster_links` / `rdma_observations` of `GET /v1/node/status`.
- **RDMA-coupled work.** A cluster job with `device_classes: ["rdma"]` is placed and routed on
  RDMA links only: a member reachable over LAN or TCP only is never chosen, and a worker is never
  reached at a non-RDMA address. An RDMA gang (`POST /v1/rdma/gangs`) whose ranks leave out
  `link_address` and `rdma_pci_addr` / `rdma_node_guid` gets them from the best healthy RDMA
  link (each rank's link to rank 0; rank 0's to rank 1); fields given explicitly are kept.

## GPU clocks

A job, or one of its steps, can pin the GPU's clocks for the run, so that two steps can be
compared at different clocks with everything else equal. It is off by default
(`gpu_clocks.driver: none`). To enable it, configure `gpu_clocks.driver: external` with a
vendor-neutral helper binary implementing Nexus's 4-verb GPU clock plugin protocol (for AMD
GPUs, install the separate `nexus-virt-amdgpu-clocks` package under `amdgpu-clocks/`).

```json
{
 "id": "mclk-ab",
 "owner": "kaz",
 "server": "baseline",
 "gpu_clocks": "auto",
 "steps": [
  {"tool": "bench", "args": ["exp1"], "gpu_clocks": {"mclk": 1000, "fclk": [1000, 1600]}},
  {"tool": "bench", "args": ["exp1"]}
 ]
}
```

(`bench` stands for any allowlisted tool; the MHz values are examples.) The first step runs with the
memory clock at 1000 MHz and the fabric clock free to use 1000 or 1600; the second runs at `auto`.

- **A value** is `"auto"` or an object with `performance_level` and any number of clocks, each named
  as the device names it (`sclk`, `mclk`, `fclk`, `socclk` on an AMD GPU) and given as one MHz value
  or a list. Any clock implies the device's pinning level (`manual` on an AMD GPU). A clock that is not
  named stays free to run at any of its levels. An empty object is refused.
- **What may be asked is what the device describes.** The clock names, their MHz levels and the
  performance levels come from the device, not from the daemon. A clock the device does not let
  nexus set (listed in `gpu_clocks.external.fixed_domains`) can be read but not pinned: a submit
  or validate that pins one is refused, naming them all (`sclk, mclk: not settable on this machine
  (settable: fclk, socclk)`), and no write ever names a fixed clock. A submit, validate or dry run refuses
  a clock the device does not have (`gfx: this device has no such clock (offered: sclk, mclk, fclk,
  socclk)`), an MHz it does not list (`mclk: 900 MHz is not a level of this device (offered: 400, 800,
  1000)`), a performance level it does not support, and clocks combined with another level. MHz run
  from 1 to 10000. One check serves REST, MCP and the command line.
- **Job and step.** A step's `gpu_clocks` replaces the job's entirely (it does not merge). A step
  without one runs with the job's. A job with none anywhere never touches the GPU.
- **`gpu_settle_s`** (job field, 0 to 60, default `gpu_clocks.settle_seconds`): the wait after the
  clocks read back as asked and before the step starts.
- A background job may not set clocks, and a daemon with the driver `none` refuses them.

### What the runner does with them (main lane only)

1. At daemon start, when no pin is marked as applied, it records the **baseline**: the performance
   level and the clock in use of each domain. (An AMD GPU does not show a written mask, so a
   `manual` baseline is recorded and restored as the active levels.)
2. For a step with clocks: after the server is healthy and before the step starts, it marks the pin
   as applied (persisted), applies the setting, waits the settle time, then reads it back, polling
   until the device shows it or `gpu_clocks.verify_seconds` is over. An `auto` step is judged like a
   restore: when the helper reports a failed write but the device shows the baseline or the automatic
   level, the step runs, with a warning. A mismatch or a failed write means the step does not run: its record has `error: gpu_clocks_mismatch` or
   `gpu_clocks_apply`, outcome `failed`. A write the driver refuses (the helper exits non-zero) is not
   retried; the log names the clock where the write stopped. The job goes on under the usual rules, and
   the baseline is put back as below. An apply failure never halts the queue.
3. While the step runs it reads the clocks once a second into `<step dir>/gpu_clocks.jsonl`
   (`{"t":12.003,"ts":"...","level":"manual","clocks":{"sclk":1500,"mclk":1000}}`).
4. After every outcome of the step (done, failed, cancelled, timeout, guard, pause) it restores
   the baseline and verifies it. The verification is the read-back, not the helper's exit status: a
   restore whose write the driver refused (the helper exits non-zero) still counts when the device
   shows the baseline, and logs a warning with the exit status. Only a restore the device does not show
   halts: it posts an urgent ntfy message (priority 5) and halts with `gpu_clocks_restore`;
   `nexus unhalt` after fixing it (its answer says the restore is retried first). A refused
   write is not retried.
5. After a daemon restart with a pin marked: if the pinned step still runs and is taken over, the
   clocks are kept and restored when it ends; otherwise they are restored at once.

The step record has `gpu_clocks: {"requested", "applied": {"level", "clocks": {domain: [MHz]}},
"summary": {"clocks": {domain: {"min","mean","max"}}}, "samples"}`. The queue state and `nexus
status` have `gpu_clocks`: `available`, `reason`, `domains`, `fixed` (the clocks nexus may not set;
absent when none), `level`, `clocks` (MHz per domain), `pinned`, `sampling`, `requested`; `status` prints one line for it on stderr. While no step is sampled (idle,
or a job that sets no clocks runs) `level` and `clocks` come from the driver's unprivileged read
(no helper, no sudo, no write), reused for 2 seconds, so frequent polls do not hit the device. When
that read fails, `reason` is `clocks_unreadable` and there is no level or clocks; the page then
says "clocks unreadable". Metrics:
`nexus_gpu_clocks_applied` (1 while a pin is applied) and `nexus_gpu_clock_mhz{domain}` (while a
step is sampled; the label is the device's own clock name). The page has a "GPU clocks" row with a
"pinned" badge, and the job page lists what each step asked for and the least, mean and greatest
clock per domain.

### Configuration

```yaml
gpu_clocks:
  driver: none                  # none (default) | external
  settle_seconds: 2             # 0 to 60: the wait after the clocks are set, before the first read-back
  verify_seconds: 10            # 1 to 120: how long the read-back polls (every 0.5 s) for the clocks to show
  external:
    helper: /usr/lib/nexus/nexus-amdgpu-clocks
    device: ""                  # opaque device id passed to the helper as --device
    sudo: sudo                  # "sudo", path to sudo binary, or "none" to invoke helper directly
    fixed_domains: []           # clocks the driver refuses to set, e.g. [sclk, mclk]: read only, never pinned
```

`verify_seconds` bounds the read-back. Clocks do not jump: some GPUs step clocks incrementally, so
a single read right after the settle wait can show an intermediate value. After the settle wait the
daemon reads the device every 0.5 s until it shows what was asked or `verify_seconds` have passed; a
`gpu_clocks_mismatch` names the last reading. The restore's read-back and the read-back of an `auto`
step poll the same way. A cancelled job stops the polling at once.

`fixed_domains` names the clocks this machine's driver will not set (each name is a short lower-case
clock name the device lists). With `[sclk, mclk]` a job may pin `fclk` and `socclk`; a pin of `sclk`
or `mclk` is refused at submit, and applies and read-backs pass `--fixed sclk,mclk` so the helper
skips them on apply and restore.

`external` needs `machine.kind` `local` or `ssh`: the adapter runs on the machine's own command
channel (the local shell, or ssh to the machine the jobs run on), so the GPU it sets is the one
the steps use. (`driver: fake` exists for the tests: a directory `gpu/` under `machine.fake_root`,
with `machine.kind: fake`.)

### Ports, adapters, and external helper protocol

The domain has a vendor-neutral port (`internal/domain/gpu.go`, the architecture is described in
[docs/go-service-patterns.md](docs/go-service-patterns.md)):

```go
type GPUClockReader interface {
    Describe(ctx context.Context) (GPUDevice, error)   // clocks, their MHz levels, performance levels
    Read(ctx context.Context) (GPUClockState, error)   // the level and the MHz in use now
}
type GPUClockControl interface {
    Apply(ctx context.Context, set GPUClockSetting) error
    Restore(ctx context.Context, baseline GPUClockState) error
}
```

Errors are the sentinels `ErrGPUUnavailable`, `ErrGPUClockMismatch` and `ErrGPUApply`. The service and the
validation use only this port. Adapters live in `internal/infra/gpu/`: `external/` (delegates to any
external helper plugin), `fake/` (tests) and `none/` (the feature off). The driver is chosen in one
place, `cmd/daemon`.

An external helper plugin implements four verbs:

```
<helper> describe [--device <id>] [--fixed <d1,d2>]
<helper> read [--device <id>] [--fixed <d1,d2>]
<helper> apply [--device <id>] [--fixed <d1,d2>] [--level <lvl>] [--clock <dom>=<m1,m2> ...]
<helper> restore [--device <id>] [--fixed <d1,d2>] --level <lvl> [--clock <dom>=<mhz> ...]
```

`describe` and `read` run without `sudo` and emit JSON (`GPUDevice` and `GPUClockState`, or
`{"unavailable":"<reason>"}`). `apply` and `restore` run via `<sudo> -n <helper> ...` unless
`gpu_clocks.external.sudo` is `"none"`. For AMD GPU clock support using this interface, see
`amdgpu-clocks/README.md` and the separate `nexus-virt-amdgpu-clocks` AUR package.

## Commands

```
nexus add JOB.json           check the job and queue it (- reads standard input)
nexus add --dry-run JOB.json check, render, and say where the job would land; stores nothing
nexus validate JOB.json      check only
nexus render JOB.json        print the variant unit and its diff; changes nothing
nexus list [--state S] [--owner O] [--json]
nexus order                  pending jobs in run order; R marks a server restart
nexus notify test            post a test notification now and say what happened
nexus state list             the states, which is the default and which is installed
nexus state show NAME        a state's edits, the diff against the baseline, the unit's sha256
nexus state set NAME FILE    create or replace a state from a JSON or YAML file
nexus state remove NAME
nexus state apply NAME [--when-idle]   switch the model server now (--baseline: the baseline unit)
nexus state default NAME     where the machine returns when the queue's work ends (--none: no default)
nexus state import FILE [--replace]    bring a seed file's states into the database
nexus state log              what was switched, when, from what to what, by whom
nexus engine-state list|show|set|verify|resolve|remove   named engine settings for jobs (see "Engine states")
nexus resources [--json]    the resources tools require: state, last check, wake and keepalive, the jobs that wait (see "Resources")
nexus disk [--rescan] [--json]   the volumes and the models on disk (see "Disk")
nexus usage [--from D] [--to D] [--ledger-machine M] [--json|--csv]   machine hours per day and lane, by owner and by job kind (see "Usage: machine hours")
nexus usage intervals [--csv|--json]   the raw ledger, one row per interval
nexus usage backfill         rebuild the ledger's history from the job records (approximate)
nexus reserve --owner O --minutes N [--grace M] [--hold-background] [--note TEXT]   keep the main lane for one owner
nexus reserve [--cancel]     show the reservation; --cancel ends it
nexus pause-job ID [--now] [--yield]   pause the running job; it keeps its results (--yield on a paused job releases its held server)
nexus resume-job ID          resume a paused job (or take back a pause that has not happened yet)
nexus version                this program's build
nexus daemon stop [--with-job]   stop the daemon; a running step is left for the next one unless --with-job
nexus daemon restart [--with-job]   re-execute the daemon in place (not an upgrade: after installing a new version run systemctl --user restart nexus)
nexus daemon reload          re-read the config file and apply engines, tools and peers.accept_workers_from live
nexus status [ID]            the queue's state, or one job with step results and spans
nexus logs JOB [STEP] [--tail N] [--follow] [--raw]   print a step's log (needs outputs.serve)
nexus files JOB [PATH] [--tail N] [--offset N] [--bytes N] [--raw] [--decompress] [-o FILE]   list a results directory, or print a file (needs outputs.serve)
nexus build PROFILE REF (--repo NAME | --url URL) [--param K=V]... [--priority N] [--timeout MIN] [--id ID] [--after IDS]   queue a build job
nexus artifacts JOB [-o DIR [--name NAME]] [--json]   list a build job's artifacts, or download them checked against their sha256 (needs builds.serve_artifacts)
nexus engine-logs JOB [--tail N]   the engine's journal while its engine runs for the job (needs outputs.serve)
nexus cancel ID              pending: removed. running: step stopped, baseline restored
nexus reprioritize ID N      change a pending job's priority
nexus move ID top|bottom     move a pending job within its priority level
nexus move ID before|after OTHER
nexus requeue ID             queue a failed or cancelled job again (a new job, ID.r2)
nexus wait [--since N] [--seconds S]   return when the queue changes
nexus pause | resume         the runner finishes the current job, restores, waits (both lanes: see "The background lane")
nexus unhalt                 clear the halt flag after a fatal error has been looked at; prints what the runner does first
nexus format                 the job format, allowlisted tools and limits
nexus format --tools         what each tool accepts: subcommands, values of restricted flags
nexus config init | check | path   write the starter file; check the scheduler: section; print the file's path
nexus daemon [--scheduler-listen ADDR]   run the queue (and the VM service, unless vm-enabled is false)
nexus machines [--json] [-l SELECTOR]   the machines of machines.yaml with their labels and health
nexus mcp                    the MCP bridge (stdio)
```

`--url URL` names the daemon; `--machine NAME` names one of the machines of `machines.yaml`, and
`--machine all` is for list, status, usage and resources (see "Several machines"); `--selector
SELECTOR` (`-l`) picks machines by their labels instead (see "Several machines"); with none of them,
the default is `NEXUS_SCHEDULER__URL`, then the file's default machine, then `scheduler.url`
from the configuration. `--config FILE` names another configuration file (for the daemon, the
file of both halves).

These are top-level commands of the one `nexus`, beside the VM service's `export` and `import`
(VM backups; the scheduler's states are imported with `nexus state import`). `-l` is
`--selector` on the scheduler's commands; the VM service's log level is `--log-level`, with no
short form.

A move stays within a priority level and is stored, so it survives a restart of the daemon.
A requeue never changes the old job: the new job has the same document and priority, and
records `retry_of` (the first job) and `attempt` (2, 3, ...).

## Web page

`nexus daemon` serves a page at `/ui/` (and `/` leads there): on the test machine,
`http://<test-machine>:8377`. It shows the queue's state with a pause switch, what is
installed on the model server, the running job with its step, elapsed time and memory guard
reading, the pending jobs in run order (the section's summary says how many Gufo restarts are
ahead, and a job on the same configuration as the one before it says "same as above"), and
the last 10 finished jobs ("Show more" loads further ones; the browser remembers the choice). From it you can cancel, change a priority, move a job within its
priority level (from the menu at the end of its row, or by dragging its row onto another
row of the same priority), requeue, pause, resume and clear a halt. A job's own page opens on its
changes to the baseline unit (added and removed lines marked), with the rendered unit and the
document in the next tabs, each with a Copy button; below are step results, the server log
counts and the results as a table. "Submit a job" takes a pasted document and can validate
it, dry-run it or submit it. The page follows the queue through the change endpoint, so it
updates by itself.

A background job (see "The background lane") has a row of its own in the page's "Background lane"
panel, with its own progress bar, and the queue's summary says how many background slots are
running and how many background jobs wait. Background jobs that wait for a slot are in the pending
list, after the main lane's, with a "background" marker and no moves: they run in their own order
and are only cancelled from the page. A step that stalls (see "Stalled steps") shows its badge on
the bar where the step runs. The row's bar always carries the step's elapsed time; when the tool
reports no usable progress (no file, or one that breaks the rules in "Progress") it says "no
progress reported" beside the time, and a report in `bytes` or `MiB` is shown as a size.
`step_since` in a background run of the queue state is when its current step began.

**First paint.** The page shows the queue state as soon as `GET /v1/queue` answers. The pending
order and the history load beside it and fill in when they arrive; their panels say "Loading"
until then. The page's files and the API's larger JSON answers are sent gzipped to a client that
accepts it (the long poll and `/mcp` are not), so a first visit over a slow link waits for about
a quarter of the bytes.

**The Gufo figure** shows the summary (image, the job it is a variant for) and a disclosure,
"N changes", that opens the list of flags, volumes and settings.

The page has no login, like the API. It shows numbers, booleans and short ids only, never free
text from the tools' output, unless the daemon has `outputs.serve` on: then the job view has an Output panel (a step's
log with follow, the results directory as a file browser, and the engine's log while it runs), and the footer says that
output can be read by anything that can reach the address (see "Reading job outputs").

It is built with SolidJS and the Voidable components (`@voidable/ui`, `@voidable/theme`,
`@voidable/ui-solid`); colours, sizes and light or dark come from Voidable's tokens. The
first visit follows the system's light or dark setting; the button in the top bar changes it
and the choice is remembered. `web/src/app.css` holds the layout and a small theme layer built
from those tokens: one colour per state (running, done, failed, cancelled, variant), used the
same way everywhere. The Inter and JetBrains Mono fonts Voidable names are served by the
daemon itself (`@fontsource-variable`, OFL-1.1), so the page needs nothing from the internet.
Below 760 px the job tables turn into one card per job.

### Machines

A daemon that lists peers (the `peers` block of its configuration) shows them on its page: one
page with a machine selector in the top bar and a Machines screen, never a page for each host.

```yaml
peers:
  allow_write: false          # the page's proxy is read-only unless this is true
  list:
    - {name: periph, url: "http://periph:8377"}
```

`url` takes a host name or an address.

- **Machines** shows a card for this machine and each peer: its labels (a peer's own, over the
  ones its `peers.list` entry gives, so a peer that is down still shows what it is), what is
  running, how many jobs wait, a reservation, the version, and a red card for a peer that does not answer. "Show this machine"
  switches the page to it.
- **The selector** switches the whole page to a peer: its queue, its job pages, its disk, usage and
  states, with the peer's own machine name as the title and a note that says whose queue it is.
  The choice is the address's `?machine=NAME`, so it can be bookmarked and sent; switching loads the
  page again, so nothing of one machine stays on screen for another.
- **How the page reaches a peer.** Through this daemon, not directly: the daemon forwards
  `/v1/peers/NAME/v1/...` to the peer's own `/v1/...`. The browser talks to one address, so the
  peer needs no CORS headers (which would let any web page drive a daemon that has no login), and
  a peer's address stays in the configuration. The proxy only forwards to a configured peer's
  address, never to one taken from a request; only `/v1/` paths, never `/v1/daemon/` or
  `/v1/peers`; never a request that was forwarded already (a header marks it, so two daemons that
  list each other cannot loop); and, unless `peers.allow_write` is true, only GET and HEAD, so a
  page that reads a peer cannot cancel, submit or reserve there (the refusal says so).
  `GET /v1/peers` lists the peers with their health and `allow_write`.
- **Read-only means no controls.** While the page shows a peer and `peers.allow_write` is off
  (`GET /v1/peers` says which), it offers nothing that changes the peer: no Pause, Cancel,
  Reserve, Submit, priority, move, state or engine-state edit, and the submit screen says why.
  Nothing is shown that could only answer 403. With `allow_write` on, the controls are there.
- A daemon with no peers shows no selector and no Machines link; its `machine.labels` are shown
  beside its name in the top bar.

To work on the page: run a daemon, then `mise run scheduler:dev:web` (Vite on port 5173, sending API
calls to `NEXUS_SCHEDULER__URL` or the loopback daemon). `mise run scheduler:lint:web` type-checks it.

### After a deploy

A page that is open while a new version is deployed picks the new page up by itself. The
daemon gives the page it serves a build id (the start of a sha256 over the embedded files),
writes it into `index.html` and sends it with every queue state (`ui_build`). When an open
page sees another id than its own, it loads itself again, once, on the same address
(the `#/...` route stays). It does not do that under your hands: while a dialog is open or
text is typed somewhere, it shows "New version available" above the page's head, with a
Reload button, and reloads when the dialog is closed. If the page still is not the new
build after that reload, it says so and stops; it never reloads in a loop. The foot of the
page shows its build ("page 3f9c0a1b22de").

`index.html` is served with `Cache-Control: no-cache`, and the files under `/ui/assets/`,
whose names carry a hash of their content, with a year's lifetime and `immutable`: a reload
always gets the new bundle. `NEXUS_UI_BUILD` replaces the id; it exists for the page's
own tests.

### Progress

The page, `status`, `queue_status` and `job_get` say how far the running job and the queue
are. Nothing is made up: a percentage or a time appears only when there is a basis for it.

**A tool reports its progress** by writing `progress.json` in its `--out` directory:

```json
{"done": 14, "total": 36, "unit": "spans", "updated": 1795000000, "current": "exp1-w102-rep1-B"}
```

- Write it to a temporary name and rename it, so the queue never reads half a file.
- `done` and `total` are whole numbers, `0 <= done <= total`, `total` from 1 to 9007199254740991
  (2^53-1, the greatest whole number a browser keeps exactly; enough for a download counted
  in bytes). Work finished by an earlier run of the same step counts as done from the start.
- `unit` says what `done` and `total` count: a short word such as `items` (the default when absent),
  `spans` or `tasks`. The page shows it as written ("12 of 16 tasks"), except `bytes` and `MiB`,
  which it shows as sizes (KiB, MiB, GiB, TiB). Free text, or a word over 16 characters, counts as `items`.
- `current` is a short id or a span name. Anything else in it is dropped. `updated` is not used
  by the queue.
- The runner reads the file at every guard poll. No file, a file over 4 KiB or one that
  breaks these rules: the step has no determinate progress, and the page shows a moving bar
  and "step k of n" only.

`compaction_cost.py` (exp1, exp3, baseline) and `prefill_block_check.py` write this file.

**The job** (`progress` in the queue state and in a job): `step`, `steps`, `steps_done`;
`fraction` and `report` only when the current step's tool reports. The fraction is the steps
finished plus the current step's share, over the number of steps. `step_eta_seconds` comes
from the step's own rate, once two units have finished while the runner watched (or, for a
tool that reports nothing, from the usual duration of the same step, see below).
`eta_seconds` is for the whole job and needs a basis for every later step too.

**The queue** (`run` in the queue state): a run lasts from the moment the queue goes from
empty and idle to having work, until it is empty again. `fraction` is the jobs finished in
this run, plus the running job's fraction when it has one, over finished, running and
pending. A job added later makes the total larger, so the bar can step back. A paused or
halted queue keeps its bar and gives no time. `eta_seconds` is given only when everything
ahead has a basis: for a step, the median duration of at least three finished steps with the
same tool and the same arguments (the same arguments are the same planned work); for each
server restart ahead, the median of the restarts timed so far. `GET /v1/queue/order` then
also gives `starts_in_seconds` for each pending job.

### Stalled steps

A running step whose tool reports progress (see "Progress") is watched for movement: a change of
`done` or of `current` is movement. When neither has changed for its stall threshold (default 15 minutes;
0 turns the check off; from 0 to 1440), the step is **stalled**:

- one notification, `nexus step stalled JOB/STEP`, at priority 4, with a JSON body: `job`, `step`,
  `done`, `total`, `minutes_since_change` and `lane` (`main` or `background`);
- the page shows a warning badge, "stalled N min", on the job's bar (and on a background job's bar), and
  the bar's accessible text says "stalled" too: the colour is never the only signal;
- the metric `nexus_step_stalled` is 1 for the step (see Metrics);
- `stalled_since` is set on the step's record and in `progress` (of the main job, of the queue, and of a
  background job): the time its progress last moved.

The threshold is per tool. A tool's entry under `tools` in the configuration may set `stall_minutes`
(for a tool whose unit of progress takes a long time, such as one benchmark task per unit of
progress). Absent, `limits.stall_minutes` applies; `0`, the check is off for that tool's steps; a
number from 1 to 1440, that tool's threshold:

```yaml
tools:
  model_bench:
    argv: [python3, -I, /path/to/bench.py]
    stall_minutes: 150      # one task takes up to 135 minutes; 0 would turn the check off
```

When progress moves again the flag is cleared and one notification, `nexus step resumed progress
JOB/STEP`, at priority 3, says so; its body has `job`, `step`, `done`, `total`, `lane` and
`stalled_minutes`. A stall is announced once per stall. A step taken over after a daemon restart
starts its stall clock at the takeover (or at its progress file's modification time, when that is
later): a flag set before the restart is dropped without a message, and a step that is still stuck is
flagged once the threshold has passed since the takeover.

A job may stop a step that stays stalled: `"stall_fail_min": N` on a step (a whole number of minutes from
1 to 1440). Once the step has been stalled that long, measured from when its progress last moved, the
runner stops it the way it stops a timeout: the step's outcome and the job's error are `stalled`, the
baseline is restored and the job ends failed. A step's `stall_fail_min` needs the stall check on for the
step's tool (its `stall_minutes`, else `limits.stall_minutes`, above 0): a job that asks for it while the
check is off for that tool is refused at submit.

A step whose tool reports no progress is never checked: nothing says it has stopped. A job's `progress`
has no `stalled_since` then.

### Reserving the main lane

Agents hand the machine to each other. When one agent yields its job so that another (the *owner*)
can run a batch, each job submitted after the last result is read, the first agent's other pending
jobs would start at once and take the lane. `nexus pause` stops them, but stops the owner too.
A reservation keeps the main lane for one owner instead:

```
nexus reserve --owner alice --minutes 90 [--grace 5] [--hold-background] [--note "smoke test, then base"]
nexus reserve                 # show the reservation in force
nexus reserve --cancel
```

- **One at a time.** A second reservation is refused while one is in force, and the answer names it.
- **Who waits.** While it is in force the main-lane jobs of other owners stay pending: they do not
  start, and a paused job of another owner that was asked to resume waits too. The owner's jobs
  start normally, in their usual priority order among themselves. A job that is already running is
  not touched; the reservation only decides which pending job starts next. A paused or halted queue
  stays paused or halted.
- **It ends at the first of**
  1. `--minutes` after it was made (1 to 1440, required);
  2. the grace period: once a main-lane job of the owner has started under the reservation (a job
     of the owner that is running when it is made counts), it ends when the owner has had no
     main-lane job running, pending or paused (resumable) for `--grace` minutes (0 to 120, default
     5). The grace timer does not run before that first job has started, and a job submitted
     during the grace period keeps the reservation. Other owners' jobs keep waiting meanwhile;
  3. a cancel (`nexus reserve --cancel`, `DELETE /v1/queue/reservation`, `queue_unreserve`, or
     the page).
- **`--hold-background`** (off by default): the pending background-lane jobs of other owners do not
  start either; running ones continue. Without it the background lane is unaffected.
- **Notifications** on the default topic: `reservation for alice created`, and when it ends
  `reservation for alice ended: time`, `... ended: grace` or `... ended: cancelled`. A reservation
  whose minutes ran out before any job of the owner started posts `reservation for alice expired
  unused` (priority 4) instead. Metric: `nexus_reservations_total{end="time|grace|cancelled|unused"}`.
- **Restarts.** The reservation is kept in the database like the pause flag, so it survives a restart
  of the daemon. One whose time ran out while the daemon was down ends when the daemon starts,
  with its post.
- **Seeing it.** `GET /v1/queue` (and `queue_status`) carries `reservation`: `owner`, `created`,
  `ends_at`, `grace_minutes`, `first_job_started`, `grace_ends_at` (only while the grace period
  runs), `hold_background`, `note`. The page shows it as a banner under the lane status, with the
  time left, the grace countdown, "holds background", the note and a "Cancel reservation" button
  (with a confirmation); a "Reserve the main lane" form sits beside the Pause switch; a pending job
  that waits because of it says "waiting: reserved for alice", and when nothing runs the page says
  "main lane reserved for alice until 14:30".
- **REST.** `POST /v1/queue/reservation` takes `{"owner","minutes","grace_minutes","hold_background","note"}`.
  A field it does not know, an empty or invalid owner, minutes or grace out of range, or a note over
  200 characters is refused with 422 and a clear text; one already in force with 409.
  `DELETE` answers 404 when there is none.
- **MCP.** `queue_reserve` (`owner`, `minutes` required; `grace_minutes`, `hold_background`, `note`)
  and `queue_unreserve`; the errors are the same texts.

### Pausing a job

`nexus pause` pauses the **queue**: the current job finishes first. `nexus pause-job
ID` pauses the **job that is running**, part-way, and keeps its results:

- **Graceful (the default).** The tool is stopped when it has finished the unit it is on:
  the runner waits until `done` rises in the step's `progress.json`, then sends SIGTERM (and
  SIGKILL after the grace period). Status and the page say "pausing after the current
  span". A tool that writes no progress file is not stopped mid-step: the pause takes
  effect when the step ends (and if that was the last step, the job simply finishes).
  The answer to `pause-job` says which it will be. When the step has not reported anything
  yet, it says "at the next unit boundary if the tool reports progress, otherwise when the
  step ends"; when the step reported progress before (now, or before an earlier pause of
  the same step), it says "after the current unit".
- **What a pending pause waits for.** A long unit can keep a graceful pause waiting for hours, so
  until the job is paused `GET /v1/jobs/ID` (and so the `job_get` MCP tool) and `GET /v1/queue`
  carry `pause_pending`: `mode` (graceful), `server` (hold or yield), `pause_requested_at`, `wait`
  (`unit`, `step`, `tasks` or `install`), `step`, `current_task` (the unit id the tool wrote in
  `progress.json` as `current`, or the step's name when the tool reports no progress),
  `current_task_started_at` (when the runner saw the last unit finish or the unit id change, so as
  exact as its polling; for `tasks`, when the tool was asked), `done`, `total`, `unit` and
  `force_after_seconds` (`tasks`). `task_seconds_estimate` is an estimate and only that: the mean time
  of the units that finished while the runner watched the step, set once there are two. The
  runner does not know how long the unit in flight will take, so there is no remaining time; a tool
  that runs several tasks at once names none. The field is gone once the job is paused or the pause
  is taken back. `nexus status [ID]` prints on stderr, for example `Pausing (yield) since 10:42,
  1 h 12 min · waiting for span 5 of 36 started 09:58 · use pause-job --now to stop it now`, and
  the page shows the same line on the job's header and the running card. `nexus list` shows
  the same note, compact (no estimate and no hint), on a line of its own under the table, as
  `ID: Pausing (yield) since 10:42, 1 h 12 min · waiting for span 5 of 36`; the job list's JSON
  (`GET /v1/jobs`) carries `pause_pending` for such a job.
- **`--now`.** The step is stopped at once. The unit in flight is lost and is done again on
  resume; the confirmation says so.
- Only tools marked `resumable` can be paused mid-step. For any other tool a graceful
  pause is refused; `--now` is accepted, and the step then starts from the beginning on
  resume. The confirmation says that too.
- **Tools that run several things at once (`pause: file`).** Stopping such a tool by signal
  when one unit finishes would kill the others in flight. A tool marked `pause: file` in
  the configuration is asked instead:
  - The queue creates `pause.request` in the step's result directory (the `--out`
    directory), in one move. It holds the UTC time and the reason as JSON,
    `{"at":"2026-11-20T18:04:11Z","reason":"pause-job"}`; the tool only needs to see that
    it is there.
  - The tool finishes what is running, starts nothing new, and exits with status 75. The
    queue takes exit 75 after a request as "paused cleanly": the job is paused, nothing is
    counted as failed, and the step runs again on resume (the tool must be `resumable`).
    Exit 75 without a request is a failure like any other exit, unless the tool lists 75 in its
    `yield_exits`: then it is a yield (see "A tool that asks to be run again").
  - Exit 0 after a request is fine too: the request came when nothing more would start, and
    the step is complete. The pause then happens between this step and the next (after the
    last step the job simply finishes). The tool may remove the request file itself when it
    exits.
  - Meanwhile status and the page say "pausing: waiting for running tasks to finish" and
    for how long (`pausing: "tasks"`, `pausing_since`, `pausing_limit_seconds` in the
    queue state).
  - `pause_wait` (default 30 minutes; set it per tool, there is no upper limit, a tool whose
    tasks take hours says so) limits the wait. `pause-job --now` during the wait stops the
    step at once. Past it the step is stopped by
    SIGTERM as for any other tool, and the step's record says `pause_forced: true`.
  - `resume-job` before the tool has exited takes the pause back and removes the file: a
    tool should treat a request file that disappears as withdrawn and carry on.
  - A resume removes a request file left in the directory before the step starts.
  - `--now` writes no file and signals at once.

While a job is paused, the server is either held or yielded, chosen per pause:

- **hold (the default):** the variant stays installed and the **main lane is held**: no other job
  runs, also across a restart of the daemon and under a paused queue. The reply says so: "the variant
  stays installed and no other job runs until resume-job or cancel; the main lane is held; use --yield
  (pause-job --yield) to let other jobs run". The page's status area says "Main lane held by paused
  job ID" with a link to the job, and that resume-job continues it, cancel releases the lane and
  `pause-job --yield` lets other jobs run. (A background job's pause holds nothing: see "The
  background lane".)
- **`--yield`:** the baseline is restored and other jobs run. The variant is installed again
  on resume.

**Releasing a held server.** A job that is already paused holding its server can give it up later:
`pause-job ID --yield` on it (REST `POST /v1/jobs/ID/pause?server=yield`, MCP `job_pause` with
`server` yield; the page's **Release the server** button, with a confirmation, on the paused job's
row and on its page). The runner then does what a pause that yields does when it lands: the engine
or server is stopped, the baseline (or the idle state) is restored, the ledger records the lane
free, and other jobs run. The job stays `paused`, now with server `yield`, so `resume-job` brings
it back in its turn and installs its server again, as for any job paused with `--yield`. The answer
has `release: true`. On a job already paused with `--yield` (or a background job, which holds
nothing) it changes nothing and succeeds with `already: true`. It is refused for a job that is asked
to resume (it runs next) and for any state other than a running step, an install, or a paused job
with its server held; the error says what is allowed. This is the way to free the GPU, or to
prepare a planned reboot, without cancelling a paused job.

**During the install.** A job that is installing its server (before its first step) can be paused
too. The install is finished, not stopped, and the job pauses before its first step: with hold the
variant stays installed and the main lane is held; with `--yield` the baseline is restored. The
answer says "paused during install" and has `wait: "install"`. Resume starts the first unfinished step
normally, reinstalling the server if the job needs it. A pending job (not yet installing) is still
refused, and so is a job that is neither running a step nor installing: the error says "the job is not
running a step or installing its server; only a job with a running step or an install can be paused,
and a job paused with its server held can be released (pause-job --yield)".

**Resuming.** The two cases differ:

- A job paused with the server **held** is the runner's own. `resume-job` makes it run next,
  as soon as the runner is free, ahead of every pending job, whatever their priority: it
  must not starve while it keeps the server.
- A job paused with **`--yield`** gave the server and its turn away. `resume-job` puts it
  back into the order like a pending job: by priority, then position, then (as for any
  job) a configuration that is already installed, then submit time. It stays `paused`
  until its turn comes, keeps its results, and continues where it stopped. `nexus
  order` and the page's Pending list show it with the mark "resumes"
  (`resumes: true` in `/v1/queue/order`), and the answer to `resume-job` says how many jobs
  run before it (`in_turn`, `ahead`). Its priority and position are the ones it had, and
  `reprioritize` and `move` (and the page's row controls) change them exactly as for a
  pending job, so a long job that yielded can be put behind or ahead of new work. A paused
  job with no resume request is not in the order and cannot be moved. The queue state
  counts these jobs in `resuming`; the page's Pending figure and the "waiting" figure
  include them ("3 waiting (1 resuming)"), while `counts.pending` stays the number of
  jobs in the pending state.

A paused job has state `paused`. `nexus resume-job ID` runs its current step again with
the same `--out` directory (a resumable tool skips its finished units) and counts the resume
in the step's record (`resumes`). A job resumed while the queue is paused waits for the
queue. `resume-job` on a job whose pause has not happened yet takes the pause back. `cancel`
works on a paused job: its step is marked cancelled, the rest skipped, and the baseline is
restored if the job held the server. A paused job survives a restart of the daemon, and so
does a pause that is still waiting. `job paused` and `job resumed` are posted to ntfy
(numbers and ids only).

REST: `POST /v1/jobs/{id}/pause?now=false&server=hold|yield`, `POST /v1/jobs/{id}/resume`.
On the page: "Pause job" beside the running job's headline, and "Resume" and "Cancel" in
the paused job's row.
The job's own page has the same buttons: "Pause job" while it runs, "Keep running" while a
pause waits for the current unit (the page says "pausing after the current span"), and
"Resume" and "Cancel" once it is paused.

Notes about what an action did appear in a strip above the page's head and go away by
themselves (after 5 seconds; 10 for an error). They push the page down while they are
there and lie over nothing. A confirmation for anything that restarts the model server now
(applying a state, changing the default while the queue is idle, saving edits to the
installed state) says what Gufo is serving and that its clients are cut off until it is up
again.

### A tool that asks to be run again

A tool may say "temporary failure, run me again": a benchmark whose external container host went away
exits 75 (`EX_TEMPFAIL`) and, run again with the same `--out`, keeps its finished tasks. Without more,
nexus would call that a failed step, run the steps after it (an aggregate over a half-finished run)
and fail the job. A tool's entry under `tools` may list such exit statuses as `yield_exits`:

```yaml
tools:
  swebench_run:
    argv: [python3, -I, /path/to/swebench_run.py]
    resumable: true
    yield_exits: [75]       # 1 to 255, at most 8, no duplicates; default none
limits:
  max_tool_yields: 3        # 1 to 20
```

A step that exits with one of them **yields**, unless a pause was asked for (below):

- The step's outcome is `yielded` (not `failed`); `exit` is recorded, `error` is empty, and the
  step has `yield_reason: "tool_exit"` and `yield_exit: 75` (so does `run.pause` of the job, and the
  job's paused entry in the queue state, with `yields`, how many times the job yielded). The later
  steps do not run, and the job does not fail.
- The job is paused as by `pause-job --yield`: state `paused`, the baseline restored (and the GPU clocks
  put back, as at the end of any step), the variant **not** kept, and other jobs run. A background job
  frees its slot and touches no server or clocks. The job keeps its priority and position.
- One `step yielded JOB/STEP` post at priority 4 (body: `job`, `step`, `exit`, `yields`, `lane`), and
  `nexus_steps_finished_total{outcome="yielded"}`. There is no `job paused` post for it.
- `resume-job` puts the job back in the order like any job that yielded (see "Resuming"): when its turn
  comes it installs its server again and runs **the same step again with the same `--out`**, so a
  tool that skips finished work (`resumable: true`) carries on; steps before it that finished are
  not run again. The step's `resumes` counts it, the job posts `job resumed`. A job can be cancelled
  while it waits. It survives a restart of the daemon. Nothing resumes it by itself, unless the exit
  belongs to a resource the tool requires: then the queue wakes the resource and resumes the job (see
  "Resources: hosts that sleep").
- **The cap.** The fourth yield of one job (more than `limits.max_tool_yields`, default 3) does not
  yield: the step fails with the error `yield_limit`, and the job stops there: the later steps do not
  run (an aggregate over a half-finished run would be wrong), the job fails with the error
  `yield_limit` (also in the `job failed` post), and the baseline and the GPU clocks are restored.
- **Exit 75 and a pause.** For a tool that is paused by file (`pause: file`) status 75 is also the
  answer to a pause request. When a pause was asked for, the exit is handled exactly as before
  (a clean pause for a tool asked by file; a failure otherwise), whatever `yield_exits` says. Only a
  listed status with **no** pause asked for is a yield.
- A status that is not listed fails the step as always.

## Resources: hosts that sleep

A tool may need an external host that stops itself when idle (a container host, say). Without
help the tool exits with a yield status when the host is gone, the job parks as `yielded`, and a
person has to start the host and run `resume-job`. A **resource** is that host as the queue
sees it: three commands and some times.

```yaml
resources:
  harness:                    # lowercase letters, digits, _ and -, at most 32, starting with a letter
    wake: [/usr/local/bin/example-ctl, wake, harness]       # optional; may block until the host answers
    wake_timeout_s: 900       # 1 to 3600, default 60: the wake command is killed after this
    ready: [/usr/local/bin/example-ctl, ready, harness]     # exit 0: ready
    ready_timeout_min: 15     # 1 to 120, required: how long one wait lasts
    poll_seconds: 30          # 5 to 600, default 30
    command_timeout_s: 60     # 1 to 600, default 60: ready and keepalive are stopped after this
    keepalive: [/usr/local/bin/example-ctl, keepalive, harness]   # optional
    keepalive_minutes: 10     # 1 to 120, default 10
    yield_exits: [69]         # optional, as a tool's: the host went away
tools:
  swebench_run:
    argv: [python3, -I, /path/to/swebench_run.py]
    resumable: true
    requires: [harness]       # every name must be a resource
```

`nexus config check` reports a `requires` that names no resource, a command that is empty or
whose first word is not an absolute path, and a number outside its range. It only warns when
`ready_timeout_min` times 60 is less than `wake_timeout_s` (a wait would end before the wake command
may).

- **Commands.** Each is an argument list run **without a shell**, on the queue's machine, as the
  daemon's user (on a remote machine the words are quoted into one command line for the far side).
  A command's output is dropped: only its exit status, the time and counts are kept, never what it
  printed, and the page, the API and the logs show no command line. `ready` and `keepalive` that
  run longer than `command_timeout_s` are stopped; `wake` has its own limit, `wake_timeout_s`.
- **Before a step.** A job is checked when it starts, in parallel with the install of its server: if
  a tool of the job requires a resource, `ready` is run, and if it fails `wake` is started **once**
  and `ready` is run every `poll_seconds` until `ready_timeout_min`. The job waits before its first step that
  needs the resource, so a job whose resource is up loses no time. The wait is install time, not
  running time: it is not counted in `ran_seconds`, and the job record lists it under
  `resource_waits` (resource, how long, checks, wakes, outcome).
- **The wake command** runs in the background, because it may block until the host answers (up to
  `wake_timeout_s`). Polling goes on while it runs and the resource is ready as soon as `ready` exits 0,
  whether or not `wake` has returned. A `wake` that exits non-zero or runs out of time is recorded
  (its exit status only) and the wait goes on polling until `ready_timeout_min`. At most one `wake`
  runs per resource at a time, shared by every job that waits for it; a second is never started while
  one runs. A cancel or a paused queue does not kill a running `wake` (starting a host is harmless):
  the job only stops waiting. The daemon's end kills it.
- **No wake command.** `wake` may be left out: a resource with only `ready` (and perhaps `keepalive`).
  A job still waits for it, polling `ready` up to `ready_timeout_min`, and one post per wait says
  `waiting for harness; nothing configured to wake it` (priority 3). On a timeout the job fails with
  `resource_unavailable` as before; a yielded job polls and goes on by itself when `ready` says
  yes, and stays paused for a person on a timeout. The page, `nexus resources` and the MCP tool
  say "no wake command" (`has_wake: false`) for such a resource.
- **Timeout.** A resource that is not ready in time fails the job with the error
  `resource_unavailable`; `error_detail` names the resource and how long it waited, and a
  `resource not ready JOB` post at priority 4 says so. The queue is **not** halted: the next job runs.
  A pause of the queue or a cancel ends the wait at once (a pause leaves the job to start again).
- **Yields.** A step of a tool that requires R exits with a status of R's `yield_exits` (and no pause
  was asked for): the job yields as in "A tool that asks to be run again" (the server given up, the
  lane going on, the yield cap `limits.max_tool_yields` counted), and is marked **waiting for R**
  (`waiting_for` and `waiting_since` on the job and in the queue). Nexus wakes R, polls it, and
  puts the job back in line itself when R is ready. If R is not ready in `ready_timeout_min` the job
  **stays paused** for a person (the paused job shows the reason, `wait_failed`, and a post says so);
  `resume-job` then resumes it as any yield. While the queue is paused (or halted) no wake is run for it: the wait
  starts when the queue goes on.
- **Which exits yield.** A tool's own `yield_exits` and the `yield_exits` of each resource it requires
  are combined: a status in either list is a yield. A status in the tool's own list only parks the
  job for a person (it asks for no wake); a status in a resource's list parks it to resume by itself.
  A status in both belongs to the resource. A status in neither fails the step.
- **Keepalive.** While any job whose tools require R is pending, running or waiting for R, and the
  queue is not paused, R's `keepalive` runs every `keepalive_minutes`: once promptly when the
  condition first becomes true, then at that rate, and not at all when no such job remains or the
  queue is paused. A failing keepalive is counted and shown, and does nothing else.
- **Seeing it.** `GET /v1/resources`, `nexus resources [--json]` and the MCP tool
  `resources_status` give each resource's state (`ready`, `not_ready`, `waking`, `unknown`), its last
  check, wake and keepalive (time, `ok`, `exit` or `error`, exit status), the counts since the daemon
  started, the tools that require it and the jobs that wait for it. The queue page has a
  Resources panel (only when resources are configured) and says "waiting for harness · 3 min" on a
  job's row; `nexus list` has a WAITING FOR column; the job format lists each tool's
  `requires`, and the submit page says so. Metrics: `nexus_resource_ready{resource}` (absent
  while unknown), `nexus_resource_waiting_jobs{resource}`, and the counters
  `nexus_resource_wakes_total{resource,outcome}`,
  `nexus_resource_keepalives_total{resource,outcome}` and
  `nexus_resource_ready_timeouts_total{resource}`.

### The installed configuration

While no job runs, the daemon reads the unit's sha256 again when its last reading is older
than `runner.unit_check` (default 30 s; 0 turns this off), in the background: a request for
the queue state never waits for the machine. The same holds for the engine's health and the
GPU clocks the state shows: a background refresher reads them and the state carries the last
reading. When a reading is old because the machine is slow to answer, `stale_reads` lists it
(`name`: `unit`, `engine` or `gpu`; `age_seconds`) and the page says so. `installed` in the queue state is `baseline`,
`variant` (installed by this daemon) or `foreign`: someone else changed the unit. For a
foreign unit, `installed_sha` is the start of its sha256 and `installed_seen` when the
daemon first saw it. This reading only informs. While idle or paused the daemon does not
halt, post or touch the unit because of it; the rule for a job that is about to run on a
foreign unit is unchanged: the runner refuses and halts.

### Checking the page by hand

The API paths the page uses are tested (`tests/e2e`), and `mise run scheduler:test:web` walks through
the page itself in Chromium with Playwright (`web/e2e/`): it builds the binary with the
page, starts a daemon over the fake machine and the mock server, and goes through 24 steps,
from an empty queue to a daemon restart with the page open, one that checks contrast and
accessible names in both themes with axe-core (WCAG 2 A and AA rules), the progress bars
(a tool that reports, one that does not, the queue's estimate), a unit changed by hand, and
the pending list with real shapes (every job different; a run of the same configuration). The last steps pause and resume a job, go through the States view (make, apply, default, a switch put off until the queue empties), and open the shortened history. Each step leaves a screenshot in
`web/e2e/screenshots/` (or the directory in `NEXUS_SHOTS`), and fails on any error in the
browser's console or any failed request it did not expect. It uses the system's Chromium when there is one
(`NEXUS_CHROMIUM` names another; `playwright` selects Playwright's own download).

The same steps by hand, with a daemon running (a fake machine is enough) and a few jobs queued:

1. `/` opens the page. The top bar shows the address. The queue, server and running cards
   fill in within a second.
2. Submit a job from another terminal. It appears in "Pending" without a reload.
3. Turn "Paused" on. The badge says paused once the running job has ended. Turn it off.
4. With three pending jobs of one priority, open a row's menu (the button with three dots)
   and move the job up, down, to the top and to the bottom. The order changes, and the
   entries that cannot apply are disabled. Reload: the order is the same.
5. Press a priority number, change it and confirm. The job moves to its new level.
6. Queue jobs with different Gufo configurations. The "Pending" summary says how many
   Gufo restarts are ahead ("3 jobs · Gufo restarts before each", "5 jobs · 2 Gufo
   restarts"); jobs that follow one with the same configuration say "same as above".
7. Cancel a pending job and the running job. Both appear under "History" as cancelled.
   Press Requeue on one: a new job `ID.r2` appears under "Pending".
8. Open a finished job. Steps show outcomes and exit codes; the results table has only
   numbers and short ids; the three tabs show the changes, the unit and the document.
9. "Submit a job": paste a job with a tool that is not approved and press Validate. Every
   problem is listed. Paste a good job, press Dry run (it says where the job would land and
   shows the changes), then Submit (the job's page opens).
10. Stop the daemon. A red notice appears within half a minute; start it and the notice goes.
11. Switch between light and dark. Every card, table and badge changes with it.

## States: what the machine runs while the queue is empty

The queue is for experiments. A job describes its own Gufo configuration in its `server`
block, as edits to the baseline unit, and that never depends on anything else. A **state**
is for the rest of the time: a named, managed Gufo configuration that the machine runs
while no experiment is queued, such as general model serving with a set number of slots.

- A state is a row in the daemon's database: a name, a one-line description, and the same
  edits a job's `server` block allows (`image_tag`, `flags`, `volumes`), checked by exactly
  the same rules. You create them; there may be none or hundreds. **None ships with the
  program** and no name means anything to it.
- One state may be the **default**. Where the runner used to restore the baseline (the queue
  emptied or paused, after a failed or cancelled job, after a halt is cleared) it installs
  the default state instead and verifies it: the unit's sha256, then the slots and context
  that the state's own unit asks for. With no default (a new install has none), the baseline
  unit is restored, exactly as before states existed.
- **A state has no end.** It is not a job: no steps, no time limit, no progress, no entry in
  the history. Once installed and verified it stays, for hours or weeks, until a job is
  queued or another state is applied. The runner does not re-apply it. Guards and time
  limits belong to jobs.
- When a job arrives, the queue takes the machine: the job's unit is rendered from the
  baseline unit plus the job's own edits, never from the state. Between jobs nothing extra
  happens. When the queue's work ends, the machine returns to the default.
- `state apply NAME` switches the machine by hand while the queue has no work. While a job
  runs or jobs are queued it is refused; with `--when-idle` it is done once, when the queue
  next empties. What was applied by hand stays until the next job; after that the default
  returns. `state apply --baseline` applies the baseline unit the same way.
- Changing the default while jobs are queued is allowed and takes effect when the queue's
  work ends. If the queue is idle and nothing was applied by hand, the machine switches at
  once; the command and the page say which before anything restarts.
- A state that is the default, is installed, or is about to be applied cannot be removed.
- A state that cannot be installed (its image is missing, the server does not come up, or
  it answers with other slots or context) is marked as failed, reported once to ntfy, and
  passed over until it is changed or applied again. The runner takes the next choice: the
  default, and in the end the baseline unit. A unit changed outside nexus is never
  written over, with or without states: the runner halts.

An example, as commands you run (the names are yours to choose):

```
cat > serving-8.yaml <<'EOF'
description: General serving, 8 slots
server:
  flags:
    "--sessions": 8
EOF
nexus state set serving-8 serving-8.yaml
nexus state show serving-8          # the diff against the baseline and the unit's sha256
nexus state default serving-8       # the machine returns to it when the queue's work ends
nexus state apply serving-8         # or switch now, while the queue is idle
nexus state list
nexus state log
```

`status` (and `GET /v1/queue`) show `installed: "state"` with `installed_state` and
`installed_state_since`, `default_state`, `state_wanted` (applied by hand), `state_when_idle`
and `state_failed`. `nexus state log` and the States view list every switch: when, what,
from, to and who asked (`--by`, the login name by default).

### Seeding states

A new machine can be given its states, and a default, without typing commands. Put seed
files in `states.d/` beside the configuration file (`states.seed_dir` names another place),
or import one with `nexus state import FILE`:

```yaml
# ~/.config/nexus/states.d/serving.yaml
states:
  - name: serving-8
    description: General serving, 8 slots
    server:
      flags:
        "--sessions": 8
default: serving-8
```

Seeds are data you supply; after seeding, a state is an ordinary row. Seeding is
predictable:

- A seed **only adds**. It creates a state when no state of that name exists and that seed
  was not applied before. The daemon records each applied seed by name and content hash.
- It **never overwrites or brings back** a state that was changed or removed through the
  API. A state that is still exactly as its seed made it follows the seed when the seed file
  changes.
- A seed's `default` is taken once, and only while no default is designated.
- `nexus state import --replace FILE` lets the seed win over all of that.
- `state show` says whether a state came from a seed and is unchanged since. A seed file
  that is not valid is reported in the log and skipped; the daemon starts all the same.

## Reading job outputs

An operator can read what a job wrote without logging in to the machine. This is read only and
it is **off by default**, because it relaxes the rule that API, MCP and ntfy results hold no
output text. **With `outputs.serve: true`, anyone who can reach the listen address can read the
text of step logs, every file under a job's results directory and the engine's journal.** There
is no login; keep the daemon on loopback or a network you trust.

```yaml
outputs:
  serve: false             # the master switch (default false)
  max_read_bytes: 1048576  # the most one read returns, 1 to 67108864 (default 1 MiB)
  max_tail_lines: 2000     # the most lines a tail returns, 1 to 100000 (default 2000)
  max_followers: 4         # logs followed at once, 1 to 32 (default 4); more get 429
  follow_idle_seconds: 60  # a follower of a log that does not grow is ended, 5 to 3600 (default 60)
```

While the switch is off, every endpoint, verb and tool below answers `403`, or an error saying
"job outputs are disabled by config (outputs.serve)", the queue state says
`outputs_enabled: false`, and the page shows nothing about outputs. With it on, the daemon logs a
warning at start, the page's footer says so, and the job view gets an Output panel: a step's log
with Refresh, Follow and Copy; the results directory as a browser of folders and files; and,
while the job's engine runs, the engine's log.

- **Step log.** `nexus logs JOB [STEP] [--tail N] [--follow]`, `GET /v1/jobs/ID/steps/STEP/log`
  and the MCP tool `job_log`. STEP is a step's name, its number from 1, or `last` (the default: the
  running step, else the latest that started). `--follow` (`follow=1`) keeps the answer open as chunked
  text and sends what the log gets; it ends when the step is over and the log is read to its end,
  when the log has not grown for `follow_idle_seconds`, or when the client leaves.
- **Files.** `nexus files JOB [PATH]` lists a directory (no PATH: the job's results
  directory) or prints a file; `GET /v1/jobs/ID/files?path=` and `/files/content?path=`;
  MCP `job_files` and `job_file_read`. PATH is relative to the job's results directory.
- **Engine journal.** `nexus engine-logs JOB [--tail N]`, `GET /v1/jobs/ID/engine-log` and
  `job_engine_log`: the last lines of the unit's journal for its present run (the container's own
  log when the journal has nothing), read through the machine, only while the engine runs for that
  job (otherwise `409`).
- **Caps.** One read returns at most `max_read_bytes`, a tail at most `max_tail_lines` lines. A larger
  request is cut to the cap and the answer says so: the headers `X-Output-Truncated`, `-Size`, `-Offset`
  and `-Next` (read on with `offset` set to `next`), the field `truncated` of the MCP tools, a line on
  the command line's standard error.
- **Text only.** A file that is not text (a NUL byte, or not UTF-8) is refused with `415`, unless
  `raw=1` (`--raw`) asks for the bytes of REST and the command line, which write them to standard output
  or to a new file (`-o FILE`), still capped. MCP never returns binary. A `.zst` file, such as the saved
  server journal, is read decompressed with `decompress=1` (`--decompress`; the cap counts the
  decompressed bytes, and a tail looks at no more than 256 MiB of them). Answers are `text/plain` (or
  `application/octet-stream` for raw bytes) with `nosniff`, so a file is never run as a page.
- **Confinement.** Only a path inside that one job's results directory can be read. The job id must be
  a job id; the path must be relative, without `..`, a NUL byte or a backslash. The job directory is
  opened as a root, so no path component can lead out of it; a symbolic link anywhere on the path is
  refused (a link in a listing is shown as a link and never followed); the file is opened without
  following links and without blocking, and must then be a regular file (not a device, socket or pipe);
  and the open file's real place is checked to be inside the directory. A link swapped in between the
  check and the open is refused too. A step's log is the path the runner recorded for it, checked the same way.
- **Audit.** Each read writes one line to the daemon's log: `output read`, the job, the kind
  (`log`, `file`, `list`, `follow`, `engine`), the path and the byte count; never the content. A refused
  path is logged as `output read refused` with the job and the path.
- **Where.** The daemon reads the results directory itself (it runs on the machine that holds
  `results_root`). Only the engine's journal goes through the machine port, local or SSH.

## Engine states: named settings of an engine for jobs

Every job on an engine repeats the same image tag, models directory and variables, and a typo in
one of them wastes a run. An **engine state** keeps them under a name:

- A row in the daemon's database: a name, a one-line description, and a server block that names
  one configured engine with its `image_tag` and, as that engine takes them, `flags` or `env`,
  `models_dir` and `memory_gib`. **None ships with the program**; you make them, there may be
  none or hundreds. They are separate from the states of the model server (above) and have
  their own commands, routes and tools.
- **They are for jobs and never run while the queue is idle.** A state of the model server is a
  Gufo unit the machine returns to; an engine is started fresh for each job and stopped after
  it, and nothing owns an engine between jobs. When the queue's work ends the machine returns to
  the Gufo default (or the baseline unit), never to an engine.
- The server block is checked by exactly the rules of a job's engine block: the engine's
  `allowed_flags` and `flag_ranges`, or its `allowed_env` rules and `forbidden_env`, model paths
  relative to the models root, `models_dir` as the engine's `models_mount` wants it.

An example, as commands you run (the names are yours to choose):

```
cat > flash-4x.yaml <<'EOF'
description: Fast mode, 64k context
server:
  engine: env-engine
  image_tag: v1
  models_dir: family/variant
  env:
    EXAMPLE_CTX: "65536"
    EXAMPLE_MODE: fast
  memory_gib: 64
EOF
nexus engine-state set flash-4x flash-4x.yaml
nexus engine-state verify flash-4x
nexus engine-state list
nexus engine-state resolve flash-4x --overrides over.yaml   # what a job would get
```

### Verifying

`verify` (the page's Verify button, `POST /v1/engine-states/NAME/verify`, the MCP tool
`engine_state_verify`) checks the state now:

- the engine's rules in the configuration as they are now (the configuration may have changed
  since the state was stored, and an engine that is no longer configured is a problem);
- the models directory and the extra mounts: they exist and, with symbolic links followed, lie
  inside the models root;
- the image: it is in the test machine's store.

The result, ok or the problems in words, is kept with the state and shown as **verified**,
**problem** or **not verified** (not checked since it last changed). Saving a state starts a check
in the background; nothing else checks, so the machine is asked only when someone asks or a job is
submitted. A missing image is a problem for the state's mark but only a warning for a job (the
image may arrive before the job runs), as it always was.

### A job names a state

```json
{"owner": "kaz",
 "server": {"engine_state": "flash-4x",
            "env": {"EXAMPLE_CTX": "131072", "EXAMPLE_MODE": null},
            "memory_gib": 96},
 "steps": [{"tool": "multi", "args": ["exp1"]}]}
```

- Next to `engine_state` a job may give overrides: `image_tag`, `flags`, `env`, `models_dir` and
  `memory_gib`. A value replaces the state's; in `flags` and `env` each key is merged alone and
  `null` removes one. `engine` is refused: the state fixes it. A background job cannot use one.
- The daemon fills the block in, then checks the result as it checks any engine block, so the
  overrides are validated the same way (allowed names, ranges, forbidden names, paths, the
  directory on the machine). A name that does not exist, or whose engine is no longer configured,
  is refused when the job is submitted, validated or dry-run. The command line, REST, MCP and the
  page all take this form; `nexus engine-state resolve` and the submit page's preview show the
  result without queueing.
- The job keeps **the resolved settings** (its `server` block, as for any engine job), and in
  `spec.engine_state` the state's name, its **version** (the sha256 of the state's server block)
  and the overrides the job gave. History therefore shows exactly what ran, whatever happens to
  the state later: changing or removing it touches no job, queued, running or finished. A job
  that has not run yet says so when its state changed or was removed after it was queued. The job
  list carries `engine_state` (the name) on each job made from one.
- A job with no `engine_state` is as it was: the format is unchanged for old documents and old
  stored jobs.

### The page, the command line and MCP

- The States page lists engine states below the states of the model server: name, description,
  engine and tag, the check's mark, how many queued jobs were made from it, and Verify, Edit and
  Remove. The removal asks first and says what happens to queued jobs. The panel says that engine
  states are for jobs and never run while the queue is idle.
- The submit page has an **Engine state** select. Picking one writes `server.engine_state` into
  the document and shows the resolved settings, the image and the engine's command line (container
  paths, never a host path), with any problem or warning, refreshed as the overrides are edited.
  The job view says Engine state, its version, the overrides, and the note above.
- `nexus engine-state list|show|set|verify|resolve|remove`; `nexus format --tools` lists the
  states by name. REST: `GET /v1/engine-states`, `GET|PUT|DELETE /v1/engine-states/{name}`,
  `POST /v1/engine-states/{name}/verify` and `/resolve`. MCP: `engine_state_list`,
  `engine_state_get`, `engine_state_set`, `engine_state_remove`, `engine_state_verify`,
  `engine_state_resolve`; `job_format` lists them as `engine_states`.
- There are no seed files for engine states (`states.d` is for the states of the model server).

## Server journal

For every main-lane job that has a model server, the runner saves the server unit's journal for
the job's time window to `<results_root>/<job id>/server-journal.log.zst`, so the people who
analyse a run have the cache events, decode throughput, capture refusals, model load time and the
memory reservations logged at load without pulling the journal by hand. A background job (server
`any`) gets none, and neither does a job that runs with the server stopped.

**The window.**

- It starts at the moment the install began, when the job installed its server or restarted it
  (the machine's time taken right before the restart), so the model load and the reservations
  logged at load are inside it. The record says `"load_in_window": true`.
- When the job found its server installed and answering, there is no restart. The window starts
  when the install ends, just before the first step starts, and the record says
  `"load_in_window": false`: no load happened in the window.
- It ends at the job's end: after the last step, before the baseline is restored. The restore
  is not part of this job's experiment, so its stop and start are left out. (The end is the
  machine's clock plus one second, because the clock counts whole seconds and the last lines
  would be cut otherwise; `until` is exclusive.) A job stopped by a guard, a time limit or a
  cancel, or one that fails to install, still gets its journal up to that point.
- Every time is the test machine's clock (`MachineProbe.Now`), so a skew between the machine and
  the computer the daemon runs on does not matter.
- The window start is written on the job's record when the window opens. A daemon that restarts
  in the middle of the job closes the window with the original start. If the job's server had to
  be started again in between, the record keeps the first start and `load_in_window` is true.

**Where it is saved.** The machine does the work: `journalctl --user -u <unit> --since <start>
--until <end> -o short-iso-precise --no-pager`, piped through `zstd -q -T1 -12` into a temporary
name next to the destination, then renamed. The journal never passes through the daemon: no
journal text is read back, put in the API, in MCP or in ntfy. The file is on the test machine
(the daemon's own results directory when it runs there), and the API never serves it. `zstd` must
be installed on the machine. Level 12 instead of 19: level 19 compresses a few percent better
but runs near 3 MB/s on one thread, and the next job waits for it. The unit is `machine.service`;
the unit, both times and the path are checked against strict patterns before they reach a
command, and none of them comes from a job. The port is `ServerJournaler`, so a server of another
engine can be given its own unit later.

**The cap.** `limits.server_journal_max_mib` (default 256, 1 to 4096) caps the size of the
compressed file. At the cap the file is cut and kept, and the record says `"truncated": true`
(`zstd -d` reads the part that is there and then complains about the missing end).

```yaml
server_journal:
  enabled: true            # default; false saves nothing
limits:
  server_journal_max_mib: 256
```

**The record.** `run.server_journal` in the job (`job_get`, `GET /v1/jobs/ID`, and
`nexus status ID`): numbers, ids and times only.

```json
"server_journal": {"path": "server-journal.log.zst", "since": "2030-05-04T10:00:00+02:00",
                   "until": "2030-05-04T10:42:17+02:00", "load_in_window": true,
                   "bytes": 5242880, "truncated": false}
```

`path` is relative to the job's directory. While the job runs, only `since` and `load_in_window`
are there. A capture that failed never fails the job: the record has `"error": "<code>"` instead
of a path and size, the log has a warning, and the metric counts it. Codes: `journal_failed`
(journalctl is missing or failed, or the machine could not be reached), `zstd_missing`,
`zstd_failed`, `write_failed` (the directory or file could not be written) and `clock_unreadable`
(the machine's clock could not be read).

**The page.** The job view's details have a "Server journal" line: the window (the machine's
times and its length), "includes model load" or "no load in window", the compressed size,
"truncated" or the error, and the path relative to the results directory as text to copy. It is
not a link: the file is on the test machine.

Metric: `nexus_server_journal_captures_total{outcome}`, with `ok`, `truncated` and `error`.

## Disk

Model downloads and stores run in the background lane for hours and can fill a disk without
warning; abandoned partial downloads (Hugging Face leaves `*.incomplete` files under a model
directory's `.cache/huggingface/download`) are easy to miss and can reach hundreds of GiB. The
Disk panel shows what is on the disks, and a free-space guard keeps a step from filling a
volume. Nothing is deleted by it: it only shows and refuses (unless `disk.tiering` is set, see "Tiering" below, when models move to cold storage instead).

The feature is off until `disk.volumes` or `disk.model_roots` is set. Every path comes from the
configuration; the program knows none.

```yaml
disk:
  volumes:                  # filesystems to watch
    - {name: root, path: /, min_free_gib: 60}          # warn and refuse below this
    - {name: cold, path: /mnt/cold, min_free_gib: 100}
  model_roots:              # directories that hold models: <root>/<model>/<variant>/...
    - {name: models, path: /models}
    - {name: cold-models, path: /mnt/cold/models, volume: cold}   # volume: optional, see below
  scan_minutes: 15          # 1 to 1440: the full size scan; free space is read on every poll
```

Names are letters, digits, `.`, `_` and `-` (at most 32) and are unique within their list; a path
is absolute and clean, without control characters (a space or a quote is fine: every path is
quoted where it is used); `min_free_gib` is 0 to 100000. `scan_minutes` defaults to 15; written as
0 it is refused. The daemon refuses to start with a bad block.

A volume can be absent: a removable disk that is mounted by hand or by the desktop, with no
`fstab` entry. Every volume is therefore checked to be a mount point, not just a path that
exists (an unmounted path would report the free space of the filesystem above it). `/` is always
one. A model root may name the volume it lives on with `volume: <name>` (it must be one of
`disk.volumes`); while that volume is not mounted the root is not scanned. A root without
`volume` is always scanned.

### What is read, and how

Two reads, both through the machine's command channel (the local shell or SSH; the fake machine
for tests), behind the vendor-neutral port `domain.DiskReader` (`Free` and `Scan`).

- **Free space**, on every poll of the runner (`runner.idle_poll`), cheap, cached:
  `df -B1 --output=size,used,avail -- PATH` for each volume. The paths are single-quoted words in a
  fixed script (`'` becomes `'\''`), and df's answer carries no path, so no file name can confuse
  the parser. A volume that cannot be read has status `unknown` and no numbers. Before the `df`,
each volume other than `/` is checked with `findmnt -n -o TARGET --mountpoint PATH` (or
`mountpoint -q PATH` where `findmnt` is missing), quoted the same way. A path that is not a
mount point has status `not_mounted`: no numbers, no warning, no error. When it is mounted
again the next poll shows it, and its model roots are scanned at once.
- **The scan**, every `scan_minutes` and on demand: for each model root, under
  `nice -n 19 ionice -c3 timeout -k 10 600`, so it never competes with a model load or a
  benchmark and never runs past 10 minutes:
  `du -b -0 --max-depth=2` (the size of the root, of each model directory and of each variant
  directory), `find -mindepth 1 -maxdepth 2 -type d -printf '%T@\t%P\0'` (the age of those
  directories: the time something was last added or removed directly in them, not the newest
  file inside), `find -type f -name '*.incomplete' -printf '%s\t%T@\t%P\0'` (every partial) and
  `find -type d -name .cache -prune -exec du -b -s -0` (the size of each `.cache` directory).
  Records end with NUL, so any file name, newlines included, is read back as it is. The first
  scan runs when the daemon starts, unless a scan from the last `scan_minutes` is kept.

The scan does not take a lane: it is light IO at the lowest priority, and a model fetch must be
able to run while it measures what the fetch is writing. It runs in a goroutine of its own, one at
a time: a rescan while one runs is answered with "already scanning", and neither the runner nor
the free-space reading waits for it. Its result is cached in memory with its time and kept in the
store (the setting `disk_scan`), so a restart of the daemon shows the last scan at once. A scan
that fails keeps the earlier result and reports the error; the next try is due after the
interval.

### What is shown

`GET /v1/disk`, `nexus disk [--rescan] [--json]` and the MCP tool `disk_status` give the same
answer; every size is in bytes:

```
{"enabled": true,
 "volumes": [{"name", "path", "size_bytes", "used_bytes", "free_bytes", "min_free_bytes", "min_free_gib",
              "status": "ok" | "low" | "unknown" | "not_mounted", "error"}],
 "model_roots": [{"name", "path", "total_bytes", "error",
                  "models": [{"name", "bytes", "newest", "variants": [{"name", "bytes", "newest"}]}],
                  "partials": {"count", "bytes", "cache_bytes", "largest": [{"path", "bytes", "mtime"}]}}],
 "read_at": "...",
 "scan": {"at", "seconds", "scanning", "error"},
 "scan_minutes": 15}
```

Models and variants are largest first. A volume is `low` when its free space is below
`min_free_gib`, `unknown` when it could not be read. `partials` counts the `*.incomplete` files
under the root and their bytes, the bytes of every `.cache` directory, and lists the ten largest
partial files with their path relative to the root. (A `.cache` directory is also listed as a
variant of its model, so hidden bytes are not left out of the model's size.) `POST /v1/disk/scan`
starts a scan and answers 202 with the status (`scan.scanning` is true until it ends); `nexus
disk --rescan` starts one and waits for it; the MCP tool takes `rescan: true` and returns at once.
With nothing configured `enabled` is false.

`nexus status` and `GET /v1/queue` carry a `disk` list (`name`, `free_bytes`, `min_free_bytes`,
`status`) for the compact line on the queue page.

### The free-space guard

A step can say how much it will write:

```json
{"tool": "model_fetch", "args": ["--repo", "ORG/MODEL"], "disk": {"volume": "root", "expect_gib": 120}}
```

`volume` is a name from `disk.volumes` and `expect_gib` a number from 0.1 to 100000; anything else
is refused when the job is submitted, validated or dry-run (a daemon without volumes refuses the
field). Before such a step starts, in either lane, the daemon reads the volume's free space then
(not the cache) and refuses the step when

    free - expect_gib < min_free_gib

The step is not started: it fails with error code `disk_low` and the job's `error_detail` says, for
example, "root: 180 GiB free, the step expects 120 GiB, which would leave 60 GiB, below the 100
GiB minimum". The later steps are skipped, the job fails, and the usual restore happens. Exactly the
minimum left is allowed. A step without `disk` is never checked. If the volume cannot be read the
step is refused with the code `disk_unreadable`: the guard cannot say the step is safe. If the
volume is not mounted the step is refused with the code `disk_unavailable` and the detail
"cold: not mounted at /mnt/cold" (the later steps are skipped and the job fails as for `disk_low`). A step that
runs does not stop when the disk fills later; the guard is before the start, and the warning below
is during.

### Warning

Whenever a volume's free space falls below its minimum, one ntfy message is posted on the default
topic at priority 4: `nexus disk low: root 44 GiB free, minimum 60 GiB` (the body has `volume`,
`free_bytes` and `min_free_gib`). A volume that stays low, or goes lower, posts nothing more. It
posts again only after the volume has recovered (free space at or above the minimum) and fallen
again; a reading that fails changes nothing. The warning state is kept in the store, so a restart
of the daemon does not repeat a warning. The queue page shows the volume in the warning colour as
long as it is low.

### Tiering

With `disk.tiering` set the daemon moves models between the fast models disk and cold storage
itself. It is off unless `enabled` is true.

```yaml
disk:
  volumes:
    - {name: fast, path: /, min_free_gib: 100}
    - {name: cold, path: /mnt/cold, min_free_gib: 10}
  model_roots:
    - {name: models, path: /models, volume: fast}
    - {name: cold-models, path: /mnt/cold/models, volume: cold}
  tiering: {enabled: true, fast_root: models, cold_root: cold-models, settle_min: 15}
```

`fast_root` and `cold_root` are names from `model_roots`; each must name a `volume`, and the two
must be on different volumes (the fast volume's `min_free_gib` is the floor, the cold volume's the
room that must be left there). It applies to the engines whose `models_root_host` is the fast
root, and to the steps whose `disk` names the fast root's volume. Two more keys:

- `settle_min` (default 15): a unit with any file changed in the last this many minutes is never
  retired (a download that still writes is not copied half done).
- `keep` (default none): paths under the fast root that are never retired, mapped to units by the
  same rule. The baseline server's models are not known to the daemon, so name them here. A path
  that is absolute or has `..` is refused by `config check`.
- `mount_command` (default none): an argv, run once with no shell and a 60 second limit when the
  cold volume is not mounted, after which the volume is looked at again. It runs as the daemon's own
  user: `sudo` is refused. Without it nothing is ever mounted.
- `stall_min` (default 10) and `min_mib_s` (default 10): a local copy or check of a unit (the copy
  to or from cold storage on this machine, and the read-back of the copy for its sums) that reads
  nothing for `stall_min` minutes, or runs longer than the unit's bytes at `min_mib_s` MiB/s (at
  least 30 minutes), is killed; its temporary files are dropped, the move is recorded as skipped
  with the reason, and a retire goes on to the next unit. Copies and checks run at `nice 19` and
  best-effort IO priority 7, so other IO on the disk slows them but never starves them.

- **A unit** is what moves. A file directly under a root is a unit. Inside a top-level directory
  each sub-directory is a unit (a variant) and each loose file is a unit; a top-level directory
  that holds only files is one unit. The shards of a split GGUF set (`name-00001-of-00006.gguf` and
  the rest) are one unit wherever they sit, so a set is never split between the disks. Hidden entries
  (names that start with `.`, such as `.cache`) are never units and never moved. A job's needs are
  paths: the values of the engine's `model_flags`, `env_path_vars` and `config_path_keys` (the config
  base merged with the job's), and the job's `models_dir` and extra mounts. A path maps to the unit
  that holds it: a path to one shard inside a variant directory is that variant; one shard of a
  loose set is the whole set. Cold storage holds only what was retired to it, so a loose file
  retired from a folder whose variants stayed on the fast disk would look there like a folder of
  files only: units are always named as the fast disk makes them, and a unit is looked up in cold
  storage (or by a peer) by that name, so such a file moves, and comes back, on its own.
- **Retire.** When a step's disk check would fail on the fast volume, units move to cold storage,
  least recently used first, until it passes. Nothing moves otherwise: retiring is demand-driven,
  with no idle sweep (the unit list in the disk status shows the order it would follow). "Used" is the time a job that needed the unit last
  started or ended (kept in the store); a unit no job has used has its newest file's change time
  as its last use, so a fresh download is not retired first. A unit is never retired when a job that
  has not ended needs it (pending, installing, running, paused, collecting or restoring, in either
  lane; the job holds its engine state's settings), or when a file in it changed within
  `settle_min`. What cold storage already has of the unit is compared with the fast copy and never
  replaced: if the same, it is not copied again (the move's `copied_bytes` is 0 then, and its
  seconds are those of reading the sums); if different, the unit stays. If not enough can be
  freed the step fails with `disk_low` as before, and the detail says what was retired, how many
  units jobs need, and what was not moved and why.
  After a unit is skipped, the next one is the least recently used unit whose size alone closes the
  remaining gap, and plain least-recently-used order only when none does. A retire takes the move
  lock one unit at a time, so a stage waits for at most the unit under way, and a stage whose models
  are all on the fast disk does not wait at all. When the fast volume reaches the target while a
  unit is copied or checked (something else freed space), that move stops, its temporary files are
  dropped and the retire ends satisfied. A job's `run.staging` shows the phase (`step`: `copying`,
  `verifying`, `placing`) with `done_bytes` of `total_bytes` for that phase (a copy counts only the
  files cold storage lacks), and each unit logs a line when it starts (free, needed, target) and
  when it ends (the seconds of each phase).
- **Cold storage that is absent.** A removable disk that is mounted by hand may be away. When the
  cold volume is not mounted (and `mount_command` is unset, or ran once and did not help), a step
  that needs room and a job that needs a model from cold storage fail with `disk_unavailable` and a
  reason; nothing is removed from the fast disk and nothing is mounted. A model that is on the fast
  disk needs no look at cold storage.
- **Stage.** Before a job's server is touched, the units its engine needs are looked for on the
  fast disk. One that is only in cold storage is copied back (cold storage keeps its copy), retiring
  others first when the fast disk lacks the room (needed units are kept). One that is on neither
  disk fails the job with `model_missing` and the detail names the paths; a copy that fails its
  check fails it with `tier_failed`. In every case nothing was restarted. The time spent is not
  the job's running time.
- **The manifest.** Beside each model folder in cold storage, `<cold root>/<model>.sha256.json`
  (a root-level file has one named after the file; the shards of a set at the root share the one
  named after the first shard) keeps the checks:
  `{"files": {"<path in the model folder>": {"sha256": "<hex>", "size": <bytes>}}, "links":
  {"<path>": "<target>"}, "model": "<name>", "nocow": ["<directory>"], "schema": 1, "tool": "nexus"}`.
  The shape is that of the operator's own model store (`"tool": "model_store"`), which nexus reads
  and extends: a move changes only the entries under its unit, keeps every other entry, the links,
  the hidden `.cache` entries (never used) and fields it does not know, and sets `tool` to `nexus`.
  It is written atomically (a temporary name, then a rename) and may be up to 16 MiB; one over that
  is not written and the move says "manifest over 16 MiB". A manifest that cannot be read is never
  overwritten: the unit stays where it is. `nocow` lists the directories (relative to the model
  folder, `.` for the folder itself) that have the no-copy-on-write attribute.
- **Checking.** On a retire the source is read once: the copy and the sha256 are made from the
  same read, then the copy is read back and compared with those sums. On a stage the sums are the
  manifest's when it has every file of the unit at the size cold storage has (the source is then
  read once, by the copy); otherwise they are made while the source is read. The destination is
  always checked against those sums, never against what the copy tool says. A retire deletes the
  only fast copy, and a corrupted copy would go unseen with size alone, hence sha256.
- **No copy on write.** A directory with the attribute (`chattr +C`, which must be set before data
  is written) is recorded in the manifest on a retire (`lsattr`). On a stage the directories are
  made and marked first, then the files copied. A file system without the attribute is skipped
  quietly.
- **Order and safety.** Each file is copied to `<name>.nexus-tmp`, checked, and only then
  renamed to its final name, which is never replaced (a file already there with the same sums is
  accepted). On a retire the manifest is written, then each original is renamed to
  `<name>.nexus-del` and removed, so a stop between the steps leaves a model on both disks,
  never on neither. At start-up, before any job starts, the daemon resolves what a stop left: a
  temporary copy is removed, a `-del` is removed when cold storage has the file and put back when
  nothing else has it (and logged), and what a copy command from a peer left in the staging
  directory `.nexus-stage` is removed; a cold volume that is not mounted is only looked at, never
  mounted, then. Moves run one at a time, through the machine's command channel with `nice` and
  `ionice`, and a job's cancel is read between units, not in the middle of a copy.
- **What is shown.** While a job prepares its models it stays `installing` with `run.staging`
  (`phase: preparing`, a `text`, the unit, `done_bytes` and `total_bytes` of the copy under way); the
  job's `run.moves` lists each move (`unit`, `direction` `retire` or `stage`, `bytes`, `seconds`,
  `why`, `copied_bytes`, and `skipped` for a retire that did not go through). `copied_bytes` is what
  the move copied: all of `bytes` for a stage, and for a retire 0 when cold storage (here or on a
  peer) held every file of the unit already, so no data crossed and only the sums were compared,
  or less than `bytes` when it held some; it is absent for a move that did not go through and in
  moves recorded before it was kept. `nexus disk`, the job's lines in the CLI, the Disk tab and
  the job view say "nothing copied: cold storage held it already" (or how much was copied) when it
  is less than the unit. Each move posts a notice at priority
  3 (`nexus model retired to cold storage: <unit> (N GiB)`). `GET /v1/disk`, `nexus disk`
  and `disk_status` carry `tiering` (the roots, `settle_min`, whether a mount command is set, and
  the last 20 moves).

**What a job needs.** A job names its models in the engine's flags, variables or config (relative to the engine's models root, or as its container or the host sees the path), or, for the baseline server and inline server blocks, in any flag or environment value that is an absolute path: a container path under `baseline.container_models` (default `/models`) is taken to `baseline.models_root_host` plus the rest, and what is then under the fast root is a unit's (a host path under the fast root maps directly; anything else, a model on another disk, is ignored). Set `baseline.models_root_host` (and `container_models` if it is not `/models`) when tiering is configured; without it the Disk tab and the log say that container paths are not mapped. The same mapping to units is used for the pin (a queued or running job's units are never retired), for staging a model back, and for last use. A unit's last use is the end of the latest job that loaded it (now, while one runs), read from the job history, and the file times only when no job has used it. `keep` entries are relative to the fast root, or absolute inside it; one that matches no unit is shown as a warning in the disk status, on the Disk tab and in the log.

**Retiring is demand-driven.** With tiering on, a unit is retired only when a step's disk check on the fast volume would fail (and only as many as it takes); there is no idle settle that moves models in the background. `settle_min` only keeps a unit with a file changed lately from being retired.

**Preview before enabling.** With `disk.tiering.enabled: false` but `fast_root` and `cold_root` set, `GET /v1/disk`, `nexus disk` and the Disk tab show a read-only preview: each unit on the fast root with its size, last use (a job's, else its newest file), why it would be kept (needed by a job, `keep`, changed within `settle_min`) and the order in which tiering would retire the rest. Nothing is moved, copied or removed. The same unit list, pins (a job needs it, a peer holds it for staging, `keep`, a file changed lately) and retire order show while tiering is on, too, in `GET /v1/disk`, `nexus disk`, the MCP `disk_status` and the Tiering panel, so the live order can be checked; there `preview` is false and retiring still happens only when a step's disk check would fail. A unit's `on_cold` says cold storage already holds every file of it with the same sizes; with `cold_peer`, that is read from the peer's listing (`GET /v1/tier/units`), and when the peer cannot be asked, or its cold storage is not mounted, `on_cold` is `null` (unknown) and a warning says why ("cold storage on store could not be asked: ..."); it is `null` too when a cold root here cannot be read. The list is reused for 10 seconds, and made again after any move.

#### Staging from a peer

One machine may hold the cold disk (or a fast disk with more models) for several. A machine lists
the peers it may stage from in `disk.tiering.sources`, and a machine that holds models lets its
peers read them with `disk.tiering.serve`. Both sides name each other in `peers.list`, and the
serving side's `peers.accept_workers_from` must hold the address of the machine that asks: the
calls are answered only to those addresses (the address of the connection, never a header).

```yaml
# the machine that holds the models
disk:
  tiering: {enabled: true, fast_root: models, cold_root: cold-models, serve: [cold]}
peers:
  accept_workers_from: [10.9.0.2]

# the machine that needs them
disk:
  tiering:
    enabled: true
    fast_root: models
    cold_root: cold-models
    sources:
      - peer: store                      # a name of peers.list
        root: cold                       # the peer's cold or fast root
        timeout_min: 720                 # the longest one unit may take (default 720)
        stall_min: 10                    # killed when the staging directory stops growing this long (default 10)
        copy: [rsync, -a, "--files-from={files_from}", "--partial", "{peer_host}:{src_root}/", "{dst_root}/"]
peers:
  list:
    - {name: store, url: "http://store:8080", link: 10.9.0.1}   # the link, when set, is {peer_host}
```

- **Order.** When a model a job needs is not on the fast disk, this machine's cold storage is
  asked first, then each source in the order written. A source that cannot be asked is noted; when
  no source has the model, the job fails with `disk_unavailable` naming the sources that did not
  answer if there were any, else with `model_missing`. When a copy from one source fails its check,
  the next source that has the unit is tried; when all fail the job fails with `tier_failed` and
  the reason of each.
- **The peer only reads.** The peer's daemon answers `GET /v1/tier/units` (the units of the roots
  it serves, with their file sizes; a root whose volume is not mounted is named in `unavailable`
  and lists nothing, and a model a job needs from it fails with `disk_unavailable`, "<peer>'s cold
  storage is not mounted", never `model_missing`; no mount command runs for a peer), `GET /v1/tier/manifest`, `POST /v1/tier/sums` (it reads the
  named files of the served roots, and only those, when there is no manifest to check against) and
  `POST /v1/tier/holds` (with its heartbeat and `DELETE`). Every write and every check is made on
  the machine that stages.
- **Holds.** Before it copies, the destination asks the peer to hold the unit. A held unit of the
  peer's fast root is not retired while the copy runs; the destination renews the hold every 30
  seconds and the peer drops it after two minutes without one. Holds are in the peer's
  `GET /v1/disk` (`tiering.holds`) and on its Disk tab ("held by <address> for staging"), so an
  operator sees why a unit is not retired. They are kept in memory: a restart of the peer drops
  them, and a copy that was running then fails its check rather than going unseen.
- **The command.** `copy` is an argv with no shell, run as the daemon's own user (`sudo` is
  refused), one copy at a time. Variables in its words: `{peer_host}` (the peer's `link`, else the
  host of its `url`), `{src_root}` (the root's path on the peer), `{dst_root}` (a staging directory
  `.nexus-stage/<id>` under the fast root, hidden, made first, with the no-copy-on-write
  attribute on the directories the manifest names), `{files_from}` (a file that lists the unit's
  files, one a line, relative to both roots) and `{unit}`. The files the command leaves are renamed
  to their temporary names, checked against the manifest's sums (or the sums the peer read), and
  only then put in place: the check never trusts what the command says. The staging directory is
  removed whatever happens.
- **Limits.** `timeout_min` is the longest one unit may take; the command's whole process group is
  killed when it passes, when the staging directory stays the same size for `stall_min`, when the
  hold is lost, and when the peer stops answering heartbeats (three in a row). The staging
  shows on the job as before (`run.staging`, bytes copied).
- **`{peer_host}`** is the peer's `link` in `peers.list` when it has one, otherwise the host of its
  `url`. The same rule holds for the copy commands of `sources`, `cold` and `accept_into`.

#### Cold storage on a peer

A machine's cold storage may be another machine's cold disk. The machine without the disk names
the peer in `disk.tiering.cold` instead of `cold_root`; the peer takes its retires with
`disk.tiering.accept_into`. Every copy runs on the machine that owns the disk it writes to: the
peer copies a unit from this machine's fast root with its own command and checks it, and this
machine removes its copy only after the peer says it holds the unit.

```yaml
# laptop: its cold storage is on store
disk:
  tiering:
    enabled: true
    fast_root: models
    serve: [fast]                      # store copies from here, and holds the unit while it does
    cold:
      peer: store
      copy: [rsync, -a, "--files-from={files_from}", "{peer_host}:{src_root}/", "{dst_root}/"]   # to stage back
peers:
  accept_workers_from: [192.0.2.1]     # where store's calls come from
  list:
    - {name: store, url: "http://store:8377", link: 192.0.2.1}

# store: holds the cold disk and takes laptop's retires
disk:
  tiering:
    enabled: true
    fast_root: models
    cold_root: cold-models
    serve: [cold]                      # laptop stages back from here
    accept_into:
      - peer: laptop
        from: [192.0.2.2]              # where laptop's calls come from (the connection's address)
        copy: [rsync, -a, "--files-from={files_from}", "{peer_host}:{src_root}/", "{dst_root}/"]
        timeout_min: 720
        stall_min: 10
peers:
  accept_workers_from: [192.0.2.2]
  list:
    - {name: laptop, url: "http://laptop:8377", link: 192.0.2.2}
```

- **Who asks.** The peer knows the machine that asks by `from` alone: the addresses its calls come
  from, in the syntax of `peers.accept_workers_from`, each of which must also be in that list. The
  peer's `url` and `link` are not used for this (a call that comes through a bridge on the peer has
  a source address of its own). `config check` refuses an entry without `from`, a `from` address
  that is not in `peers.accept_workers_from`, and two entries that share one.
- **A retire.** At a step's disk check, as before, laptop reads the unit's files on its fast disk
  for their sha256 and sends them to store (`POST /v1/tier/intakes`). store compares what its cold
  storage has of the unit (never replaced; the same files are not copied again, and both machines'
  moves then have `copied_bytes: 0`), checks its own
  `min_free_gib`, and runs its `copy` against laptop's fast root (`{peer_host}` is laptop's link in store's `peers.list`, else the host of its url;
  `{src_root}` laptop's fast root, `{dst_root}` a staging directory under store's cold root) while
  it holds the unit on laptop. The files are checked against laptop's sums, never against what the
  command says, put in place and recorded in store's manifest. laptop asks how it stands every few
  seconds (`GET /v1/tier/intakes/ID`); when store says it holds the unit, and no file of it changed
  on laptop meanwhile, laptop removes its copy in the usual two steps.
- **Time.** A unit is read twice on laptop (for the sums, then by the copy command) and once more
  on store after the copy (its check). On a disk of about 150 MB/s a 300 GB unit takes some 35
  minutes to copy and as long again to check, and the step waits for it.
- **One move at a time.** store takes a unit only while it moves nothing else; otherwise it
  refuses at once (busy) and laptop leaves the unit. While store takes a unit its own stages and
  retires wait behind it, as they do behind a local retire. Two machines whose cold storage is on
  each other work, one move at a time: a retire to a peer that is busy leaves that unit.
- **Failures.** When store cannot be asked, or its cold storage is not mounted, the step fails with
  `disk_unavailable` and nothing moves. A unit store refuses (busy, a different copy, below its
  minimum, an unreadable manifest) or whose copy or check fails stays on laptop, and the step fails
  with `disk_low` naming store's reason, as a local retire does. store's `timeout_min` and
  `stall_min` end a copy as for a stage-in. The stall guard watches the files grow, so a copy
  command must not preallocate them (rsync's `--preallocate`). When store no longer knows the move
  (it restarted) or does not answer three times in a row, laptop stops waiting, cancels it, and the
  unit stays; store cancels a move laptop stopped asking about for two minutes. A unit store took
  but laptop did not remove is found in store's cold storage at the next retire and only removed.
- **Restarts.** Moves in progress are kept in memory. At start-up store removes what a copy it was
  making left in its staging directory. laptop resolves a removal it had begun against store's
  cold storage; when store does not answer then, the files are left and resolved before the next
  move.
- **Stage.** store's cold root is the first source a unit is staged from, as a peer source.
- **What is shown.** laptop's moves say `retired to store's cold storage` (`peer` in the move),
  and its disk status has `cold_peer`. store's moves have `direction: intake` and the peer, and its
  `GET /v1/disk`, `nexus disk` and Disk tab list the units it is taking in
  (`tiering.intakes`: state, bytes copied, and once done `copied_bytes`).

### The page

The **Disk** tab, beside States, has a card per volume with a usage bar and the minimum marked
(a low volume is in the warning colour), and for each model root a table of models, largest first,
that opens to the variants, with sizes right-aligned. Each root has a "Partials" line (count, bytes
and `.cache` bytes) that opens to the ten largest partial files and is highlighted when the
partials exceed 1 GiB. "Rescan" starts a scan; the last scan's time and duration are shown. The
queue page has a compact line with each volume's free space, in the warning colour when low, that
links to the tab. The tab has no delete action. With tiering on it also has a Tiering panel: the two roots,
what the daemon does by itself, and the last 20 moves (a retire that did not go through in the warning
colour, with the reason). A job view shows a note "Preparing the models before the server starts" with the
bytes copied while its models are staged, and a "Models moved" panel with each move made for the job.

The **Usage** tab, after Disk, shows the machine-hours report (see "Usage: machine hours"): tiles for
the range (busy, idle by reason, daemon down, not recorded, both utilization figures, energy when a probe
is set), a bar and a table per day for the main lane and for the background lane (approximate records
hatched, `~` in the tables), the longest idle stretches, busy time by owner and by job kind, a table per
week, 7, 14 and 30 day presets and a date range, a machine selector when the ledger holds more than one
machine, and links to the report and the raw intervals as CSV. A job's own kind is a badge in the queue and
history and a fact in its view, and the Submit page has a Kind field that edits the document.

Metrics: `nexus_disk_free_bytes{volume}`, `nexus_disk_partials_bytes{root}`,
`nexus_disk_scan_seconds` and `nexus_disk_low_refusals_total` (see "Metrics"). Tiering has no metric of its own: its moves are in the log, the notices and the job records.

## Usage: machine hours

The daemon keeps a ledger of how the machine's time was used, as it happens, in its database. Every
lane (the main lane, and each background slot) is always in exactly one interval, so the
intervals of a lane follow each other with no gap and no overlap. An interval is **busy**
(`install`, `step`, `wait_resource`, `collect`, `restore`, `worker` (a peer's lease holds the lane), `paused_hold`: a paused job that still holds the
server; `setup`: a background job before its first step; `state_change`: a state is installed with no job; `restore` is also used, with no job, when the baseline is put back while the queue is idle),
**idle** with the reason (`idle_empty`, `idle_paused`, `idle_halted`, `idle_reserved`, `idle_unknown`) or
**down** (`daemon_down`: the daemon was not running). Each row has the machine, lane, slot, job, owner,
step, tool, the job kind, the server, its start and end and where it came from. A change closes one
interval and opens the next at the same instant, in one transaction, and a heartbeat every
`usage.heartbeat_seconds` bounds what a crash can lose: after a crash the open interval is closed at the
last heartbeat, marked approximate, and the time up to the restart is `daemon_down`. A clean stop and start
record the down time exactly. Rows carry a `machine` column (`machine.name`), and lanes are keyed by
machine, lane and slot, so another machine's ledger can be added to the same database.

**Reports** (`nexus usage`, `GET /v1/usage`, the Usage tab, the `usage_summary` tool) sum the ledger
per day and per week and lane in the zone `usage.timezone`; a day is cut exactly at local midnight and
sums are of whole milliseconds. Two utilization figures are given: busy over the whole time (down time
and unrecorded time in the denominator), and busy over busy plus idle (what the lane did of the time the
daemon watched). Down time is its own column. Time no interval covers (before the ledger began) is
`unrecorded`. Figures that rest on approximate rows are shown apart (`approx_*`, a `~` in the page and
the command line). The background lane's capacity is its slots times the time, so its utilization is per
lane, not per slot. `paused_hold` and `wait_resource` count as busy and are shown as parts of it.
Taking a job's engine down is a `restore` interval of that job, so the next job's `install` covers only
bringing up its own server. The ledger keeps every interval, however short (down to a millisecond); the
Usage tab's list of idle stretches hides those under a minute unless its filter is changed, and the totals
always count every millisecond.
Busy time is also given by owner and by job kind; busy time with no job (a state or the baseline
installed, a restore) is the owner and kind `overhead`. Raw rows: `nexus usage intervals`, `GET
/v1/usage/intervals` and the `usage_intervals` tool, as JSON or CSV (UTC and local times, seconds,
class, source, `approx` and why).

**Kinds.** `usage.kinds` maps a kind to the tools whose time counts under it; a tool in no list is
`other`. A job may set its own `"kind"` (`--kind` on `add` and `validate`, the Kind field on the
Submit page): all of its machine time counts under it instead of its tools' kinds. A job's kind must be
one of `usage.kinds`, `other` or `verify`; the daemon never assigns `verify`, it is a label a person may use.

**Idle alert.** When the main lane has been idle with nothing to run for `usage.idle_alert_minutes`
(default 60, 0 is off) one notification is posted, and one more when work returns. A paused or halted
queue and a reservation are not idle for this purpose: nothing is posted for them.

**Energy.** Set `usage.energy_probe` to an absolute program (no shell) that prints one JSON line,
`{"energy_uj": N, "energy_range_uj": M}`: the machine's cumulative energy counter in microjoules and the
value at which it wraps (other fields are ignored). It is run off the job path with a timeout
(`energy_probe_timeout_s`, default 10) at every change of the ledger and every `energy_sample_minutes`
(default 10, at most 30: a counter at 200 W can wrap in about 22 minutes, and a wrap between two readings
is counted once, from the range). Readings are stored with their time. The machine's energy per day and week is
computed from the readings alone, with the edges taken at the nearest reading (within 5 seconds) or interpolated
and then marked approximate. A main-lane interval's energy is the counter's change between its edges, taken
at the readings nearest to them; with none near an edge it has no energy and is marked partial. **The
background slots share the machine's one counter, so energy cannot be separated per lane: only main-lane
intervals carry energy, and by-owner and by-kind energy counts the main lane only.** A probe that fails
costs readings, never a job. Prometheus counters: `nexus_lane_seconds_total{machine,lane,class,kind}`
(added when an interval ends) and `nexus_machine_energy_joules_total{machine}`.

**Backfill.** `nexus usage backfill` (and once, by itself, the first time a daemon starts with a
ledger) rebuilds history from before the ledger from the job records. It can only use what a record says:
a job's start and end, each step's last start and end, the install time, waits for resources and, for a job paused now,
when it was paused. Every row it writes is approximate and says why. It never overlaps another record: where
two claim the same time the shorter one wins and the other is cut around it, and what no record explains
(pauses of jobs that went on, the time between jobs, whether the daemon was running, state changes: only
their moment is logged) is `idle_unknown`, never busy. The time after a job's last step is `collect`
(collecting and restoring are not told apart). A lane is filled only up to its first live row; rows of any
other source are never changed; the result is checked to tile before it is kept and rolled back if it does
not; running it again replaces only its own rows.

## Metrics: joining other telemetry with a job

`GET /metrics` on the daemon's listener answers in the Prometheus text format. Its purpose
is joining: the machine's other telemetry (package power, temperatures, memory, Gufo's own
metrics) is already in Prometheus, and these series say which job, step and span was
running at any moment. It is on by default; `metrics.enabled: false` turns it off. It is
served on the scheduler's listener only (port 8377), from a registry of the scheduler's own:
the VM service on port 9600 serves no `/metrics`, so the two never share a series. Like the
rest of the API it has no login, and it shows only what `status` shows.

Scrape it like any other target (the Prometheus configuration is not part of this project):

```yaml
scrape_configs:
  - job_name: nexus
    scrape_interval: 15s
    static_configs:
      - targets: ["<test-machine>:8377"]
        labels:
          machine: <test-machine>   # the same label your other series of this machine carry
```

**Join keys.** Each has the value 1 and exists only while it is true; when it stops being
true the series ends (it is not left at 0), so a join gives nothing outside the job.

| Metric | Labels | Present |
|---|---|---|
| `nexus_job_running_info` | `job_id`, `owner`, `step`, `step_index`, `tool`, `subcommand`, `server_sha`, `server_kind` (`baseline`, `variant` or `stopped`), `image` (the first 12 digits of the image id; empty when not known) | while a job runs |
| `nexus_span_running_info` | `job_id`, `step`, `span` | while the tool's `progress.json` names its current unit |
| `nexus_installed_info` | `kind` (`baseline`, `variant`, `state`, `foreign`), `state` (a state's name, else empty), `sha` (12 characters) | always |
| `nexus_build_info` | `version`, `revision` | always |

The job's id is in `job_id`, not `job`: Prometheus gives every scraped series a `job` label
of its own (the scrape job's name) and would rename ours to `exported_job`.

**Gauges.**

| Metric | Labels | Notes |
|---|---|---|
| `nexus_up` | | 1 when the queue's state could be read for this scrape |
| `nexus_queue_jobs` | `state` (`pending`, `running`, `paused`) | |
| `nexus_queue_paused`, `nexus_queue_halted` | | 0 or 1 |
| `nexus_queue_run_fraction` | | absent when the queue has no work |
| `nexus_queue_eta_seconds` | | absent when there is no estimate |
| `nexus_job_started_timestamp_seconds` | `job_id` | Unix time |
| `nexus_job_fraction` | `job_id` | absent when the tool does not report progress |
| `nexus_guard_min_mem_available_bytes` | `job_id` | the running job's memory guard limit |
| `nexus_step_started_timestamp_seconds` | `job_id`, `step` | Unix time |
| `nexus_step_progress_done`, `nexus_step_progress_total` | `job_id`, `step` | from `progress.json` |
| `nexus_step_stalled` | `job_id`, `step` | 1 while the running step's progress is stalled (see "Stalled steps"), 0 while it moves; absent when the step reports no progress; main and background jobs |
| `nexus_step_min_mem_available_bytes` | `job_id`, `step` | least available memory seen in the step |
| `nexus_mem_available_bytes` | | the guard's last reading; absent while no step runs |
| `nexus_resource_ready` | `resource` | 1 ready, 0 not ready; absent while not looked at |
| `nexus_builds` | `state` (`running`, `pending`) | build jobs; with builds only |
| `nexus_builds_held` | `reason` (`none`, `quiet`, `memory`, `main_memory`) | 1 for why the build lane holds its pending builds |
| `nexus_memory_claimed_bytes` | `what` (`main`, `builds`, `kept_workspaces`, `reserved`, `free`) | the memory as the claims see it; with a memory block only |
| `nexus_memory_capacity_bytes` | | `memory.capacity_gib` |
| `nexus_resource_waiting_jobs` | `resource` | jobs that wait for it |
| `nexus_resource_wakes_total`, `nexus_resource_keepalives_total` | `resource`, `outcome` (`ok`, `exit`, `error`) | counters |
| `nexus_resource_ready_timeouts_total` | `resource` | waits that ended without the resource ready |
| `nexus_notifications_pending` | | |
| `nexus_disk_free_bytes` | `volume` | free space of a watched volume (`disk.volumes`) as last read; absent while the volume cannot be read or is not mounted |
| `nexus_disk_mounted` | `volume` | 1 when a watched volume is a mount point, 0 when it is not mounted; absent while it cannot be read |
| `nexus_disk_partials_bytes` | `root` | bytes of unfinished downloads (`*.incomplete`) under a model root, as of the last scan; absent before the first scan and while the root cannot be scanned |
| `nexus_disk_scan_seconds` | | how long the last full scan took |

**Counters** (they start at 0 when the daemon starts; use `rate` or `increase`).

| Metric | Labels |
|---|---|
| `nexus_jobs_finished_total` | `outcome` (`done`, `failed`, `cancelled`) |
| `nexus_steps_finished_total` | `tool`, `outcome` (`ok`, `failed`, `yielded` and so on) |
| `nexus_spans_finished_total` | `tool` |
| `nexus_server_restarts_total` | `outcome` (`ok`, or a code such as `health_timeout`) |
| `nexus_server_restart_seconds` | a histogram of the time until Gufo answered after a restart |
| `nexus_guard_trips_total` | `reason` (`memory`, `unreadable`) |
| `nexus_notifications_total` | `outcome` (`delivered`, `failed`, `dropped`) |
| `nexus_server_log_events_total` | `event`, `reason` (Gufo's log counts, added when a job ends) |
| `nexus_reservations_total` | `end` (`time`, `grace`, `cancelled`, `unused`): the reservations of the main lane that ended (see "Reserving the main lane") |
| `nexus_disk_low_refusals_total` | | steps not started because their volume would be left below its minimum (see "The free-space guard") |
| `nexus_server_journal_captures_total` | `outcome` (`ok`, `truncated`, `error`): the saves of the server's journal (see "Server journal") |

Plus the client library's `process_*` metrics. The Go runtime's metrics are not exported.

**Rules.** Label values are ids only: job ids, step and span names, tool names, short
sha256, state names and outcome codes, checked by the rule the span reader uses; anything
else is left out. No notes, arguments, flag text, paths, host names or addresses. Series
that carry a job's id exist only for the running job, so the number of series does not grow
with the number of jobs; history is in the counters. One exception keeps short jobs
visible: a job that started and ended between two scrapes is shown for up to 30 seconds
after its end (two scrape intervals), unless a scrape already saw it running.

**PromQL.** `PKG_WATTS` stands for your package power series, for example
`rate(node_rapl_package_joules_total[1m])`.

Shade a panel while a job runs: add a Grafana annotation query (or a state-timeline panel)
on

```
nexus_job_running_info
```

with `{{job_id}} · {{step}}` as the text: the series exists exactly while the job runs.
For a mark at each start only, use `time() - nexus_job_started_timestamp_seconds < 30`
(true for the first 30 seconds of a job), and the same with
`nexus_step_started_timestamp_seconds` for steps. `changes()` does not work here: each
job is a series of its own.

Join any metric with the running job, step and span. Join on the `machine` label, which
the scrape job below gives every series of this daemon, so that a second machine's
telemetry is never matched with this machine's job:

```
PKG_WATTS * on(machine) group_left(job_id, step, span) nexus_span_running_info
```

If your other series carry no `machine` label, `on()` works as long as one daemon is
scraped:

```
PKG_WATTS * on() group_left(job_id, step, span) nexus_span_running_info
```

(use `nexus_job_running_info` and `group_left(job_id, step, tool)` when the tool
reports no spans). The result has samples only while a span runs, and carries its labels.

Average package power per span, over the last six hours:

```
avg by (job_id, step, span) (
  avg_over_time(
    (PKG_WATTS * on(machine) group_left(job_id, step, span) nexus_span_running_info)[6h:15s]
  )
)
```

and the energy of each span in joules is the same with `sum_over_time(...) * 15`.

## REST API

The daemon listens on the address in `listen` (default `127.0.0.1:8377`), or on each address
when `listen` is a list. The command line
and the MCP tools use the same operations, so plain HTTP works too. `/docs` shows the full
API; `/openapi.json` is the schema.

```
POST /v1/jobs                  submit (the job document is the body)
POST /v1/jobs?dry_run=true     check, render, and where it would land; stores nothing
POST /v1/jobs/validate         check only
POST /v1/jobs/render           the variant unit and its diff
GET  /v1/jobs?state=&owner=&limit=&offset=
GET  /v1/jobs/{id}             state, step results, log counts, results path, spans
GET  /v1/jobs/{id}/execution-attempts   each execution of the job, its phases and how well each time is known; whoever reads the job reads it
GET  /v1/jobs/{id}/render      the unit this job installs and its diff
GET  /v1/jobs/{id}/steps/{step}/log?tail=&offset=&bytes=&raw=&follow=   a step's log (outputs.serve; see "Reading job outputs")
GET  /v1/jobs/{id}/files?path=             a directory of the job's results, or what one file is (outputs.serve)
GET  /v1/jobs/{id}/files/content?path=&tail=&offset=&bytes=&raw=&decompress=   one file (outputs.serve)
GET  /v1/jobs/{id}/engine-log?tail=        the engine's journal while its engine runs (outputs.serve)
POST /v1/jobs/{id}/cancel      an isolated job too (its submitter or node:admin; see docs/kata.md)
PUT  /v1/jobs/{id}/priority    {"priority": N}
POST /v1/jobs/{id}/move        {"to": "top|bottom|before|after", "ref": "OTHER"}
POST /v1/jobs/{id}/requeue
GET  /v1/queue                 paused, halted, what is installed, current job, step and guard reading, seq
GET  /v1/queue/order           pending jobs in run order, with restart_before
GET  /v1/changes?since=N&wait=S   long poll: answers when seq differs from N, or after S seconds (at most 60)
POST /v1/queue/pause | resume
GET  /v1/queue/reservation     {"reservation": {...}} or {"reservation": null}
POST /v1/queue/reservation     {"owner","minutes","grace_minutes","hold_background","note"}: reserve the main lane (see "Reserving the main lane")
DELETE /v1/queue/reservation   cancel it; {"ended": {...}}; 404 when there is none
POST /v1/queue/unhalt          clears the halt; the answer is the queue state with message (what the runner does first)
GET  /v1/claims                the room for one more job in each memory pool, the build slots and the pending jobs (see "Placing a job")
POST /v1/claims                the same for one job (the body): checked as a submit would, with what it would claim here; stores nothing
GET  /v1/disk                  the watched volumes, the models and the partials (see "Disk"); sizes in bytes
GET  /v1/usage                 the machine-hours report (from, to, machine, format=json|csv; see "Usage: machine hours")
GET  /v1/usage/intervals       the raw ledger rows (from, to, machine, lane, slot, limit, offset, format=json|csv)
POST /v1/usage/backfill        rebuild the history from the job records
GET  /v1/resources             the resources tools require and the jobs that wait for them (see "Resources: hosts that sleep")
POST /v1/disk/scan             start a scan of the model roots now (202); 409 "already scanning" while one runs
GET  /v1/job-format
GET  /v1/states?limit=&offset= states in name order, with default, installed, and what each renders to
GET  /v1/states/{name}         one state with its unit, sha256 and diff against the baseline
PUT  /v1/states/{name}         {"description": "...", "server": {...}}   create or replace
DELETE /v1/states/{name}
POST /v1/state/apply?name=N&when_idle=false   without name: the baseline unit
POST /v1/state/default?name=N  without name: no default
POST /v1/state/import?replace=false   {"states": [...], "default": "N"}
GET  /v1/state/changes?limit=  the log of state changes, newest first
GET  /v1/engine-states?limit=&offset=   engine states, each with its last check and the queued jobs made from it
GET  /v1/engine-states/{name}  PUT {"description", "server"} creates or replaces; DELETE removes (jobs keep their settings)
POST /v1/engine-states/{name}/verify   check the engine's rules, the directories and the image now
POST /v1/engine-states/{name}/resolve  {overrides}: what a job gets from the state, the command line, problems and warnings
POST /v1/worker/leases        a peer's lease on this machine's main lane (from accept_workers_from only; see "A job on two machines")
GET  /v1/worker/leases/{id}   its state; POST .../heartbeat renews it, DELETE releases it, GET .../journal is the worker's journal
GET  /v1/peers                the peers in the configuration with their health, and whether writes pass (see "Machines")
     /v1/peers/{name}/v1/...   the peer's own /v1/ API, forwarded: GET and HEAD, other methods only with peers.allow_write
GET  /v1/health
GET  /metrics                  Prometheus metrics (text format); see "Metrics"
GET  /ui/                      the web page; /ui/health says whether the page was built in
```

To follow the queue without polling: read `seq` from `GET /v1/queue`, then call
`GET /v1/changes?since=<seq>`. It answers `{"seq": M, "changed": true}` as soon as anything
changes (a job submitted, started, finished, moved; a step started or finished; pause, halt),
or `changed: false` when the wait runs out. `seq` starts from the clock when the daemon
starts, so a value from before a restart also answers at once.

## MCP

Add this to a Claude Code session's `.mcp.json`:

```json
{
  "mcpServers": {
    "nexus": {
      "command": "nexus",
      "args": ["mcp"],
      "env": {"NEXUS_SCHEDULER__URL": "http://<test-machine>:8377"}
    }
  }
}
```

`nexus mcp` relays MCP between the agent and the daemon. The tools run in the daemon,
with the same checks as the REST API.

With a `machines.yaml` (see "Several machines") one bridge serves every machine, and the entry
needs no `NEXUS_SCHEDULER__URL`: every tool takes an optional `machine` argument (a name from the file;
the default machine when left out), and one more tool, `machines`, lists them with their health
(up or down and why), the queue state, the labels and the daemon's version. Instead of `machine`,
a tool takes `selector` (the same syntax; it must match exactly one machine, and the error names
the several), and `machines` takes it to list only the matches. A machine that is down is an error
of that call, not of the bridge, and the other machines keep answering. The first call for a
machine opens its MCP session. With `--url`, or without the file, the bridge serves one daemon
and the tools are unchanged.

| Tool | What it does |
|------|--------------|
| `job_format` | Describes the job document: fields, allowlisted tools, limits, defaults |
| `job_validate` | Checks a job without queueing it |
| `job_render` | Shows the unit a job would install and its diff against the baseline |
| `job_submit` | Checks a job and queues it; `dry_run: true` only says where it would land; through the bridge, `place: true` chooses the machine |
| `job_list` | Lists jobs; filter by state and owner |
| `job_get` | One job: state, step results, exit codes, log counts, results path, spans |
| `job_log` | A step's log, capped (answers only with outputs.serve on; see "Reading job outputs") |
| `job_files` | Lists a directory of a job's results, or says what a file is (outputs.serve) |
| `job_file_read` | Reads a text file of a job's results, capped (outputs.serve) |
| `build_submit` | Queues a build job: profile, ref, repo or url, params (see "Builds"); through the bridge, `place: true` chooses the machine (see "Placing a job") |
| `job_artifacts` | Lists a build job's artifacts with their sizes and sha256 (builds.serve_artifacts) |
| `job_engine_log` | The last lines of the engine's journal while its engine runs for the job (outputs.serve) |
| `job_cancel` | Cancels a pending or running job |
| `job_pause` | Pauses the running job: at the end of its current unit, or at once; holding the server or yielding it |
| `job_resume` | Resumes a paused job, or takes back a pause that has not taken effect |
| `job_reprioritize` | Changes a pending job's priority |
| `job_move` | Moves a pending job within its priority level |
| `job_requeue` | Queues a failed or cancelled job again as a new attempt |
| `queue_status` | Paused or halted, what is installed, the current job and step |
| `queue_order` | Pending jobs in run order, with a mark where the server restarts |
| `queue_wait` | Waits (at most 50 seconds) until the queue changes |
| `queue_pause` | The runner finishes the current job, restores the baseline, waits |
| `queue_resume` | Resumes a paused queue |
| `queue_reserve` | Reserves the main lane for one owner for a while (`owner`, `minutes`, `grace_minutes`, `hold_background`, `note`) |
| `queue_unreserve` | Cancels the reservation |
| `resources_status` | The resources tools require (state, last check, wake and keepalive without any output) and the jobs that wait for them |
| `usage_summary` | The machine-hours report of a range: busy, idle (by reason) and down seconds per day, week and lane, the time no record covers, the approximate part, both utilization figures, busy time by owner and job kind, and the machine's energy |
| `usage_intervals` | The raw ledger: one row per interval of a lane, paged |
| `disk_status` | The watched volumes (free space against the minimum), the models on disk by size, and the unfinished downloads; `rescan: true` starts a scan |
| `state_list` | Lists the states (paged), the default, what is installed, and the newest state changes |
| `state_get` | One state: edits, rendered unit, sha256, diff, slots and context |
| `state_set` | Creates or replaces a state |
| `state_remove` | Removes a state (refused while it is the default, installed or about to be applied) |
| `state_apply` | Switches the model server to a state now, or when the queue next empties |
| `state_set_default` | Designates the state the machine returns to when the queue's work ends, or none |
| `engine_state_list` | Lists the engine states (paged) with their last check |
| `engine_state_get` | One engine state: settings, version, last check, queued jobs made from it |
| `engine_state_set` | Creates or replaces an engine state |
| `engine_state_remove` | Removes an engine state (jobs made from it keep their settings) |
| `engine_state_verify` | Checks an engine state now: rules, directories, image |
| `engine_state_resolve` | What a job gets from a state with overrides, without queueing |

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

1. Takes the next pending job in the queue's order (see `priority` above). If the server
   already runs that job's configuration, it does not restart it.
2. Otherwise it writes the variant unit, restarts the server and waits for `/health`. If the
   server does not come up, the job fails, the baseline is restored and the next job runs.
3. Runs the steps one after another. A step that exits with an error is recorded and the
   next step still runs. A guard trip, a time limit or a cancel stops the job. A step whose
   tool exits with one of its `yield_exits` stops the job too, but parks it to be resumed (see "A tool
   that asks to be run again").
4. Counts `capture_refused` and `snapshot...` log lines by reason, and `byte_capacity`
   lines, in the server's journal for the time the job ran, and saves that journal, compressed,
   in the job's results directory on the machine (see "Server journal").
5. Posts to ntfy: job started, each finished span, each finished step, job finished. A
   failure posts at priority 4. Posts wait in the database until ntfy takes them: a post
   that cannot be delivered is kept and tried again, first after 30 s, then at growing
   intervals up to 15 min, for 72 hours; then it is dropped with an error in the log. The
   log names the cause of every failure as a class (`name_not_resolved`, `http_status_403`,
   `connection_refused`, `timeout`, ...), never the URL or the host. The queue state has
   `notifications_waiting` and `notifications_cause`, and the page shows them. `nexus notify test` posts a test
   message to the default topic now and prints what happened.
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

  `unhalt` clears the halt and answers with a `message` (the queue state, and the same
  `message` in the CLI's second line) that says what the runner does first, from the halt's
  code: a failed GPU clock restore (`gpu_clocks_restore`) is retried first, and the queue halts
  again if it fails again; a baseline that did not verify (`restore_sha_mismatch`,
  `restore_health`, `restore_props_mismatch`) is restored first (by the next install, or when the
  queue goes idle); otherwise the queue goes on with the next job ("the queue continues with job
  ID"), or says that it is empty or that a paused job holds the main lane. A paused queue
  says that nothing runs until it is resumed. `unhalt` with nothing halted answers "nothing was
  halted".
- **Nothing from a job reaches a shell unchecked.** Flag names must match `^--[a-z0-9-]+$`,
  values `^[A-Za-z0-9_./:=,+-]+$`, image tags `^[0-9]+\.[0-9]+\.[0-9]+$`. Volume host paths
  must be under an allowed directory with no `..`. `--host` and `--port` cannot be changed.
  A locally built image is named by the daemon's configuration and a tag that matches a
  configured pattern; it is never pulled. `[Service]` settings and companion units are
  allowlisted by name, and a setting's value
  must match the rule for that setting (no spaces, no line breaks).
  The unit travels as base64. Tools are started with an argument list, never through a
  shell. The checks are in one place, so REST, MCP and command-line input get the same ones.
- **Private data stays local, unless you opt in.** ntfy posts, API results and MCP results hold
  numbers, booleans and short ids only; every other string from experiment output is dropped.
  The daemon's log holds ids, states and numbers (and, for a read of output, the job, the path
  and the byte count, never the content). The tools' own output stays in the step log under the
  results directory. The one exception is the switch `outputs.serve` (off by default): turning
  it on exposes the text of step logs, result files and the engine's journal to anyone who can
  reach the listen address, because the API has no login. Read "Reading job outputs" before you
  turn it on. ntfy never carries output text, with the switch on or off.

Error codes on a job: `image_missing`, `model_missing` (a model the job's engine needs is on neither disk, see "Tiering"), `tier_failed` (a model could not be copied back), `install_sha_mismatch`, `service_failed`,
`health_timeout`, `props_mismatch`, `step_failed`, `guard` (memory), `guard_unreadable`
(memory could not be read), `timeout`, `cancelled`, `invalid_job`, `crash_not_resumable`,
`too_many_resumes`, `companion_stop` (a companion unit did not stop), `image_absent` (a
locally built image is not in the machine's store), `server_not_stopped` (the model server
did not stop for a job that runs with it stopped). On a step: `gpu_clocks_mismatch` (the clocks did not
read back as asked) and `gpu_clocks_apply` (the helper failed); the step did not run; `yield_limit` (the
tool asked to be run again more than `limits.max_tool_yields` times; also the error of the job, which ends there). The saved server journal has its own error codes in `run.server_journal.error`, which never fail the job: `journal_failed`,
`zstd_missing`, `zstd_failed`, `write_failed`, `clock_unreadable`. Halt codes: `foreign_unit`, `backup_sha_mismatch`,
`backup_read_mismatch`, `restore_sha_mismatch`, `restore_health`, `restore_props_mismatch`,
`companion_restore` (a companion unit did not start again), `gpu_clocks_restore` (the GPU clocks could
not be put back), `remote_error` (the test
machine could not be reached).

## Layout

The code follows the service patterns in [docs/go-service-patterns.md](docs/go-service-patterns.md): ports in
`internal/domain`, adapters in `internal/infra`, one composition root in `cmd/daemon`. The entry
point is the repository's `main.go`; its `cmd/` mounts this tree's commands (`cmd.Mount`) and
runs `cmd/daemon` beside the VM service in `nexus daemon`.

```
cmd/                     command wiring: Mount, daemon, mcpbridge (one machine or all), client verbs
internal/labels/         machine labels and label selectors (Kubernetes syntax, standard library only)
internal/client/         the REST client, the name resolver, machines.yaml and the fan-out over machines
internal/config/         configuration (koanf) and XDG paths
internal/domain/         types, job rules, unit rendering, result cleaning, ports
internal/service/        the job service and the runner
internal/infra/sqlstore/ the store: the statements both databases run
internal/infra/sqlite/   the SQLite database and its migrations
internal/infra/postgres/ the PostgreSQL database, its leader lock and the records of cloud steps
internal/infra/storetest/ the conformance suite both databases pass
internal/infra/httpapi/  REST handlers, and the peer proxy
internal/infra/mcp/      MCP tools
internal/infra/machine/  the test machine: local and SSH forms of one adapter, and a fake
internal/infra/gpu/      GPU clocks adapters: external, fake, none
internal/infra/gufo/     the model server's /health and /props
internal/infra/notify/   ntfy, a file sink, and the outbox
internal/infra/steprun/  experiment tools as subprocesses
internal/infra/results/  span files, and the confined reader of a job's results (outputs)
web/                     the web page (SolidJS and Voidable; Vite builds web/dist, embedded with -tags ui)
tests/e2e/               end-to-end tests (their own module)
```

## Tests

```
mise exec -- go test -p 2 ./...                           # from scheduler/, about 20 seconds
mise run scheduler:test:e2e                               # tests/e2e: builds the root nexus
mise run scheduler:test:web                               # the page in Chromium (after mise run build)
```

The tests never contact a test machine. A local directory stands in for it, a small Python
mock server stands in for Gufo, and the machine adapter's commands (both the local and the
SSH form) run with a scratch home directory and stub `systemctl`, `journalctl`, `zstd` and `podman`
(`testdata/`). The end-to-end tests build the repository's `nexus`, run `nexus daemon` as a
subprocess with the VM service off (`NEXUS_VM_ENABLED=false`), and drive it over REST, the
command line and `nexus mcp`. Scratch files go
to `$TMPDIR`.

## License

Apache License 2.0. See `../LICENSE`.
