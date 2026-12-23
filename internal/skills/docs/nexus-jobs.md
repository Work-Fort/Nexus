---
name: nexus-jobs
description: Queue and follow Nexus scheduler jobs and builds, fetch artifacts, use leases, control nodes, and manage the authorization policy.
---

# Jobs, nodes and policy

These commands need a daemon with the scheduler on (`scheduler.enabled: true`). See the `nexus-cli` skill for choosing
the daemon with `--url`, `--machine` or `-l`.

## Builds

The operator defines build profiles. A job picks a profile, a repository, a ref and parameters:

```sh
nexus format                                # the daemon's profiles, their parameters and limits
nexus build rust-release main --repo tool-a --param package=cli --owner my-agent
nexus wait --job JOB_ID --seconds 600       # until done, failed or cancelled; prints JSON
nexus status JOB_ID                         # steps, commit, artifacts, or why it waits
nexus logs JOB_ID --tail 100                # latest step; add a step's name or number for another
nexus artifacts JOB_ID                      # names, sizes and sha256
nexus artifacts JOB_ID --out ./dist         # download, each checked against its sha256
```

- `--repo` is a name from the profile; `--url` is a repository URL that the profile's patterns allow. For
  `nexus build`, `--url` is therefore never the daemon's address: use `--machine`, `-l` or `NEXUS_SCHEDULER__URL`.
- `--after JOB_ID` waits for another job. `--place` picks the machine with the most room.
- The owner defaults to `$USER`. Give `--owner` your identity if your permissions are limited to your own jobs.
- Logs and files need `outputs.serve` on the daemon, artifacts `builds.serve_artifacts`; otherwise they answer 403.
- A build job document may name an `output_sink` (Proto `JobOutputSink`): `{"type":…,"target":…,"output_names":[…]}`. `type` is a registered sink type and `target` is read only by that type; a missing or empty `target`, an unknown type or a target its type refuses is a 400 on submit. Each output name is an artifact path or a directory of artifacts (files keep their path below it). After the last step succeeds, the daemon uploads them to the sink before the job ends `done`; the receipt `sink_receipt` (`{type, ref, digest}`, Proto `OutputSinkReceipt`) is in `GET /v1/jobs/{id}` and in `job.finished`. A refused or unreachable upload fails the job with `output_upload_failed` and the sink's detail in `error_detail`.
  - Sink type `web-bundle`: uploads the outputs to Combine (`builds.combine_bundle_url`) as one web bundle, for the job's `owner`. The daemon presents the client certificate of `builds.combine_bundle_tls` (`cert_file`, `key_file`, optional `ca_file`) when set, else its own mTLS certificate (`auth.mtls`). `target` is `<project_id>/<app_id>`, each matching `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`. An optional `workfort-bundle.json` at the bundle root holds the launch metadata (`WebBundleLaunch`; defaults: `index.html`, the app ID as title). The receipt's `ref` is `<project_id>/<app_id>@<source_sha>` and `digest` is Combine's bundle digest.
    - The job's `owner` must be a typed owner: exactly `user:<oidc subject>` or `agent:<principal id>`, both parts non-empty. An unprefixed owner (`my-agent`) or another kind (`team:x`) is a 400 on submit that names this rule; it is sent to Combine as its typed `owner` (`UploadOwner`).
    - A caller whose `build:submit` comes from a `job_scope` rule doesn't choose the owner: it comes from its authenticated identity, `user:<subject>` for a person signed in by OIDC and `agent:<subject>` for a certificate or other principal. Leave `owner` out (or give exactly that value, or your bare subject); naming any other owner is a 403. A caller without a job scope (for example Flow) may name any owner in the typed form.

## Cloud builds

A profile with `runtime: cloud:<pool>` runs its steps as one task in a cloud pool instead of on a node. Pools live in
the daemon's config store (`GET` and `PUT /v1/config/cloud_pools`); the provider today is AWS Batch. A node with pools
gets the labels `cloud=true` and `cloud.pool.<name>=true`, so `place.selector` can route jobs to it.

- A stager init container fetches the staged source; the main container runs the steps in the profile's image and
  uploads results and artifacts. When the main container never ran, the init container's log is appended to the
  step's log, and the provider's error becomes the step's error detail.
- The image's `ENTRYPOINT` is kept (AWS Batch on ECS can't override it), so profile images need no `ENTRYPOINT`, or one
  that ends in `exec "$@"`. The pool check reports this as a note.
- The profile's `retries` rerun an attempt that ended with `cloud_interrupted` (the provider reclaimed it),
  `cloud_capacity`, `cloud_staging` or `cloud_lost`, as a new task. Failed steps, timeouts, `claim_exceeded` and
  image, secret, limit or credential errors are never retried. `nexus status JOB_ID` lists the attempts.
- Step logs carry on where they were after a daemon restart.
- Cloud tasks don't appear in the machine-hours ledger (`nexus usage`); cloud usage is kept apart.

## Jobs from a document

```sh
nexus format --tools                        # tools a job may run, and their flags
nexus validate job.json
nexus add --dry-run job.json                # check, and say where it would land; stores nothing
nexus add job.json                          # "-" reads standard input
```

```json
{"id": "bench-1", "owner": "my-agent", "labels": {"team": "perf"},
 "steps": [{"tool": "my_tool", "args": ["--quick"]}]}
```

## Follow and control the queue

```sh
nexus status                                # the queue, and what runs
nexus list --state running,pending --json
nexus list --owner my-agent --label team=perf
nexus order                                 # pending jobs in run order
nexus files JOB_ID                          # the job's results directory
nexus cancel JOB_ID
nexus requeue JOB_ID                        # a failed or cancelled job again, as a new attempt
nexus reprioritize JOB_ID 10                # -100 to 100, higher first
nexus move JOB_ID top                       # within its priority
nexus pause-job JOB_ID --now                # builds can only be paused with --now
nexus resume-job JOB_ID
```

`nexus pause`, `nexus resume` and `nexus unhalt` act on the whole queue. Wait with `nexus wait`, not with a loop over
`nexus status`.

## Leases and reservations

- **Reservation:** keeps the main lane of a machine for one owner. Running jobs aren't touched.

  ```sh
  nexus reserve --owner my-agent --minutes 60 --note "benchmark run"
  nexus reserve                             # show it
  nexus reserve --cancel
  ```

- **Worker lease:** a job that spans two machines leases the other machine's main lane. The daemon asks for it, renews
  it and releases it. `nexus status JOB_ID` shows the peer and the lease's state. Don't call `/v1/worker/leases`
  yourself: it answers only to configured peers.
- **Remote device lease:** see `nexus-vms`.

## Nodes

Node commands act on the daemon you are connected to; pick another with `--machine` or `-l`.

```sh
nexus node status                           # cordon, taints, consensus, memory lending
nexus node telemetry                        # memory, swap, load, disks
nexus node logs --source daemon --lines 200
nexus node cordon                           # no new workloads; running ones continue
nexus node uncordon
nexus node drain                            # cordon, and report what would be evicted or waited for
nexus node drain --evict --to node-b        # also migrate containers and evict preemptible jobs now
nexus node taint dedicated=gpu:NoSchedule   # replaces all taints
nexus node taint                            # clears them, except for "ephemeral"
nexus node lend                             # lend part of the desktop memory reserve to preemptible jobs
nexus node reclaim                          # restore the reserve; cancels the jobs using lent memory
```

- Taint effects are `NoSchedule`, `PreferNoSchedule` and `NoExecute`.
- `nexus node taint` sets the complete list, so read the current one with `nexus node status --json` first.
- After maintenance, undo a drain with `nexus node uncordon`.
- `lend` and `reclaim` only move memory between the desktop and preemptible jobs on an interactive node (`interactive.lend_memory_gib`, default half the desktop reserve). They don't decide whether the node takes ordinary jobs: use `cordon` for that.

## Authorization policy

The policy is a HuJSON document (JSON with comments and trailing commas). Its `nexus` rules grant capabilities such as
`vm:launch`, `vm:exec`, `build:submit` and `node:admin` to principals:

```json
{
  "groups": {"builders": ["my-agent"]},
  "nexus": [
    {"principals": ["group:builders"], "capabilities": ["build:submit"],
     "job_scope": {"build_profiles": ["rust-release"]}}
  ]
}
```

Check a policy offline, with expectations if you have them:

```sh
nexus policy check permissions.hujson
nexus policy check permissions.hujson tests.hujson
```

```json
{"tests": [{"username": "my-agent", "capability": "build:submit", "expect": "allow"}]}
```

Test fields: `name`, `username`, `groups`, `capability` or `method` + `path`, `vm` (`owner`, `tags`), `vms`, `cores`,
`memory_gib`, `storage_gib`, `gpu`, `allow_root`, `allow_do_not_reap`, `expect`. Unknown fields are errors.

The daemon keeps numbered, immutable revisions in its database. A new one applies at once, on every node when
consensus is on:

```sh
nexus admin policy get                      # add --raw for only the document
nexus admin policy history
nexus admin policy show 3 --raw
nexus admin policy set permissions.hujson --dry-run
nexus admin policy set permissions.hujson --comment "add builders" --expected-revision 3
nexus admin policy rollback 2 --comment "undo builders"
```

- Always give `--expected-revision`: the write fails with 409 if someone else changed the policy meanwhile. Use 0 when
  no policy is stored yet.
- A rollback stores the old document as a new revision; history isn't rewritten.
- These commands need an administrator's identity. A policy that doesn't validate is refused, and the active one stays.
