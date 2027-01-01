# nexus-build: the image Nexus's checks run in as a cloud job

`ghcr.io/work-fort/nexus-build:<tag>` holds what `mise run ci:job` needs and nothing of
Nexus itself: the job brings the checkout. It is public and holds no secrets.

## Contents

- The toolchain `mise.toml` pins (Go, `golangci-lint`, Node, pnpm), installed by mise
  `2026.12.23` (checked by sha256) under `HOME=/home/builder`, with mise's shims first on
  `PATH`. A global mise config trusts any checkout path and carries the same tools, so the
  shims work inside and outside the checkout.
- `gcc` and the C library headers, for `go test -race`.
- `python3`: the scheduler tests run their mock inference server and fake step tools with it.
- A PostgreSQL server (19, from apt.postgresql.org), with no cluster of its own: `mise run postgres:with`
  starts a throwaway one.
- The Chromium build the scheduler web page's `@playwright/test` expects, in
  `~/.cache/ms-playwright`, and Chromium's system libraries.
- `git` (any checkout owner is a `safe.directory`), `curl`, `jq`, `make`, `xz`, `zstd`,
  `unzip`.

A cloud job's steps inherit only `PATH`, `HOME`, `LANG`, `TZ` and `SSL_CERT_*` from the
image, so everything is found through `PATH` and `HOME`; the image sets no other variable
the checks depend on.

The image sets no `USER`: the checkout is unpacked by the job's init container and must be
writable whoever owns it. As root, `postgres:with` runs the server as the `postgres` user
(initdb refuses root); Playwright starts Chromium without its sandbox either way. To check
as an unprivileged user, run with `--user 1000` (`builder`, who owns `HOME`).

## Tag

The tag is a content hash (`images/nexus-build/tag`) of:

- `mise.toml` and `mise.lock` (when there is one),
- `images/nexus-build/Containerfile`,
- the exact `@playwright/test` version in `scheduler/web/package.json` (the browser build
  depends on it; the version must stay pinned exactly).

The `nexus-build image` workflow (`.github/workflows/nexus-build-image.yaml`) runs when one
of those changes. On a pull request it builds the image and runs `ci:job` in it; on
`master` it also publishes `:<tag>` and `:latest`, unless `:<tag>` is already published.
Pin jobs to `:<tag>`, not `:latest`: a job whose `mise.toml` differs from the image's makes
mise download the missing tools at run time.

Build it locally with podman:

```sh
mise run build:nexus-build-image     # localhost/nexus-build:<tag>
```

## `mise run ci:job`

One step after another, never side by side:

1. `mise run check`: gofmt, `go vet`, a linux/arm64 cross-compile of every binary, `golangci-lint`.
2. `mise run scheduler:lint:web`: type-check the scheduler web page.
3. `go test -race -short` inside `mise run postgres:with`, so the PostgreSQL store
   conformance and drive-scope suites run (`REQUIRE_POSTGRES=1` turns their skip into a
   failure). When `NEXUS_DB` already names a `postgres://` database, that one is used.
   Everything but `scheduler/` runs first; the scheduler's packages, which wait on real
   time, follow two at a time (`-p 2`, as in `scheduler:test:unit`). The per-package limit
   is 20 minutes: under the race detector the slowest packages take 7–8 minutes on 4 CPUs.
4. `mise run scheduler:test:web`: build, then the Playwright walk-through.

The VM, btrfs, quota and nftables end-to-end suites need a real machine and stay in GitHub
CI.

`mise run postgres:with -- <command>` works anywhere a PostgreSQL server is installed: it
starts a cluster in a temporary directory on `127.0.0.1` and a free port, with trust
authentication and `fsync` off, exports `NEXUS_DB` and `REQUIRE_POSTGRES=1`, runs the
command, then stops the server and deletes the directory.

## Size

Measured on 2026-12-23 outside the image (4 CPUs via `taskset`, cold Go build cache,
PostgreSQL 18, total RSS of the `ci:job` process tree sampled every 0.5 s): **peak 2.9 GiB**,
reached in the race unit-test step (vet and lint stayed lower). That run stopped at the race
step, so the Playwright step is not in that number yet. The 4 vCPU / 8 GiB default job size
leaves more than 2x headroom. The `nexus-build image` workflow records the in-image peak
(`memory.peak` of the container's cgroup, 4 CPUs, 8 GiB cap) in each run's summary;
update this number from the first published run.
