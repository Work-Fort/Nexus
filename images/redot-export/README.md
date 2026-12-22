# Redot web export image (example toolchain image)

This is **one example toolchain image**: Redot is an engine like any other, packaged the
same way any static web build tool could be. No Nexus code path imports or depends on it.
The bundle helper it calls (`cmd/nexus-webbundle`, `pkg/webbundle`) is generic and indexes
the output of any static web build.

It turns a Redot project at an exact source commit into an immutable static web bundle:
the export files plus a file index and launch metadata in the shape of Combine's web
bundle types (`workfort.combine.v1.WebBundleFile`, `WebBundleLaunch`).

## Contents

- `redot` — the Redot editor for Linux x86_64 (run with `--headless`), version 26.3
  (`REDOT_VERSION`), from the official Redot GitHub release, checked by sha256.
- The `web_release.zip` and `web_nothreads_release.zip` export templates from the same
  release (checked by sha256), installed in `$XDG_DATA_HOME/redot/export_templates/<version>`
  (`XDG_DATA_HOME=/opt/redot/data`), where the editor looks for them. Nothing is downloaded
  at export time: run it with no network.
- `nexus-webbundle` — checks Combine's limits and path rules, writes the index and launch
  metadata (source: `cmd/nexus-webbundle`, `pkg/webbundle`).
- `redot-web-export` — the entry point. The image sets no `USER`: a build step's checkout
  is mounted as is (mode 0700, owned by whoever runs the daemon), so a fixed uid could not
  enter it. Started as root, the script drops to the checkout's owner with `setpriv`
  before doing anything else, so the editor runs unprivileged and every file it writes
  belongs to the workspace's owner.

To move to another Redot version, change `REDOT_VERSION` and both `*_SHA256` build
arguments in the `Containerfile` together (the sums are the release's asset digests).

## Build

```sh
mise run build:redot-export-image     # prints localhost/nexus-redot-export:<content hash>
```

The tag is a hash of the recipe, the entry script and the helper's sources
(`scripts/redot-export-hash.sh`), so an unchanged recipe is not rebuilt. Push the image to
a registry the build machines can pull and pin it by digest in the build profile (see
`scheduler/examples/redot-web-export.yaml`).

Each Nexus release also publishes the image (linux/amd64) to the project's container
registry, tagged with the release version and the same content hash. A release that does
not change the image's inputs reuses the image already published under that hash and
only adds the release tag. The release run's job summary lists the digest and a
ready-to-paste `image: "<image>@<digest>"` line for a build profile.

## Use

```
redot-web-export [--project DIR] [--preset NAME] [--out DIR] [--title T] [--cover PATH]
```

| Option      | Default          | Meaning |
|-------------|------------------|---------|
| `--project` | `/src`           | project directory (holds `project.godot` and `export_presets.cfg`) |
| `--preset`  | `Web`            | export preset name |
| `--out`     | `/artifacts/web` | output directory, emptied first; outside the project or under `<project>/nexus-out` (never a symlink, never a parent of the project) |
| `--title`   | `nexus-launch.json` | optional title in the launch metadata |
| `--cover`   | `nexus-launch.json` | optional path in the bundle of a PNG, JPEG or WebP cover |

It removes a stale `<project>/.godot` import cache, runs `redot --headless --import`, then `--export-release <preset> <out>/index.html`, then
writes `<out>/../web-index.json` (`{"files":[{path, sha256, size, media_type}]}`, beside
the bundle dir; it is not uploaded) and `<out>/workfort-bundle.json` (`WebBundleLaunch`:
`{entry_point, title, cover, controls}`, inside the bundle dir, where the uploader reads it;
it is not listed in the index and is not uploaded as a bundle file), both snake_case
ProtoJSON, and prints the bundle digest. It fails with a clear message when `export_presets.cfg` or the
preset is missing, the export fails or writes nothing, a path breaks Combine's rules
(UTF-8 NFC, `/` only, no `.`/`..`/empty segments, 1–1024 bytes), the output holds a symlink,
the export lacks `index.html`, `.js`, `.wasm` or `.pck`, the export already holds a
`workfort-bundle.json` at its root (the name is reserved for the launch metadata), a file is over 2 GiB, the bundle is over 2 GiB, or there are more than 256 files.

Launch metadata comes from `--title`/`--cover`, else an optional, generic
`nexus-launch.json` at the project root. Only the entry point is required; title, cover
and controls are optional and left empty when not given. The export packs the
project's images into the `.pck`, so a cover named this way is copied from the project into
the bundle at the same relative path (keep it at the project root when the build profile
collects `nexus-out/web/*`, which matches files only):

```json
{"title": "My App", "cover": "cover.png", "controls": [{"input": "Arrow keys", "action": "Move"}]}
```

Use a preset with thread support off (`variant/thread_support=false`): threaded exports need
cross-origin isolation headers on the page's origin.

## Test

- `mise run ci` runs the entry script against a fake editor and the index logic tests.
- `mise run e2e:redot` (opt-in, needs podman and network for the build) builds the image,
  exports `testdata/redot/minimal-2d` with no network, and checks that `index.html`, `.js`,
  `.wasm` and `.pck` exist and the index matches the files.
