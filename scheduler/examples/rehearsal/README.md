# Rehearsing a job on two machines on one machine

Before the second machine exists, two nexus daemons on one machine can play both parts: a
**head** (its job and its model server) and a **peripheral** (the lease and the worker). The
worker is published on 127.0.0.1, so nothing leaves the machine. The worker's binary is
`ggml-rpc-server` in current llama.cpp (`rpc-server` in older versions; `peripheral.yaml` says
which). The README's section "A job on two machines" explains the lease; this is how to try it on one host.

What each daemon has of its own (the two files differ in exactly these keys of their `scheduler:` sections; both set `vm-enabled: false`, so neither runs the VM service):

| | head | peripheral |
|---|---|---|
| listen | 127.0.0.1:8377 | 127.0.0.1:8378 |
| state directory, database and lock file | `/var/tmp/nexus-rehearsal/head` | `/var/tmp/nexus-rehearsal/periph` |
| `machine.name` | `rehearsal-head` | `rehearsal-periph` |
| engine unit | `nexus-rehearsal-head-engine` | `nexus-rehearsal-periph-worker` |
| baseline backup file | `rehearsal-head.baseline` | `rehearsal-periph.baseline` |
| GPU clocks | off | off |

What they share, because it is one machine: the baseline model server and its unit (neither
touches it: `baseline.manage: false`), the image store, the container store, the models and
the GPU. Containers carry the name of the daemon that started them (the label
`nexus.instance`, its `machine.name`), so one daemon never takes the other's container for a
stray and sweeps it: give the two daemons different machine names, always. The metrics are
served on each daemon's own listen address, so there is no second port to clash.

## Why the head's engine runs on the host's network

The worker is published on 127.0.0.1, and the head's engine is told to reach it at the lease's link
address, which is 127.0.0.1 too. Inside a container on podman's own network, 127.0.0.1 is the
container itself: the first rehearsals pointed `--rpc 127.0.0.1:50052` at the head's own container,
llama-server logged `Failed to connect` and went on alone, and the job passed without the worker.
So `head.yaml` gives the head's engine `extra_run_args: ["--network", "host"]`: its loopback is the
machine's. (With a real second machine the link is an address of the private network, which a
container reaches without this; on one host with a worker published on an address of the host
other than loopback, the same holds.) The engine also has `worker.attached_when`, which fails the
start with `worker_not_attached` when its log says it did not take the worker, and the GPU needs
the `devices` and `extra_run_args` lines that both files carry as commented examples (for one kind
of GPU: replace them with what yours needs).

## Steps

0. **Never rehearse next to a production daemon that runs a job.** If the machine runs a
   production nexus daemon, pause its queue (`nexus pause`) and let its running job
   finish, or stop its engine (pause-job --yield) or the daemon itself, for the whole
   rehearsal. Upgrade it first and let it restart its engine, so that its containers carry the
   `nexus.instance` label (a container with no such label was started by an older
   version; the rehearsal configs set `machine.adopt_unlabeled: false`, so neither rehearsal
   daemon touches one).
   Both rehearsal configs also set `baseline.manage: false`: the rehearsal daemons never
   stop, restart or rewrite the baseline server or its unit, and refuse a job that would. Two
   daemons and a production one therefore cannot fight over it. The cost: stop the baseline
   server yourself before a rehearsal job (`systemctl --user stop gufo.service`; the head's
   engine uses its port and the GPU) and start it again afterwards.
1. Copy the files and fill in the CHANGE lines (the baseline's sha256 is the same in both, the
   server's URL, the image, the models directory, a tool):
   `cp -r examples/rehearsal ~/rehearsal && $EDITOR ~/rehearsal/*.yaml`
2. Check both: `nexus --config ~/rehearsal/head.yaml config check` and the same for
   `peripheral.yaml`. Neither warns about the worker's `127.0.0.1` publish.
3. Start the peripheral first, then the head, each in a terminal of its own (or as two user
   units): `nexus --config ~/rehearsal/peripheral.yaml daemon`, then
   `nexus --config ~/rehearsal/head.yaml daemon`.
4. Copy `machines.yaml` to `~/.config/nexus/machines.yaml` so that `nexus --machine all
   status` shows both. Each machine has a label (`role: head`, `role: peripheral`): `nexus -l
   role=peripheral status` talks to the peripheral, and the head's engine finds its worker by the
   same label (`peer_selector: "role=peripheral"`).
5. Submit a job on the head whose server block names the engine and the worker, for example
   `{"engine": "llama-rpc", "image_tag": "TAG", "flags": {"--model": "FAMILY/MODEL.gguf"},
   "worker": {"image_tag": "TAG"}}`. Give the job no `kind`: a kind must be one of `usage.kinds`
   of the configuration, `other` or `verify`, and the rehearsal configs list none.
6. Watch: the head's job waits for the peripheral's lane, the peripheral's queue shows the lease
   (`nexus --machine rehearsal-periph status`), the worker starts, then the head's engine.
   `nexus status JOB` prints the Worker line.
7. Try the failures: `nexus cancel JOB` (the lease is released at once), `pause-job --yield
   JOB` (the lease is released; `resume-job` takes a new one), kill and restart either daemon
   within the lease's `ttl_s` (the job goes on).

Not rehearsed by one machine: the link and the control path being different networks, and the
baseline server's lane being free on the peripheral while the head's engine runs: here you stop
the one baseline server by hand.
