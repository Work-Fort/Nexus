---
name: nexus-cli
description: Connect the nexus CLI to a daemon, authenticate with key files or mTLS without exposing secrets, select machines, and get JSON output.
---

# The `nexus` CLI

One binary has the daemon and its clients. Its top-level help groups the commands:

- **VM commands**: `vm`, `console`, `drive`, `device`, `network`, `template` (see the `nexus-vms` skill).
- **Scheduler commands**: `add`, `build`, `status`, `node`, `admin` and others (see `nexus-jobs`).

The two groups find the daemon in different ways. `--help` on any command is authoritative.

## Choose the daemon

By default both groups use `http://127.0.0.1:8377`.

| | VM commands | Scheduler commands |
|---|---|---|
| Flag | `--addr URL` | `--url URL`, `--machine NAME` or `-l SELECTOR` |
| Environment | `NEXUS_ADDR` | `NEXUS_SCHEDULER__URL` |
| Then | `daemons` list, `listen` in the configuration | `machines.yaml`, `daemons` list, `scheduler.url` |

```sh
export NEXUS_ADDR=https://nexus.example.com:8377
export NEXUS_SCHEDULER__URL=https://nexus.example.com:8377
nexus vm list
nexus status
```

`nexus daemon stop`, `restart` and `reload` are scheduler commands but find the daemon like the VM commands
(`--addr`, `NEXUS_ADDR`, the `daemons` list, then `listen`), unless `--url`, `--machine`, `-l` or
`NEXUS_SCHEDULER__URL` names one. They never use `scheduler.url`.

`NEXUS_DAEMONS` (comma-separated URLs), or `daemon:` / `daemons:` in a client configuration file, works for both
groups. With several URLs the CLI takes the first healthy one:

```yaml
# .nexus/config.yaml in the working directory or a parent, or ~/.config/nexus/config.yaml
daemons:
  - https://node-a.example.com:8377
  - https://node-b.example.com:8377
identity: my-agent
```

`nexus export` and `nexus import` ignore all of these and use plain HTTP to the configured `listen` address. Use
`nexus vm export` and `nexus vm import` for a remote or TLS daemon.

## Authenticate without exposing secrets

Never put a token or key on the command line: other processes can read it, and it ends up in shell history and logs.
The CLI has no flag for a raw token, only for file paths. It looks for a token in this order:

1. `--credentials-file PATH`, `NEXUS_CREDENTIALS_FILE` or `NEXUS_TOKEN_FILE`.
2. `NEXUS_TOKEN` (prefer a file).
3. `identities/<name>` in each `.nexus/` directory from the working directory upwards, then in
   `$XDG_CONFIG_HOME/nexus/`. The name is `--identity`, `NEXUS_IDENTITY`, `identity:` in that directory's
   `config.yaml`, or the only file there.

Create a key locally and give an administrator only its fingerprint:

```sh
nexus key generate --identity my-agent       # .nexus/identities/my-agent, mode 0600; prints the SHA-256
nexus key fingerprint .nexus/identities/my-agent
nexus admin key register --identity my-agent --sha256 FINGERPRINT --ttl 720h   # the administrator
```

Keep `.nexus/identities/` out of version control, and never print a key file.

### Mutual TLS

Name PEM files with flags or, better, the environment. Both command groups use them:

```sh
export NEXUS_CLIENT_CERT=/path/to/client.pem
export NEXUS_CLIENT_KEY=/path/to/client-key.pem
export NEXUS_CA_CERT=/path/to/ca.pem
nexus vm list
```

The flags are `--client-cert`, `--client-key` and `--ca-cert`. A certificate and its key must be given together.

## Several machines (scheduler commands)

`machines.yaml` next to the configuration file lists the daemons:

```yaml
default: head
machines:
  - {name: head, url: "https://node-a.example.com:8377", head: true, labels: {role: head}}
  - {name: worker, url: "https://node-b.example.com:8377", labels: {role: worker}}
```

```sh
nexus machines                      # names, labels and health
nexus status --machine worker
nexus list --machine all            # "all": only list, status, usage and resources
nexus list -l role=worker           # label selector
nexus node status -l role!=head     # other commands need exactly one match
```

- Selectors take Kubernetes syntax: `role=head`, `role!=head`, `role in (a,b)`, `role notin (a,b)`, `role`, `!role`;
  a comma means AND. Quote selectors with spaces, parentheses or `!`.
- `-l` can't be combined with `--machine` or `--url`. VM commands have no `-l`; use `--addr`.
- With no target given, `nexus add` and `nexus build` go to the machine marked `head: true`.

## Output for scripts

- VM commands that print data take `--json`: `nexus vm list --json`, `nexus vm get web --json`.
- Many scheduler commands take `--json`, such as `nexus list --json`, `nexus machines --json` and
  `nexus node status --json`. `nexus status` doesn't; `nexus wait` always prints JSON.
- Errors go to stderr with a non-zero exit code.

## Check the daemon's configuration

```sh
nexus config path                   # which file is used
nexus config init                   # write a commented starter file
nexus config check                  # validate the scheduler: section before starting the daemon
nexus config check --json           # ok, enabled, warnings, info, paths, listen, listen_all
```

`nexus config check` is for the daemon's host. A client with only connection settings doesn't pass it, and needn't.
Keys of the `scheduler:` section can be set as `NEXUS_SCHEDULER__` plus the key, with `__` between levels.

## Health

`GET /v1/health` is the scheduler's health and needs no credentials. `GET /health` is the VM service's (see
`nexus-vms`). `/docs` on the scheduler's listener shows the HTTP API.
