# Exec Streaming Design

Approved design for feature #6 from `docs/remaining-features.md`.

## Summary

Stream command output from a running VM via Server-Sent Events. New
`POST /v1/vms/{id}/exec/stream` endpoint alongside the existing buffered
exec endpoint. Debug/convenience — not a CI pipeline.

## Runtime Interface

New method on `domain.Runtime`:

```go
ExecStream(ctx context.Context, id string, cmd []string, stdout, stderr io.Writer) (int, error)
```

The containerd implementation passes the caller-supplied `io.Writer` values
directly to `cio.WithStreams` instead of `bytes.Buffer`. Bytes flow from
containerd FIFOs into the writers incrementally. Returns the exit code when
the process exits.

The existing `Exec` method stays unchanged.

## VMService

New `ExecStreamVM` method validates the VM is running, then delegates to
`runtime.ExecStream`. Same validation as `ExecVM`.

## SSE Endpoint

`POST /v1/vms/{id}/exec/stream`

Same input as existing exec (`{"cmd": [...]}`). Response is
`text/event-stream` with three event types:

| Event type | Data | When |
|-----------|------|------|
| `stdout` | raw text chunk | Each write to stdout |
| `stderr` | raw text chunk | Each write to stderr |
| `exit` | `{"exit_code": 0}` | Process exits (final event) |

Example stream:

```
event: stdout
data: total 42

event: stderr
data: warning: something

event: exit
data: {"exit_code": 0}
```

Uses `sse.Register` from `huma/v2/sse`. Two `io.Writer` adapters convert
writes into SSE events. After `ExecStreamVM` returns, a final `exit` event
carries the exit code.

The existing `POST /v1/vms/{id}/exec` endpoint is unchanged.

Under a policy's `nexus` rules both endpoints, and the console, require the
`vm:exec` capability. `vm:launch` alone does not allow running commands, so an
identity that uses `nexus vm exec` needs `vm:exec`.

## Stdin, working directory, environment, timeout and caps

`VMService.ExecStreamVMWithOptions` and `Runtime.ExecStreamWithOptions` take
`domain.ExecStreamOptions`. No endpoint uses them yet; the two above are
unchanged.

- **Stdin** is copied until EOF, which closes the command's stdin while its
  output keeps flowing. If reading stdin fails, the command is killed, so it
  never takes cut-off input for complete input.
- **Timeout**: the command is killed and the result has `TimedOut`. When the
  caller's context ends instead, the call returns the context's error.
- **Killing** reaches the command itself. A child it left in the background is
  no longer waited for, but may run on inside the VM.
- **Caps**: more stdin than `MaxInputBytes` kills the command with
  `ErrExecInputLimitExceeded`. Output past `MaxOutputBytes` (stdout and stderr
  together) is dropped, the command runs on, and the result has `Truncated`.

The caps come from the `exec` config section (`GET` and `PUT /v1/config/exec`,
`nexus config exec`). A caller may lower a cap for one command, never raise it.

| Key | Default |
|-----|---------|
| `max_input_bytes` | 1 GiB |
| `max_output_bytes` | 1 GiB |
| `max_message_bytes` | 4 MiB |

A limit left out gets its default. Changes apply to the next command, without a
restart. With consensus the section is cluster-wide, like `cloud_pools`. The
standalone VM service has no config store and uses the defaults.

## Testing

- **Unit**: `ExecStreamVM` rejects stopped VMs.
- **E2E**: Stream exec producing stdout, stderr, and incremental output.
  Harness gets `ExecStreamVM` client that reads SSE events into a slice.
