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
`domain.ExecStreamOptions`. The WebSocket endpoint below uses them; the two
above are unchanged.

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

A limit left out gets its default; a limit of 0 or less is refused. The section
is `workfort.nexus.v1.ExecConfig` as ProtoJSON: limits are written as strings
(`"1073741824"`) and read from strings or numbers. Changes apply to the next command, without a
restart. With consensus the section is cluster-wide, like `cloud_pools`. The
standalone VM service has no config store and uses the defaults.

## Binary WebSocket endpoint

`GET /v1/vms/{id}/exec/stream` runs one command with raw bytes both ways. The
contract is "Exec stream" in Proto's `workfort/nexus/v1/vm_api.proto`. Each binary
WebSocket message is one Protobuf message: `ExecStreamClientMessage` from the
caller, `ExecStreamServerMessage` from Nexus.

**Before the upgrade** the caller needs `vm:exec` for this VM; reading the VM is not
enough. A browser may only connect from a page of the host it calls: any other
`Origin` gets 403. Clients that send no `Origin` are not affected. When another
node has the VM, the node that was called makes both checks and forwards the
stream.

**From the caller:** `start` first and once; then `stdin` chunks and `stdin_eof`,
unless `start.stdin_eof` is set; `cancel` at any time, as the last message.
Anything else is a `protocol_error`.

**From Nexus:** `stdout` and `stderr` chunks, then exactly one terminal message,
`exit` or `error`, and a normal close.

| `error.code` | When |
|--------------|------|
| `invalid_argument` | A value in `start` is not valid: an empty `cmd`, a negative `timeout_sec`, a `max_output_bytes` that is negative or above the configured limit |
| `not_found` | The VM does not exist |
| `failed_precondition` | The VM is not running |
| `input_limit_exceeded` | More stdin than `max_input_bytes`; the command is killed |
| `message_too_large` | One message is larger than `max_message_bytes` |
| `protocol_error` | A message can't be decoded or is out of order, or no `start` came within 30 seconds |
| `internal` | Anything else, and any code a reader does not know |

**Using the output.** Only an `exit` with code 0, without `timed_out` and
`truncated`, on a call that was not cancelled, is a success. Never promote the
output of any other call to a complete artifact or bundle, and neither of one
whose connection ended without a terminal message. Its output may still be shown
or logged, within a bound, to explain the failure, such as the messages of a
failed compiler or shell command.

**Ending a command.** A timeout, a `cancel` and a lost connection all kill the
command; it is never detached. After a `cancel` the terminal message is an `exit`
with code -1, also when the command had just succeeded.

**Background processes.** The exit is sent once the command has exited and its
output is closed, so a process it left in the background with stdout or stderr
open keeps the stream open until it ends too. Redirect its output to end the
stream with the command. Killing reaches the command itself: a process it started
may run on inside the VM. Run one that must not outlive the command under
something that ends it, or stop the VM.

**Backpressure.** Nexus queues about 1 MiB of stdin and 512 KiB of output. A
caller that reads slowly holds the command up, until its timeout. While the
command takes no stdin and that queue is full, Nexus reads no further messages, so
a `cancel` behind that stdin is not seen; closing the connection kills the
command within about 20 seconds.

The Go client is `client.ExecStreamBinary`; `ExecStreamResult.Success` applies the
rule above.

## Testing

- **Unit**: `ExecStreamVM` rejects stopped VMs.
- **Contract**: Proto's vectors in `contract-tests/nexus_exec_stream.json` run
  against the WebSocket endpoint, the Go client and the config routes.
- **E2E**: Stream exec producing stdout, stderr, and incremental output.
  Harness gets `ExecStreamVM` client that reads SSE events into a slice.
