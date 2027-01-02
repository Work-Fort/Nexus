# Calls from other services

Nexus's routes that other WorkFort services call have Proto types
(`github.com/Work-Fort/Proto`, `docs/service-calls.md` there). The list is
code: `internal/servicecalls` names each route's request and answer type, the
services that call it, and how Nexus writes the answer today.

## Reading

The reading side adopts a type first. Nexus reads with the generated types:

- **VM and scheduler API requests** (`internal/infra/httpapi`,
  `scheduler/internal/infra/httpapi`): a huma middleware
  (`internal/infra/typedbody`) decodes the body of every route in
  `servicecalls.Typed` that has a request type with `wire.Unmarshal`, so it
  accepts `int64` as a string or a number, defaults left out, and `json_name`
  keys. It hands the handler the snake_case JSON it has always read, so
  validation and errors don't change. A body the type can't decode reaches the
  handler unchanged. For a handler that reads the raw body (`POST /v1/jobs`,
  `SubmitJobRequest`), keys the type doesn't know are kept, so the handler
  still refuses unknown keys.
- **Hive's permission check** (`internal/infra/remotedev`):
  `CheckAuthzResponse`.
- **Flow's resource share events** (`internal/infra/remotedev`): Nexus calls
  `POST /v1/resource-share-events` with `CreateResourceShareEventRequest` (see
  [remote devices](remote-devices.md#telling-an-agent-of-a-shared-device)). It uses
  only the status code of the answer.
- **Combine's web bundle answers** (`scheduler/internal/infra/outputsink`):
  the `web_bundle.proto` types.

## Writing

Answers move to the generated types only once their readers (Flow, Hive)
read with them. Each route's `Writer` in `servicecalls.Typed` says how it is
written today: `hand-built` routes still write hand-written structs with the
same keys (the VM, drive, exec, heartbeat, image list, peer list, webhook
replay and job answers; a test decodes today's job answer into `Job`);
`wire` routes (`VmEvent`, `/ui/health`) already use the generated types.

## The check

`mise run check` (and so `mise run ci`) reads every route registered in
`internal/infra/httpapi` and `scheduler/internal/infra/httpapi` from the
source and fails when one is in none of the lists:

- `Typed`: another service calls it; its types.
- `Gaps`: another service calls it and Proto has no type yet; the Proto item.
- `ClientOnly`: only the web UI, CLI or desktop app, other Nexus nodes, a
  probe or a non-WorkFort tool calls it, or its body isn't JSON (log text,
  files, archives, streams).

A new route therefore needs a decision. When another service calls it, add
its types to Proto first.
