package httpapi

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"github.com/danielgtaylor/huma/v2"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/isowire"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

// isolatedJobRead serves GET and HEAD /v1/jobs/{id} for an isolated job from one consistent
// snapshot, behind the isolated read boundary (node:admin or the recorded submitter) and with raw
// host details redacted for everyone but node:admin. Any other id falls through to the legacy job.
func isolatedJobRead(api huma.API, svc *service.Service) func(huma.Context, func(huma.Context)) {
	return func(ctx huma.Context, next func(huma.Context)) {
		op := ctx.Operation()
		id := ctx.Param("id")
		// Every job route keyed by {id} (the job itself, render, logs, files, artifacts) goes
		// through the boundary, whatever the id looks like: a head's isolated job can have any id.
		// A non-isolated id is not found in isolated storage and falls through untouched.
		if op == nil || id == "" || !strings.HasPrefix(op.Path, "/v1/jobs/{id}") ||
			(ctx.Method() != http.MethodGet && ctx.Method() != http.MethodHead) {
			next(ctx)
			return
		}
		snap, admin, err := svc.IsolatedJob(ctx.Context(), id)
		if err == nil && ctx.Header(viaHeader) != "" {
			// A forwarded request carries no verified original caller: never caller authority.
			_ = huma.WriteErr(api, ctx, http.StatusForbidden, "a forwarded request cannot read an isolated job")
			return
		}
		if err == nil && op.OperationID == executionAttemptsOp {
			// whoever reads the job reads this too: no executions are recorded for isolated jobs yet
			writeExecutionAttempts(api, ctx, id, nil)
			return
		}
		if err == nil && op.OperationID != "get-job" {
			// Isolated jobs have no legacy outputs here: refuse rather than fall through to any
			// host file, log or link, even for a reader the boundary admits.
			_ = huma.WriteErr(api, ctx, http.StatusForbidden, "isolated job outputs are not served on this route")
			return
		}
		if errors.Is(err, domain.ErrNotFound) {
			next(ctx)
			return
		}
		if err != nil {
			writeIsolatedErr(api, ctx, err)
			return
		}
		writeIsolatedJob(api, ctx, snap, admin)
	}
}

// isolatedJobCancel serves POST /v1/jobs/{id}/cancel for an isolated job, behind the same boundary
// as its read, and answers with the job as GET does. Any other id falls through to the ordinary
// cancel; an isolated one never does.
func isolatedJobCancel(api huma.API, svc *service.Service) func(huma.Context, func(huma.Context)) {
	return func(ctx huma.Context, next func(huma.Context)) {
		op := ctx.Operation()
		if op == nil || op.OperationID != "cancel-job" {
			next(ctx)
			return
		}
		id := ctx.Param("id")
		_, _, err := svc.IsolatedJob(ctx.Context(), id)
		if errors.Is(err, domain.ErrNotFound) {
			next(ctx)
			return
		}
		if err == nil && ctx.Header(viaHeader) != "" {
			_ = huma.WriteErr(api, ctx, http.StatusForbidden, "a forwarded request cannot cancel an isolated job")
			return
		}
		if err == nil {
			err = svc.CancelIsolatedJob(ctx.Context(), id)
		}
		if err != nil {
			writeIsolatedErr(api, ctx, err)
			return
		}
		snap, admin, err := svc.IsolatedJob(ctx.Context(), id)
		if err != nil {
			writeIsolatedErr(api, ctx, err)
			return
		}
		writeIsolatedJob(api, ctx, snap, admin)
	}
}

func writeIsolatedErr(api huma.API, ctx huma.Context, err error) {
	var forbidden *domain.ForbiddenError
	var refused *domain.RefusedError
	switch {
	case errors.As(err, &forbidden):
		_ = huma.WriteErr(api, ctx, http.StatusForbidden, forbidden.Reason)
	case errors.As(err, &refused):
		_ = huma.WriteErr(api, ctx, http.StatusConflict, refused.Reason)
	case errors.Is(err, domain.ErrAlreadyFinished):
		_ = huma.WriteErr(api, ctx, http.StatusConflict, "the job is already finished")
	case errors.Is(err, domain.ErrIsolatedAmbiguous):
		_ = huma.WriteErr(api, ctx, http.StatusConflict, err.Error())
	default:
		slog.Error("isolated job request failed", "error", err)
		_ = huma.WriteErr(api, ctx, http.StatusInternalServerError, "isolated job request failed")
	}
}

func writeIsolatedJob(api huma.API, ctx huma.Context, snap *domain.IsolatedJobSnapshot, admin bool) {
	body, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(isolatedJobWire(snap, admin))
	if err != nil {
		_ = huma.WriteErr(api, ctx, http.StatusInternalServerError, "isolated job encode failed")
		return
	}
	ctx.SetHeader("Content-Type", "application/json")
	ctx.SetStatus(http.StatusOK)
	if ctx.Method() != http.MethodHead {
		_, _ = ctx.BodyWriter().Write(body)
	}
}

// redactedIsolatedError replaces an isolated job's raw error for readers without node:admin.
const redactedIsolatedError = "isolated execution failed"

// isolatedJobWire turns a snapshot into a Proto Job. Stored parts that do not parse are left out
// rather than failing the read: a pending or failed job without evidence stays inspectable.
func isolatedJobWire(s *domain.IsolatedJobSnapshot, admin bool) *nexusv1.Job {
	lax := protojson.UnmarshalOptions{DiscardUnknown: true}
	j := &nexusv1.Job{Id: s.ID, State: s.State, Error: s.Error, Attempt: int32(s.Attempt)}
	if !admin && s.Error != "" {
		// The raw error can name host paths, addresses or runtime internals.
		j.Error = redactedIsolatedError
	}
	var spec nexusv1.SubmitJobRequest
	if admin && lax.Unmarshal(s.Raw, &spec) == nil {
		j.Spec = &spec
	}
	// A non-admin reader sees only the isolation requirement of the spec: the rest of the job
	// document may name host paths or addresses.
	if iso, err := json.Marshal(s.Isolation); err == nil {
		var req nexusv1.IsolationRequirement
		if lax.Unmarshal(iso, &req) == nil {
			if j.Spec == nil {
				j.Spec = &nexusv1.SubmitJobRequest{}
			}
			if j.Spec.Isolation == nil {
				j.Spec.Isolation = &req
			}
		}
	}
	if s.SinkReceipt != "" {
		var r nexusv1.OutputSinkReceipt
		if lax.Unmarshal([]byte(s.SinkReceipt), &r) == nil {
			j.SinkReceipt = &r
		}
	}
	var evs []*nexusv1.IsolationEvidence
	for _, arr := range s.Evidence {
		var raw []json.RawMessage
		if json.Unmarshal([]byte(arr), &raw) != nil {
			continue
		}
		for _, e := range raw {
			var ev nexusv1.IsolationEvidence
			if lax.Unmarshal(e, &ev) == nil {
				evs = append(evs, &ev)
			}
		}
	}
	j.IsolationEvidence = isowire.RedactEvidence(evs, admin)
	return j
}
