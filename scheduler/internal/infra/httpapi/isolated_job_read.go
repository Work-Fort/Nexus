package httpapi

import (
	"encoding/json"
	"errors"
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
		if op == nil || op.OperationID != "get-job" || !strings.HasPrefix(ctx.Param("id"), "iso-") {
			next(ctx)
			return
		}
		snap, admin, err := svc.IsolatedJob(ctx.Context(), ctx.Param("id"))
		var fe *domain.ForbiddenError
		switch {
		case errors.Is(err, domain.ErrNotFound):
			next(ctx)
			return
		case errors.As(err, &fe):
			_ = huma.WriteErr(api, ctx, http.StatusForbidden, fe.Reason)
			return
		case errors.Is(err, domain.ErrIsolatedAmbiguous):
			_ = huma.WriteErr(api, ctx, http.StatusConflict, err.Error())
			return
		case err != nil:
			_ = huma.WriteErr(api, ctx, http.StatusInternalServerError, "isolated job read failed")
			return
		}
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
}

// isolatedJobWire turns a snapshot into a Proto Job. Stored parts that do not parse are left out
// rather than failing the read: a pending or failed job without evidence stays inspectable.
func isolatedJobWire(s *domain.IsolatedJobSnapshot, admin bool) *nexusv1.Job {
	lax := protojson.UnmarshalOptions{DiscardUnknown: true}
	j := &nexusv1.Job{Id: s.ID, State: s.State, Error: s.Error, Attempt: int32(s.Attempt)}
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
