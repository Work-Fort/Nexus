package httpapi

import (
	"context"
	"errors"
	"net/http"

	commonv1 "github.com/Work-Fort/Proto/gen/go/workfort/common/v1"
	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"github.com/Work-Fort/Proto/wire"
	"github.com/danielgtaylor/huma/v2"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

// Delegated job reads (Proto workfort/nexus/v1/delegated_job_read.proto). The bodies are
// decoded strictly against the Proto messages; the service authorizes and then the same reads
// as GET /v1/jobs/{id} and its step log answer, for the viewer.

type delegatedInput struct {
	ID      string `path:"id" maxLength:"48" doc:"Job id"`
	Via     string `header:"X-Nexus-Via" doc:"Set by a peer proxy: a delegated read is never taken through one"`
	RawBody []byte `contentType:"application/json"`
}

var strictJSON = protojson.UnmarshalOptions{}

// DelegatedContextFromProto translates the wire context; nil when there is none. Unknown
// enum numbers stay as they are, so the checks refuse them.
func DelegatedContextFromProto(c *nexusv1.DelegatedJobReadContext) *domain.DelegatedReadContext {
	if c == nil {
		return nil
	}
	kind := domain.ActingUnspecified
	switch c.GetActingKind() {
	case commonv1.ActingPrincipalKind_ACTING_PRINCIPAL_KIND_HUMAN:
		kind = domain.ActingHuman
	case commonv1.ActingPrincipalKind_ACTING_PRINCIPAL_KIND_AGENT:
		kind = domain.ActingAgent
	}
	op := domain.DelegatedOpUnspecified
	switch c.GetOperation() {
	case nexusv1.DelegatedJobReadOperation_DELEGATED_JOB_READ_OPERATION_READ_JOB:
		op = domain.DelegatedOpReadJob
	case nexusv1.DelegatedJobReadOperation_DELEGATED_JOB_READ_OPERATION_READ_LOG:
		op = domain.DelegatedOpReadLog
	case nexusv1.DelegatedJobReadOperation_DELEGATED_JOB_READ_OPERATION_GET_ARTIFACT_LINK:
		op = domain.DelegatedOpArtifact
	}
	return &domain.DelegatedReadContext{ActingKind: kind, ActorIssuer: c.GetActorIssuer(), ActorSubject: c.GetActorSubject(),
		Operation: op, HiveProjectID: c.GetHiveProjectId(), WorkItemID: c.GetWorkItemId(), InstanceID: c.GetInstanceId(),
		JobID: c.GetJobId(), Attempt: c.GetAttempt()}
}

func delegatedErr(err error) error {
	var r *domain.DelegatedRefusal
	if errors.As(err, &r) {
		switch r.Field {
		case "hive_project_id":
			return huma.Error403Forbidden("DELEGATION_DENIED: " + r.Error())
		case "attempt":
			return huma.Error409Conflict(r.Error())
		}
		return huma.Error400BadRequest(r.Error())
	}
	return mapDomainErr(err)
}

// viaRefused refuses a delegated read that came through a peer proxy.
func viaRefused() error {
	return huma.Error403Forbidden("delegated job reads are not taken through a peer proxy")
}

func badBody(err error) error {
	return huma.Error400BadRequest("the body is not a valid message of this route: " + err.Error())
}

func registerDelegatedReadRoutes(api huma.API, svc *service.Service) {
	huma.Register(api, huma.Operation{Method: http.MethodPost, Path: "/v1/delegated/jobs/{id}/read", OperationID: "delegated-read-job",
		Summary: "Read one job for a viewer (needs job:delegated_read by name): the job as GET /v1/jobs/{id} shows it to that viewer", MaxBodyBytes: 64 << 10, SkipValidateBody: true},
		func(ctx context.Context, in *delegatedInput) (*jobOutput, error) {
			if in.Via != "" {
				return nil, viaRefused()
			}
			var req nexusv1.DelegatedJobReadRequest
			if err := strictJSON.Unmarshal(in.RawBody, &req); err != nil {
				return nil, badBody(err)
			}
			d, err := svc.DelegatedReadJob(ctx, in.ID, DelegatedContextFromProto(req.GetContext()))
			if err != nil {
				return nil, delegatedErr(err)
			}
			return &jobOutput{Body: d}, nil
		})

	huma.Register(api, huma.Operation{Method: http.MethodPost, Path: "/v1/delegated/jobs/{id}/log", OperationID: "delegated-read-log",
		Summary: "Read a step's log for a viewer (needs job:delegated_read by name), as GET /v1/jobs/{id}/steps/{step}/log answers that viewer", MaxBodyBytes: 64 << 10, SkipValidateBody: true},
		func(ctx context.Context, in *delegatedInput) (*huma.StreamResponse, error) {
			if in.Via != "" {
				return nil, viaRefused()
			}
			var req nexusv1.DelegatedJobLogRequest
			if err := strictJSON.Unmarshal(in.RawBody, &req); err != nil {
				return nil, badBody(err)
			}
			res, err := svc.DelegatedReadLog(ctx, in.ID, DelegatedContextFromProto(req.GetContext()), req.GetStep(), req.GetTail())
			if err != nil {
				return nil, delegatedErr(err)
			}
			return textResponse(res, false), nil
		})

	huma.Register(api, huma.Operation{Method: http.MethodPost, Path: "/v1/delegated/jobs/{id}/artifact", OperationID: "delegated-artifact-link",
		Summary: "A short-lived signed link to one artifact of a job for a viewer (needs job:delegated_read by name), straight to this node's viewer-reachable artifact origin (builds.artifact_links). The viewer is authorized first; without a configured origin the answer is 503. The bytes are never streamed here", MaxBodyBytes: 64 << 10, SkipValidateBody: true},
		func(ctx context.Context, in *delegatedInput) (*huma.StreamResponse, error) {
			if in.Via != "" {
				return nil, viaRefused()
			}
			var req nexusv1.DelegatedJobArtifactLinkRequest
			if err := strictJSON.Unmarshal(in.RawBody, &req); err != nil {
				return nil, badBody(err)
			}
			l, err := svc.DelegatedArtifact(ctx, in.ID, DelegatedContextFromProto(req.GetContext()), req.GetName())
			if err != nil {
				return nil, delegatedErr(err)
			}
			b, err := wire.Marshal(&nexusv1.DelegatedJobArtifactLinkResponse{Name: l.Name, Sha256: l.SHA256, Bytes: l.Bytes, Url: l.URL,
				ExpiresAt: timestamppb.New(l.ExpiresAt)})
			if err != nil {
				return nil, err
			}
			// The URL is a credential: never cached, never sent on as a referrer.
			return &huma.StreamResponse{Body: func(hc huma.Context) {
				hc.SetHeader("Content-Type", "application/json")
				hc.SetHeader("Cache-Control", "no-store")
				hc.SetHeader("Referrer-Policy", "no-referrer")
				hc.SetHeader("X-Content-Type-Options", "nosniff")
				_, _ = hc.BodyWriter().Write(b)
			}}, nil
		})
}
