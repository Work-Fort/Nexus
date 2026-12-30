// SPDX-License-Identifier: Apache-2.0
package httpapi

import (
	"context"
	"net/http"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"github.com/Work-Fort/Proto/wire"
	"github.com/danielgtaylor/huma/v2"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/execwire"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

const executionAttemptsOp = "list-job-execution-attempts"

// executionAttemptsBody writes the generated type with Proto's wire helpers, so that a known
// zero duration is on the wire and an unknown one is not.
type executionAttemptsBody struct {
	ContentType string `header:"Content-Type"`
	Body        []byte
}

func encodeExecutionAttempts(m *nexusv1.ListJobExecutionAttemptsResponse) (*executionAttemptsBody, error) {
	b, err := wire.Marshal(m)
	if err != nil {
		return nil, err
	}
	return &executionAttemptsBody{ContentType: "application/json", Body: b}, nil
}

// registerExecutionAttempts serves what was recorded about each execution of a job, for
// exactly who may read the job.
func registerExecutionAttempts(api huma.API, svc *service.Service) {
	huma.Register(api, huma.Operation{Method: http.MethodGet, Path: "/v1/jobs/{id}/execution-attempts", OperationID: executionAttemptsOp,
		Summary: "What was recorded about each execution of a job: where it ran, its allocation and its phases (workfort.nexus.v1.ListJobExecutionAttemptsResponse)"},
		func(ctx context.Context, in *jobIDInput) (*executionAttemptsBody, error) {
			list, err := svc.ExecutionAttempts(ctx, in.ID)
			if err != nil {
				return nil, mapDomainErr(err)
			}
			return encodeExecutionAttempts(execwire.List(in.ID, list))
		})
}

func writeExecutionAttempts(api huma.API, ctx huma.Context, id string, list []*domain.ExecutionAttempt) {
	out, err := encodeExecutionAttempts(execwire.List(id, list))
	if err != nil {
		_ = huma.WriteErr(api, ctx, http.StatusInternalServerError, "execution attempts encode failed")
		return
	}
	ctx.SetHeader("Content-Type", out.ContentType)
	ctx.SetStatus(http.StatusOK)
	if ctx.Method() != http.MethodHead {
		_, _ = ctx.BodyWriter().Write(out.Body)
	}
}
