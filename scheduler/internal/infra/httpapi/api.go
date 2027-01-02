// Package httpapi is the REST adapter. Handlers stay thin: every rule lives in the service.
package httpapi

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"runtime/debug"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/typedbody"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/notify"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

// Register adds the REST routes to mux.
func Register(mux *http.ServeMux, svc *service.Service, checker domain.HealthChecker, version string) huma.API {
	cfg := huma.DefaultConfig("nexus", version)
	cfg.Info.Description = "Experiment queue for an inference test machine. There is no authentication: the API is open to anything that can reach the listen address."
	api := humago.New(mux, cfg)
	// Before the routes: huma takes the API's middlewares at registration.
	// It decodes the bodies of the routes other services call (POST /v1/jobs)
	// with their Proto types.
	api.UseMiddleware(typedbody.Middleware(api))
	api.UseMiddleware(isolatedJobRead(api, svc), isolatedJobCancel(api, svc))
	mux.HandleFunc("GET /v1/health", HandleHealth(checker))
	mux.HandleFunc("GET /v1/health/leader", HandleLeaderHealth(svc, checker))
	registerJobRoutes(api, svc)
	registerQueueRoutes(api, svc)
	registerStateRoutes(api, svc)
	registerEngineStateRoutes(api, svc)
	registerUsageRoutes(api, svc)
	registerOutputRoutes(api, svc)
	registerDelegatedReadRoutes(api, svc)
	registerArtifactRoutes(api, svc)
	RegisterStorageUsage(mux, svc.StorageUsage)
	RegisterArtifactLinkOrigin(mux, svc)
	registerCommandRoutes(mux, svc)
	return api
}

// HandleHealth answers whether the store works.
func HandleHealth(checker domain.HealthChecker) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		status, code := "healthy", http.StatusOK
		if err := checker.Ping(r.Context()); err != nil {
			status, code = "unhealthy", http.StatusServiceUnavailable
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		//nolint:errcheck // response write errors are unactionable after WriteHeader
		json.NewEncoder(w).Encode(map[string]string{"status": status})
	}
}

// HandleLeaderHealth answers 200 OK only when the store is healthy and this node is the
// elected Raft leader (or running standalone with Raft consensus disabled). Followers,
// candidates without leadership, and unhealthy nodes answer 503 Service Unavailable so
// reverse-proxy active health checks route traffic exclusively to the active leader.
func HandleLeaderHealth(svc *service.Service, checker domain.HealthChecker) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if checker != nil {
			if err := checker.Ping(r.Context()); err != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				//nolint:errcheck // response write errors are unactionable after WriteHeader
				json.NewEncoder(w).Encode(map[string]any{
					"status": "unhealthy",
					"leader": false,
				})
				return
			}
		}
		if svc == nil {
			w.WriteHeader(http.StatusOK)
			//nolint:errcheck // response write errors are unactionable after WriteHeader
			json.NewEncoder(w).Encode(map[string]any{
				"status": "standalone",
				"leader": true,
			})
			return
		}
		cs := svc.ConsensusStatus()
		if !cs.Enabled {
			w.WriteHeader(http.StatusOK)
			//nolint:errcheck // response write errors are unactionable after WriteHeader
			json.NewEncoder(w).Encode(map[string]any{
				"status": "standalone",
				"leader": true,
			})
			return
		}
		if cs.Leader {
			w.WriteHeader(http.StatusOK)
			//nolint:errcheck // response write errors are unactionable after WriteHeader
			json.NewEncoder(w).Encode(map[string]any{
				"status":    "leader",
				"leader":    true,
				"leader_id": cs.LeaderID,
				"term":      cs.Term,
			})
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		//nolint:errcheck // response write errors are unactionable after WriteHeader
		json.NewEncoder(w).Encode(map[string]any{
			"status":    "standby",
			"leader":    false,
			"leader_id": cs.LeaderID,
			"term":      cs.Term,
		})
	}
}

// pauseText is the fixed text of a pause or resume refusal (never the wrapped error).
func pauseText(err error) string {
	for _, e := range []error{domain.ErrNotRunning, domain.ErrNotPaused, domain.ErrPauseNotResumable} {
		if errors.Is(err, e) {
			return e.Error()
		}
	}
	return "refused"
}

func mapDomainErr(err error) error {
	if problems, ok := service.IsValidation(err); ok {
		details := make([]error, len(problems))
		for i, p := range problems {
			details[i] = &huma.ErrorDetail{Message: p}
		}
		return huma.Error422UnprocessableEntity(service.ValidationTitle(err), details...)
	}
	var refused *domain.RefusedError
	var forbidden *domain.ForbiddenError
	var deviceDenied *rootdomain.RemoteDeviceDeniedError
	switch {
	case errors.Is(err, rootdomain.ErrRemoteDeviceNotFound):
		return huma.Error404NotFound(err.Error())
	case errors.Is(err, rootdomain.ErrRemoteDeviceLeased):
		return huma.Error409Conflict(err.Error())
	case errors.As(err, &deviceDenied):
		return huma.Error403Forbidden(err.Error())
	case errors.As(err, &forbidden):
		return huma.Error403Forbidden(forbidden.Reason)
	case errors.Is(err, domain.ErrDirectoryUnavailable):
		return huma.Error503ServiceUnavailable(domain.ErrDirectoryUnavailable.Error())
	case errors.Is(err, domain.ErrArtifactLinkUnavailable):
		return huma.Error503ServiceUnavailable(domain.ErrArtifactLinkUnavailable.Error())
	case errors.Is(err, domain.ErrIsolatedAmbiguous):
		return huma.Error409Conflict(domain.ErrIsolatedAmbiguous.Error())
	case errors.Is(err, domain.ErrNotFound):
		return huma.Error404NotFound("not found")
	case errors.Is(err, domain.ErrAlreadyExists):
		return huma.Error409Conflict("a job with this id already exists; ids are never reused")
	case errors.Is(err, domain.ErrNotPending):
		return huma.Error409Conflict("the job is not pending and does not wait to resume; only a pending job, or a paused job that waits for its turn to resume, can be reprioritized or moved")
	case errors.Is(err, domain.ErrNotRequeueable):
		return huma.Error409Conflict("only a failed or cancelled job can be requeued")
	case errors.Is(err, domain.ErrAlreadyFinished):
		return huma.Error409Conflict("the job is already finished")
	case errors.Is(err, domain.ErrNotRunning), errors.Is(err, domain.ErrNotPaused), errors.Is(err, domain.ErrPauseNotResumable):
		return huma.Error409Conflict(pauseText(err))
	case errors.As(err, &refused):
		return huma.Error409Conflict(refused.Reason)
	case errors.Is(err, domain.ErrBadPause):
		return huma.Error422UnprocessableEntity(domain.ErrBadPause.Error())
	case errors.Is(err, domain.ErrReservationOwner), errors.Is(err, domain.ErrReservationMinutes), errors.Is(err, domain.ErrReservationGrace),
		errors.Is(err, domain.ErrReservationNote), errors.Is(err, domain.ErrReservationField):
		return huma.Error422UnprocessableEntity(err.Error())
	case errors.Is(err, domain.ErrReservationActive):
		return huma.Error409Conflict(err.Error())
	case errors.Is(err, domain.ErrNoReservation):
		return huma.Error404NotFound(err.Error())
	case errors.Is(err, domain.ErrAlreadyScanning), errors.Is(err, domain.ErrDiskOff):
		return huma.Error409Conflict(err.Error())
	case errors.Is(err, domain.ErrNoBaseline):
		return huma.Error409Conflict("the baseline unit text is not known: the installed unit is not the baseline, or the test machine cannot be reached")
	case errors.Is(err, domain.ErrArtifactsDisabled):
		return huma.Error403Forbidden(domain.ErrArtifactsDisabled.Error())
	case errors.Is(err, domain.ErrNotABuild):
		return huma.Error409Conflict(domain.ErrNotABuild.Error())
	case errors.Is(err, domain.ErrOutputsDisabled):
		return huma.Error403Forbidden(domain.ErrOutputsDisabled.Error())
	case errors.Is(err, domain.ErrOutputPath):
		return huma.Error400BadRequest(domain.ErrOutputPath.Error())
	case errors.Is(err, domain.ErrOutputBinary):
		return huma.NewError(http.StatusUnsupportedMediaType, domain.ErrOutputBinary.Error())
	case errors.Is(err, domain.ErrOutputQuery):
		return huma.Error422UnprocessableEntity(err.Error())
	case errors.Is(err, domain.ErrEngineNotRunning):
		return huma.Error409Conflict(domain.ErrEngineNotRunning.Error())
	case errors.Is(err, domain.ErrTooManyFollowers):
		return huma.NewError(http.StatusTooManyRequests, domain.ErrTooManyFollowers.Error())
	case errors.Is(err, context.Canceled):
		// the client went away, or the daemon is stopping: not a fault of the daemon
		slog.Debug("request cancelled", "error", err)
		return huma.Error503ServiceUnavailable("the request was cancelled")
	case errors.Is(err, context.DeadlineExceeded):
		slog.Debug("request timed out", "error", err)
		return huma.Error504GatewayTimeout("the request timed out")
	default:
		slog.Error("unhandled domain error", "error", err)
		return huma.Error500InternalServerError("internal error")
	}
}

// jobDocInput takes the job document as raw bytes: the domain service checks it, so that
// REST, MCP and CLI input get exactly the same validation.
type jobDocInput struct {
	RawBody []byte `contentType:"application/json"`
}

type submitInput struct {
	DryRun  bool   `query:"dry_run" doc:"Check and render only: say where the job would land, store nothing"`
	RawBody []byte `contentType:"application/json"`
}

type submitOutput struct {
	Status int
	Body   any
}

type jobIDInput struct {
	ID string `path:"id" maxLength:"48" doc:"Job id"`
}

type jobOutput struct {
	Body *service.JobDetail
}

type listInput struct {
	State  string   `query:"state" doc:"Comma-separated states to include"`
	Owner  string   `query:"owner"`
	Lane   string   `query:"lane" enum:"main,background,build,cluster," doc:"Only the jobs of one lane (cluster: a head's jobs to place on its members)"`
	Label  []string `query:"label,explode" doc:"Only the jobs with this label: k=v (the label k has the value v) or k (the job has the label k); repeat it to ask for every one"`
	Limit  int      `query:"limit" default:"100" minimum:"1" maximum:"500"`
	Offset int      `query:"offset" default:"0" minimum:"0"`
}

type listOutput struct {
	Body struct {
		Jobs   []service.JobSummary `json:"jobs"`
		Total  int                  `json:"total"`
		Limit  int                  `json:"limit"`
		Offset int                  `json:"offset"`
	}
}

// controlledDetail is the answer to a job control: the job's detail for a caller who may read
// it, else only its id and state (see Service.ControlledDetail).
func controlledDetail(ctx context.Context, svc *service.Service, id string) (*jobOutput, error) {
	d, err := svc.ControlledDetail(ctx, id)
	if err != nil {
		return nil, mapDomainErr(err)
	}
	return &jobOutput{Body: d}, nil
}

func detail(ctx context.Context, svc *service.Service, id string) (*jobOutput, error) {
	d, err := svc.Get(ctx, id)
	if err != nil {
		return nil, mapDomainErr(err)
	}
	return &jobOutput{Body: d}, nil
}

func registerJobRoutes(api huma.API, svc *service.Service) {
	huma.Register(api, huma.Operation{Method: http.MethodPost, Path: "/v1/jobs", OperationID: "submit-job",
		Summary: "Check a job document and queue it", DefaultStatus: http.StatusCreated, MaxBodyBytes: 1 << 20, SkipValidateBody: true},
		func(ctx context.Context, in *submitInput) (*submitOutput, error) {
			if domain.RawJobHasIsolation(in.RawBody) {
				// Restricted isolated head path only: never svc.Submit, never a dry run.
				if in.DryRun {
					return nil, huma.Error422UnprocessableEntity("an isolated job has no dry run")
				}
				id, err := svc.SubmitIsolatedFixture(ctx, in.RawBody)
				if err != nil {
					return nil, mapDomainErr(err)
				}
				return &submitOutput{Status: http.StatusCreated, Body: map[string]string{"id": id}}, nil
			}
			if in.DryRun {
				res, err := svc.DryRun(ctx, in.RawBody)
				if err != nil {
					return nil, mapDomainErr(err)
				}
				return &submitOutput{Status: http.StatusOK, Body: res}, nil
			}
			job, err := svc.Submit(ctx, in.RawBody)
			if err != nil {
				return nil, mapDomainErr(err)
			}
			d, err := svc.Get(ctx, job.ID)
			if err != nil {
				return nil, mapDomainErr(err)
			}
			d.Warnings = svc.Warnings(ctx, &job.Spec)
			return &submitOutput{Status: http.StatusCreated, Body: d}, nil
		})

	huma.Register(api, huma.Operation{Method: http.MethodPost, Path: "/v1/jobs/validate", OperationID: "validate-job",
		Summary: "Check a job document without queueing it", MaxBodyBytes: 1 << 20, SkipValidateBody: true},
		func(ctx context.Context, in *jobDocInput) (*struct {
			Body struct {
				Valid    bool            `json:"valid"`
				Job      *domain.JobSpec `json:"job"`
				Warnings []string        `json:"warnings,omitempty"`
			}
		}, error) {
			spec, err := svc.Validate(ctx, in.RawBody)
			if err != nil {
				return nil, mapDomainErr(err)
			}
			out := &struct {
				Body struct {
					Valid    bool            `json:"valid"`
					Job      *domain.JobSpec `json:"job"`
					Warnings []string        `json:"warnings,omitempty"`
				}
			}{}
			out.Body.Valid, out.Body.Job, out.Body.Warnings = true, spec, svc.Warnings(ctx, spec)
			return out, nil
		})

	huma.Register(api, huma.Operation{Method: http.MethodPost, Path: "/v1/jobs/render", OperationID: "render-job",
		Summary: "Show the unit a job would install and its diff against the baseline; changes nothing", MaxBodyBytes: 1 << 20, SkipValidateBody: true},
		func(ctx context.Context, in *jobDocInput) (*struct{ Body *service.RenderResult }, error) {
			res, err := svc.Render(ctx, in.RawBody)
			if err != nil {
				return nil, mapDomainErr(err)
			}
			return &struct{ Body *service.RenderResult }{Body: res}, nil
		})

	huma.Register(api, huma.Operation{Method: http.MethodGet, Path: "/v1/jobs", OperationID: "list-jobs",
		Summary: "List jobs: active first, then the queue in run order, then the newest finished"},
		func(ctx context.Context, in *listInput) (*listOutput, error) {
			states, err := service.ParseStates(strings.Split(in.State, ","))
			if err != nil {
				return nil, mapDomainErr(err)
			}
			sels, err := domain.ParseLabelSelectors(in.Label)
			if err != nil {
				return nil, mapDomainErr(err)
			}
			jobs, total, err := svc.List(ctx, domain.JobFilter{States: states, Owner: in.Owner, Lane: in.Lane, Labels: sels, Limit: in.Limit, Offset: in.Offset})
			if err != nil {
				return nil, mapDomainErr(err)
			}
			out := &listOutput{}
			out.Body.Jobs = make([]service.JobSummary, 0, len(jobs))
			for _, j := range jobs {
				out.Body.Jobs = append(out.Body.Jobs, svc.SummarizeJob(ctx, j))
			}
			out.Body.Total, out.Body.Limit, out.Body.Offset = total, in.Limit, in.Offset
			return out, nil
		})

	huma.Register(api, huma.Operation{Method: http.MethodGet, Path: "/v1/jobs/{id}", OperationID: "get-job",
		Summary: "One job: state, step results, log counts, results path and numbers-only spans"},
		func(ctx context.Context, in *jobIDInput) (*jobOutput, error) { return detail(ctx, svc, in.ID) })

	registerExecutionAttempts(api, svc)

	huma.Register(api, huma.Operation{Method: http.MethodGet, Path: "/v1/jobs/{id}/render", OperationID: "render-stored-job",
		Summary: "The unit a stored job installs and its diff against the baseline; changes nothing"},
		func(ctx context.Context, in *jobIDInput) (*struct{ Body *service.RenderResult }, error) {
			res, err := svc.RenderJob(ctx, in.ID)
			if err != nil {
				return nil, mapDomainErr(err)
			}
			return &struct{ Body *service.RenderResult }{Body: res}, nil
		})

	huma.Register(api, huma.Operation{Method: http.MethodPost, Path: "/v1/jobs/{id}/cancel", OperationID: "cancel-job",
		Summary: "Cancel a job: a pending job leaves the queue; a running job's step is stopped and the baseline restored"},
		func(ctx context.Context, in *jobIDInput) (*jobOutput, error) {
			if _, err := svc.Cancel(ctx, in.ID); err != nil {
				return nil, mapDomainErr(err)
			}
			return controlledDetail(ctx, svc, in.ID)
		})

	huma.Register(api, huma.Operation{Method: http.MethodPost, Path: "/v1/jobs/{id}/pause", OperationID: "pause-job",
		Summary: "Pause the running job. It keeps its results and stays the runner's job until it is resumed or cancelled. With server=yield, a job that is already paused holding its server gives the server up and stays paused"},
		func(ctx context.Context, in *struct {
			ID     string `path:"id" maxLength:"48"`
			Now    bool   `query:"now" doc:"Stop at once; the unit in flight is lost. Default: wait until the tool finishes its current unit"`
			Server string `query:"server" enum:"hold,yield" default:"hold" doc:"hold: the variant stays installed and no other job runs (the main lane is held; use yield to let other jobs run). yield: restore the baseline and let other jobs run; on a job that is already paused and holds its server, it releases the server at once (the job stays paused, and a resume brings the server back); on a job already paused with yield it changes nothing. No effect on a background job: its slot is freed and the main lane continues"`
		}) (*struct{ Body *service.PauseResult }, error) {
			mode := domain.PauseGraceful
			if in.Now {
				mode = domain.PauseNow
			}
			res, err := svc.PauseJob(ctx, in.ID, mode, in.Server)
			if err != nil {
				return nil, mapDomainErr(err)
			}
			return &struct{ Body *service.PauseResult }{Body: res}, nil
		})

	huma.Register(api, huma.Operation{Method: http.MethodPost, Path: "/v1/jobs/{id}/resume", OperationID: "resume-job",
		Summary: "Resume a paused job, or take back a pause that has not taken effect yet"},
		func(ctx context.Context, in *jobIDInput) (*struct{ Body *service.ResumeResult }, error) {
			res, err := svc.ResumeJob(ctx, in.ID)
			if err != nil {
				return nil, mapDomainErr(err)
			}
			return &struct{ Body *service.ResumeResult }{Body: res}, nil
		})

	huma.Register(api, huma.Operation{Method: http.MethodPut, Path: "/v1/jobs/{id}/priority", OperationID: "reprioritize-job",
		Summary: "Change the priority of a pending job, or of a paused job that waits for its turn to resume"},
		func(ctx context.Context, in *struct {
			ID   string `path:"id" maxLength:"48"`
			Body struct {
				Priority int `json:"priority" minimum:"-100" maximum:"100"`
			}
		}) (*jobOutput, error) {
			if _, err := svc.Reprioritize(ctx, in.ID, in.Body.Priority); err != nil {
				return nil, mapDomainErr(err)
			}
			return controlledDetail(ctx, svc, in.ID)
		})

	huma.Register(api, huma.Operation{Method: http.MethodPost, Path: "/v1/jobs/{id}/move", OperationID: "move-job",
		Summary: "Move a pending job (or a paused job that waits for its turn to resume) within its priority level: to the top or bottom, or before or after another pending job of the same priority"},
		func(ctx context.Context, in *struct {
			ID   string `path:"id" maxLength:"48"`
			Body struct {
				To  string `json:"to" enum:"top,bottom,before,after"`
				Ref string `json:"ref,omitempty" maxLength:"48" doc:"The other job, for before and after"`
			}
		}) (*jobOutput, error) {
			if _, err := svc.Move(ctx, in.ID, in.Body.To, in.Body.Ref); err != nil {
				return nil, mapDomainErr(err)
			}
			return controlledDetail(ctx, svc, in.ID)
		})

	huma.Register(api, huma.Operation{Method: http.MethodPost, Path: "/v1/jobs/{id}/requeue", OperationID: "requeue-job",
		Summary: "Queue a failed or cancelled job again: a new job with the same document, marked as the next attempt", DefaultStatus: http.StatusCreated},
		func(ctx context.Context, in *jobIDInput) (*jobOutput, error) {
			job, err := svc.Requeue(ctx, in.ID)
			if err != nil {
				return nil, mapDomainErr(err)
			}
			return controlledDetail(ctx, svc, job.ID)
		})

	huma.Register(api, huma.Operation{Method: http.MethodGet, Path: "/v1/job-format", OperationID: "get-job-format",
		Summary: "The job document format: fields, allowlisted tools, server rules, guard defaults"},
		func(ctx context.Context, _ *struct{}) (*struct{ Body domain.JobFormat }, error) {
			return &struct{ Body domain.JobFormat }{Body: svc.Describe(ctx)}, nil
		})
}

type queueOutput struct {
	Body *domain.QueueState
}

// unhaltOutput is the queue state, with the message of what the runner does first.
type unhaltOutput struct {
	Body struct {
		domain.QueueState
		Message string `json:"message" doc:"What the runner does first now: the GPU clock restore or the baseline is retried, or the queue goes on with its next job"`
	}
}

func registerQueueRoutes(api huma.API, svc *service.Service) {
	state := func(ctx context.Context) (*queueOutput, error) {
		q, err := svc.Queue(ctx)
		if err != nil {
			return nil, mapDomainErr(err)
		}
		return &queueOutput{Body: q}, nil
	}
	huma.Register(api, huma.Operation{Method: http.MethodGet, Path: "/v1/queue", OperationID: "get-queue",
		Summary: "Queue state: paused or halted, what is installed, the current job and step, counts by state"},
		func(ctx context.Context, _ *struct{}) (*queueOutput, error) { return state(ctx) })
	huma.Register(api, huma.Operation{Method: http.MethodGet, Path: "/v1/claims", OperationID: "get-claims",
		Summary: "The room for one more job in each memory pool, the build slots, what holds the build lane and the pending jobs of each lane: what a client reads to place a job (nexus add --place)"},
		func(ctx context.Context, _ *struct{}) (*struct{ Body *domain.ClaimsView }, error) {
			v, err := svc.Claims(ctx, nil)
			if err != nil {
				return nil, mapDomainErr(err)
			}
			return &struct{ Body *domain.ClaimsView }{Body: v}, nil
		})
	huma.Register(api, huma.Operation{Method: http.MethodPost, Path: "/v1/claims", OperationID: "job-claims",
		Summary:      "GET /v1/claims for one job: the job is checked as a submit would check it (nothing is stored) and the answer adds what it would claim here (job: lane, pool, gib)",
		MaxBodyBytes: 1 << 20, SkipValidateBody: true},
		func(ctx context.Context, in *jobDocInput) (*struct{ Body *domain.ClaimsView }, error) {
			v, err := svc.Claims(ctx, in.RawBody)
			if err != nil {
				return nil, mapDomainErr(err)
			}
			return &struct{ Body *domain.ClaimsView }{Body: v}, nil
		})
	huma.Register(api, huma.Operation{Method: http.MethodPost, Path: "/v1/daemon/stop", OperationID: "stop-daemon",
		Summary: "Shut the daemon down. A running step is left running for the next daemon unless with_job is true"},
		func(ctx context.Context, in *struct {
			WithJob bool `query:"with_job" doc:"Also stop the running step and restore the baseline"`
		}) (*struct {
			Body struct {
				Stopping bool `json:"stopping"`
				WithJob  bool `json:"with_job"`
			}
		}, error) {
			svc.StopDaemon(in.WithJob)
			out := &struct {
				Body struct {
					Stopping bool `json:"stopping"`
					WithJob  bool `json:"with_job"`
				}
			}{}
			out.Body.Stopping, out.Body.WithJob = true, in.WithJob
			return out, nil
		})
	huma.Register(api, huma.Operation{Method: http.MethodPost, Path: "/v1/daemon/restart", OperationID: "restart-daemon",
		Summary: "Restart the daemon in place so updated SQLite config, engines, tools, and consensus settings take effect"},
		func(ctx context.Context, in *struct {
			WithJob bool `query:"with_job" doc:"Also stop the running step and restore the baseline"`
		}) (*struct {
			Body struct {
				Restarting bool `json:"restarting"`
				WithJob    bool `json:"with_job"`
			}
		}, error) {
			svc.RestartDaemon(in.WithJob)
			out := &struct {
				Body struct {
					Restarting bool `json:"restarting"`
					WithJob    bool `json:"with_job"`
				}
			}{}
			out.Body.Restarting, out.Body.WithJob = true, in.WithJob
			return out, nil
		})
	huma.Register(api, huma.Operation{Method: http.MethodPost, Path: "/v1/notify/test", OperationID: "notify-test",
		Summary: "Post a test notification to the default topic now and say what happened"},
		func(ctx context.Context, _ *struct{}) (*struct{ Body domain.NotifyTest }, error) {
			return &struct{ Body domain.NotifyTest }{Body: svc.NotifyTest(ctx, notify.Cause)}, nil
		})
	huma.Register(api, huma.Operation{Method: http.MethodGet, Path: "/v1/queue/order", OperationID: "get-queue-order",
		Summary: "The pending jobs in the order they will run, with a mark where the model server will be restarted"},
		func(ctx context.Context, _ *struct{}) (*struct {
			Body struct {
				Jobs []service.QueueEntry `json:"jobs"`
			}
		}, error) {
			entries, err := svc.Order(ctx)
			if err != nil {
				return nil, mapDomainErr(err)
			}
			out := &struct {
				Body struct {
					Jobs []service.QueueEntry `json:"jobs"`
				}
			}{}
			out.Body.Jobs = entries
			return out, nil
		})
	huma.Register(api, huma.Operation{Method: http.MethodGet, Path: "/v1/changes", OperationID: "wait-for-change",
		Summary: "Long poll: answers when the queue has changed since the counter value given, or after the wait. The counter is also in the queue state (seq)"},
		func(ctx context.Context, in *struct {
			Since int64 `query:"since" doc:"The counter value last seen; 0 answers at once"`
			Wait  int   `query:"wait" default:"25" minimum:"0" maximum:"60" doc:"Seconds to wait at most"`
		}) (*struct{ Body service.ChangeResult }, error) {
			return &struct{ Body service.ChangeResult }{Body: svc.WaitChange(ctx, in.Since, time.Duration(in.Wait)*time.Second)}, nil
		})
	type reservationOutput struct {
		Body struct {
			Reservation *domain.Reservation `json:"reservation"`
			Ended       *domain.Reservation `json:"ended,omitempty"`
		}
	}
	huma.Register(api, huma.Operation{Method: http.MethodGet, Path: "/v1/queue/reservation", OperationID: "get-reservation",
		Summary: "The reservation of the main lane that is in force; reservation is null when there is none"},
		func(ctx context.Context, _ *struct{}) (*reservationOutput, error) {
			r, err := svc.Reservation(ctx)
			if err != nil {
				return nil, mapDomainErr(err)
			}
			out := &reservationOutput{}
			out.Body.Reservation = r
			return out, nil
		})
	huma.Register(api, huma.Operation{Method: http.MethodPost, Path: "/v1/queue/reservation", OperationID: "reserve-queue", MaxBodyBytes: 1 << 16, SkipValidateBody: true,
		Summary: "Reserve the main lane for an owner: the main-lane jobs of other owners stay pending until it ends. Body: owner, minutes (1 to 1440), grace_minutes (0 to 120, default 5), hold_background, note. Refused while another reservation is in force"},
		func(ctx context.Context, in *jobDocInput) (*reservationOutput, error) {
			req, err := service.ParseReserve(in.RawBody)
			if err != nil {
				return nil, mapDomainErr(err)
			}
			r, err := svc.Reserve(ctx, req)
			if err != nil {
				return nil, mapDomainErr(err)
			}
			out := &reservationOutput{}
			out.Body.Reservation = r
			return out, nil
		})
	huma.Register(api, huma.Operation{Method: http.MethodDelete, Path: "/v1/queue/reservation", OperationID: "unreserve-queue",
		Summary: "Cancel the reservation of the main lane; ended is the reservation that was cancelled. 404 when there is none"},
		func(ctx context.Context, _ *struct{}) (*reservationOutput, error) {
			r, err := svc.Unreserve(ctx)
			if err != nil {
				return nil, mapDomainErr(err)
			}
			out := &reservationOutput{}
			out.Body.Ended = r
			return out, nil
		})
	huma.Register(api, huma.Operation{Method: http.MethodGet, Path: "/v1/disk", OperationID: "get-disk",
		Summary: "The watched volumes (name, path, size_bytes, used_bytes, free_bytes, min_free_bytes, status ok, low or unknown), and for each model root the sizes by model and variant and the unfinished downloads (partials: count, bytes, cache_bytes, the largest files), as of the last scan. Every size is in bytes. enabled is false when no volume or model root is configured"},
		func(ctx context.Context, _ *struct{}) (*struct{ Body *domain.DiskStatus }, error) {
			d, err := svc.Disk(ctx)
			if err != nil {
				return nil, mapDomainErr(err)
			}
			return &struct{ Body *domain.DiskStatus }{Body: d}, nil
		})
	huma.Register(api, huma.Operation{Method: http.MethodGet, Path: "/v1/resources", OperationID: "get-resources",
		Summary: "The resources tools may require (the daemon's resources block): for each its state (ready, not_ready, waking: the wake command was run and it is not ready yet, or unknown: not looked at yet), the last readiness check, wake and keepalive (when, result ok, exit or error, and the exit status; never any output), whether the keepalive runs now, the counts since the daemon started, the tools that require it and the jobs that wait for it (job, since, why: starting, yielded or paused). An empty list when none is configured"},
		func(ctx context.Context, _ *struct{}) (*struct{ Body []domain.ResourceStatus }, error) {
			return &struct{ Body []domain.ResourceStatus }{Body: svc.Resources(ctx)}, nil
		})
	huma.Register(api, huma.Operation{Method: http.MethodPost, Path: "/v1/disk/scan", OperationID: "rescan-disk", DefaultStatus: http.StatusAccepted,
		Summary: "Start a full scan of the model roots now; it runs in the background (scan.scanning in GET /v1/disk is true until it ends). 409 \"already scanning\" while one runs"},
		func(ctx context.Context, _ *struct{}) (*struct{ Body *domain.DiskStatus }, error) {
			if err := svc.DiskRescan(ctx); err != nil {
				return nil, mapDomainErr(err)
			}
			d, err := svc.Disk(ctx)
			if err != nil {
				return nil, mapDomainErr(err)
			}
			return &struct{ Body *domain.DiskStatus }{Body: d}, nil
		})
	huma.Register(api, huma.Operation{Method: http.MethodPost, Path: "/v1/queue/unhalt", OperationID: "unhalt-queue",
		Summary: "Clear the halt flag after a fatal error has been looked at. The answer's message says what the runner does first"},
		func(ctx context.Context, _ *struct{}) (*unhaltOutput, error) {
			res, err := svc.Unhalt(ctx)
			if err != nil {
				return nil, mapDomainErr(err)
			}
			q, err := svc.Queue(ctx)
			if err != nil {
				return nil, mapDomainErr(err)
			}
			out := &unhaltOutput{}
			out.Body.QueueState = *q
			out.Body.Message = res.Message
			return out, nil
		})
	for _, a := range []struct {
		name, summary string
		do            func(context.Context) error
	}{
		{"pause", "The runner finishes the current job, restores the baseline and waits", svc.Pause},
		{"resume", "The runner takes jobs again", svc.Resume},
	} {
		huma.Register(api, huma.Operation{Method: http.MethodPost, Path: "/v1/queue/" + a.name, OperationID: a.name + "-queue", Summary: a.summary},
			func(ctx context.Context, _ *struct{}) (*queueOutput, error) {
				if err := a.do(ctx); err != nil {
					return nil, mapDomainErr(err)
				}
				return state(ctx)
			})
	}
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *statusWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := w.ResponseWriter.(http.Hijacker); ok {
		return h.Hijack()
	}
	return nil, nil, fmt.Errorf("response writer does not support hijacking")
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// loggedPath is path as it may be logged: a signed artifact link's token is a credential and
// is never logged.
func loggedPath(p string) string {
	if strings.HasPrefix(p, domain.ArtifactLinkPathPrefix) {
		return domain.ArtifactLinkPathPrefix + "[redacted]"
	}
	return p
}

// WithMiddleware wraps the mux with panic recovery and request logging. Bodies are never
// logged.
func WithMiddleware(next http.Handler, log *slog.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		start := time.Now()
		defer func() {
			if rec := recover(); rec != nil {
				if rec == http.ErrAbortHandler {
					// A deliberate abort of a response already under way
					// (an export that failed midway): net/http drops the
					// connection, so the client sees an incomplete response.
					panic(rec)
				}
				log.Error("handler panic", "path", loggedPath(r.URL.Path), "panic", fmt.Sprint(rec), "stack", string(debug.Stack()))
				http.Error(w, `{"title":"internal error"}`, http.StatusInternalServerError)
				return
			}
			log.Debug("request", "method", r.Method, "path", loggedPath(r.URL.Path), "status", sw.status, "ms", time.Since(start).Milliseconds())
		}()
		gzipJSON(next).ServeHTTP(sw, r)
	})
}
