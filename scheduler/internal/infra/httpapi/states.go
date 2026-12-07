package httpapi

import (
	"context"
	"net/http"

	"github.com/danielgtaylor/huma/v2"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

type stateNameInput struct {
	Name string `path:"name" maxLength:"48" doc:"State name"`
}

// registerStateRoutes adds the named states: what the model server runs while the queue
// has no experiment. /v1/states is the collection; /v1/state/... are the actions.
func registerStateRoutes(api huma.API, svc *service.Service) {
	huma.Register(api, huma.Operation{Method: http.MethodGet, Path: "/v1/states", OperationID: "list-states",
		Summary: "One page of states in name order, with the default, the installed one and what each renders to"},
		func(ctx context.Context, in *struct {
			Limit  int `query:"limit" default:"100" minimum:"1" maximum:"500"`
			Offset int `query:"offset" default:"0" minimum:"0"`
		}) (*struct{ Body *service.StateList }, error) {
			res, err := svc.ListStates(ctx, in.Limit, in.Offset)
			if err != nil {
				return nil, mapDomainErr(err)
			}
			return &struct{ Body *service.StateList }{Body: res}, nil
		})

	huma.Register(api, huma.Operation{Method: http.MethodGet, Path: "/v1/states/{name}", OperationID: "get-state",
		Summary: "One state with the unit it renders to, its sha256 and the diff against the baseline"},
		func(ctx context.Context, in *stateNameInput) (*struct{ Body *service.StateDetail }, error) {
			res, err := svc.GetState(ctx, in.Name)
			if err != nil {
				return nil, mapDomainErr(err)
			}
			return &struct{ Body *service.StateDetail }{Body: res}, nil
		})

	huma.Register(api, huma.Operation{Method: http.MethodPut, Path: "/v1/states/{name}", OperationID: "set-state",
		Summary: "Create or replace a state: {description, server}; the server block is checked like a job's", MaxBodyBytes: 1 << 20, SkipValidateBody: true},
		func(ctx context.Context, in *struct {
			Name    string `path:"name" maxLength:"48"`
			By      string `query:"by" maxLength:"48" doc:"Who asks, for the log of changes"`
			RawBody []byte `contentType:"application/json"`
		}) (*struct{ Body *service.StateSetResult }, error) {
			res, err := svc.SetState(ctx, in.Name, in.RawBody, in.By)
			if err != nil {
				return nil, mapDomainErr(err)
			}
			return &struct{ Body *service.StateSetResult }{Body: res}, nil
		})

	huma.Register(api, huma.Operation{Method: http.MethodDelete, Path: "/v1/states/{name}", OperationID: "remove-state",
		Summary: "Remove a state; refused while it is the default, installed or about to be applied"},
		func(ctx context.Context, in *struct {
			Name string `path:"name" maxLength:"48"`
			By   string `query:"by" maxLength:"48"`
		}) (*struct {
			Body struct {
				Removed string `json:"removed"`
			}
		}, error) {
			if err := svc.RemoveState(ctx, in.Name, in.By); err != nil {
				return nil, mapDomainErr(err)
			}
			out := &struct {
				Body struct {
					Removed string `json:"removed"`
				}
			}{}
			out.Body.Removed = in.Name
			return out, nil
		})

	huma.Register(api, huma.Operation{Method: http.MethodPost, Path: "/v1/state/apply", OperationID: "apply-state",
		Summary: "Switch the model server to a state (or, without a name, to the baseline unit) while the queue has no work"},
		func(ctx context.Context, in *struct {
			Name     string `query:"name" maxLength:"48" doc:"The state; empty for the baseline unit"`
			WhenIdle bool   `query:"when_idle" doc:"If the queue is working, do it once when the queue next empties instead of refusing"`
			By       string `query:"by" maxLength:"48"`
		}) (*struct{ Body *service.StateApplyResult }, error) {
			res, err := svc.ApplyState(ctx, in.Name, in.WhenIdle, in.By)
			if err != nil {
				return nil, mapDomainErr(err)
			}
			return &struct{ Body *service.StateApplyResult }{Body: res}, nil
		})

	huma.Register(api, huma.Operation{Method: http.MethodPost, Path: "/v1/state/default", OperationID: "set-default-state",
		Summary: "Designate the state the machine returns to when the queue's work ends; without a name, none (the baseline unit is restored)"},
		func(ctx context.Context, in *struct {
			Name string `query:"name" maxLength:"48"`
			By   string `query:"by" maxLength:"48"`
		}) (*struct{ Body *service.StateDefaultResult }, error) {
			res, err := svc.SetDefaultState(ctx, in.Name, in.By)
			if err != nil {
				return nil, mapDomainErr(err)
			}
			return &struct{ Body *service.StateDefaultResult }{Body: res}, nil
		})

	huma.Register(api, huma.Operation{Method: http.MethodPost, Path: "/v1/state/import", OperationID: "import-states",
		Summary: "Bring the states of a seed document into the database: {states: [{name, description, server}], default}", MaxBodyBytes: 4 << 20, SkipValidateBody: true},
		func(ctx context.Context, in *struct {
			Replace bool   `query:"replace" doc:"Let the seed win over states that were changed or removed through the API"`
			By      string `query:"by" maxLength:"48"`
			RawBody []byte `contentType:"application/json"`
		}) (*struct{ Body *service.ImportResult }, error) {
			res, err := svc.ImportStates(ctx, in.RawBody, in.Replace, in.By)
			if err != nil {
				return nil, mapDomainErr(err)
			}
			return &struct{ Body *service.ImportResult }{Body: res}, nil
		})

	huma.Register(api, huma.Operation{Method: http.MethodGet, Path: "/v1/state/changes", OperationID: "list-state-changes",
		Summary: "The log of state changes, newest first: what the machine was switched to outside the queue, when and by whom"},
		func(ctx context.Context, in *struct {
			Limit int `query:"limit" default:"50" minimum:"1" maximum:"500"`
		}) (*struct {
			Body struct {
				Changes []domain.StateChange `json:"changes"`
			}
		}, error) {
			changes, err := svc.StateChanges(ctx, in.Limit)
			if err != nil {
				return nil, mapDomainErr(err)
			}
			out := &struct {
				Body struct {
					Changes []domain.StateChange `json:"changes"`
				}
			}{}
			out.Body.Changes = changes
			return out, nil
		})
}
