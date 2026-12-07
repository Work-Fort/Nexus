package httpapi

import (
	"context"
	"net/http"

	"github.com/danielgtaylor/huma/v2"

	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

type engineStateName struct {
	Name string `path:"name" maxLength:"48"`
}

// registerEngineStateRoutes adds the engine states: named settings of a configured engine that
// a job may refer to in its server block. They are never run while the queue is idle.
func registerEngineStateRoutes(api huma.API, svc *service.Service) {
	huma.Register(api, huma.Operation{Method: http.MethodGet, Path: "/v1/engine-states", OperationID: "list-engine-states",
		Summary: "One page of engine states in name order, each with its last check (verify) and the number of queued jobs made from it"},
		func(ctx context.Context, in *struct {
			Limit  int `query:"limit" default:"100" minimum:"1" maximum:"500"`
			Offset int `query:"offset" default:"0" minimum:"0"`
		}) (*struct{ Body *service.EngineStateList }, error) {
			res, err := svc.ListEngineStates(ctx, in.Limit, in.Offset)
			if err != nil {
				return nil, mapDomainErr(err)
			}
			return &struct{ Body *service.EngineStateList }{Body: res}, nil
		})

	huma.Register(api, huma.Operation{Method: http.MethodGet, Path: "/v1/engine-states/{name}", OperationID: "get-engine-state",
		Summary: "One engine state"},
		func(ctx context.Context, in *engineStateName) (*struct{ Body *service.EngineStateView }, error) {
			res, err := svc.GetEngineState(ctx, in.Name)
			if err != nil {
				return nil, mapDomainErr(err)
			}
			return &struct{ Body *service.EngineStateView }{Body: res}, nil
		})

	huma.Register(api, huma.Operation{Method: http.MethodPut, Path: "/v1/engine-states/{name}", OperationID: "set-engine-state",
		Summary: "Create or replace an engine state: {description, server}; the server block names an engine and is checked like a job's. A check against the machine starts in the background", MaxBodyBytes: 1 << 20, SkipValidateBody: true},
		func(ctx context.Context, in *struct {
			Name    string `path:"name" maxLength:"48"`
			RawBody []byte `contentType:"application/json"`
		}) (*struct{ Body *service.EngineStateSetResult }, error) {
			res, err := svc.SetEngineState(ctx, in.Name, in.RawBody)
			if err != nil {
				return nil, mapDomainErr(err)
			}
			return &struct{ Body *service.EngineStateSetResult }{Body: res}, nil
		})

	huma.Register(api, huma.Operation{Method: http.MethodDelete, Path: "/v1/engine-states/{name}", OperationID: "remove-engine-state",
		Summary: "Remove an engine state. Jobs made from it keep the settings they were given"},
		func(ctx context.Context, in *engineStateName) (*struct {
			Body struct {
				Removed string `json:"removed"`
			}
		}, error) {
			if err := svc.RemoveEngineState(ctx, in.Name); err != nil {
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

	huma.Register(api, huma.Operation{Method: http.MethodPost, Path: "/v1/engine-states/{name}/verify", OperationID: "verify-engine-state",
		Summary: "Check the state now, by the engine's rules in the configuration, the directories under the models root and the image in the machine's store; the result is kept with the state"},
		func(ctx context.Context, in *engineStateName) (*struct{ Body *service.EngineStateView }, error) {
			res, err := svc.VerifyEngineState(ctx, in.Name)
			if err != nil {
				return nil, mapDomainErr(err)
			}
			return &struct{ Body *service.EngineStateView }{Body: res}, nil
		})

	huma.Register(api, huma.Operation{Method: http.MethodPost, Path: "/v1/engine-states/{name}/resolve", OperationID: "resolve-engine-state",
		Summary: "What a job gets from the state with overrides (image_tag, flags, env, models_dir, memory_gib) on top: the settings, the command line, and the problems or warnings. Changes nothing", MaxBodyBytes: 1 << 20, SkipValidateBody: true},
		func(ctx context.Context, in *struct {
			Name    string `path:"name" maxLength:"48"`
			RawBody []byte `contentType:"application/json"`
		}) (*struct{ Body *service.EngineStateResolved }, error) {
			res, err := svc.ResolveEngineState(ctx, in.Name, in.RawBody)
			if err != nil {
				return nil, mapDomainErr(err)
			}
			return &struct{ Body *service.EngineStateResolved }{Body: res}, nil
		})
}
