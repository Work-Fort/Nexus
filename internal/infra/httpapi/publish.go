// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"context"
	"net/http"

	"github.com/danielgtaylor/huma/v2"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
)

// PublishStatusOutput is the response of GET and PUT /v1/node/publish.
type PublishStatusOutput struct {
	Body app.PublishStatus
}

func registerPublishRoutes(api huma.API, svc *app.VMService) {
	huma.Register(api, huma.Operation{
		OperationID: "get-node-publish",
		Method:      http.MethodGet,
		Path:        "/v1/node/publish",
		Summary:     "Show how this node publishes VM endpoints on host ports",
		Description: "Returns the publish settings (publish addresses, port range, allowed sources), " +
			"the live published endpoints and why any are not published.",
		Tags: []string{"Node"},
	}, func(ctx context.Context, _ *struct{}) (*PublishStatusOutput, error) {
		st, err := svc.PublishStatus(ctx)
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &PublishStatusOutput{Body: st}, nil
	})
	huma.Register(api, huma.Operation{
		OperationID: "set-node-publish",
		Method:      http.MethodPut,
		Path:        "/v1/node/publish",
		Summary:     "Set how this node publishes VM endpoints on host ports",
		Description: "Stores the publish settings and applies them at once. Every endpoint whose roles are not only " +
			"metrics or preview gets a host port from the range on each publish address, reachable only from the allowed sources. " +
			"The node's advertised address must be one of the publish addresses. Empty settings stop publishing.",
		Tags: []string{"Node"},
	}, func(ctx context.Context, input *struct {
		Body domain.PublishSettings
	}) (*PublishStatusOutput, error) {
		if _, err := svc.SetPublishSettings(ctx, input.Body); err != nil {
			// Settings that were stored but not applied still show in the status.
			if st, sErr := svc.PublishStatus(ctx); sErr == nil && st.Error != "" {
				return &PublishStatusOutput{Body: st}, nil
			}
			return nil, mapDomainError(err)
		}
		st, err := svc.PublishStatus(ctx)
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &PublishStatusOutput{Body: st}, nil
	})
}
