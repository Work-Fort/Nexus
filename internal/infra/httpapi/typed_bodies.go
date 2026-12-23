// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"github.com/danielgtaylor/huma/v2"

	"github.com/Work-Fort/Nexus/internal/infra/typedbody"
)

// typedBodies decodes the bodies of the VM API's typed routes with their
// generated Proto types (see typedbody.Middleware).
func typedBodies(api huma.API) func(huma.Context, func(huma.Context)) {
	return typedbody.Middleware(api)
}

var (
	requestSchema = typedbody.RequestSchema
	resolveSchema = typedbody.ResolveSchema
)
