// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/eventwire"
)

// wireEmitter hands emit each event as the Proto message the webhook adapter
// makes of it.
func wireEmitter(emit func(context.Context, string, time.Time, map[string]string, proto.Message) error) app.WebhookEmitter {
	return func(ctx context.Context, typ string, at time.Time, labels map[string]string, ev domain.VMWebhookEvent) error {
		return emit(ctx, typ, at, labels, eventwire.VMEvent(ev))
	}
}
