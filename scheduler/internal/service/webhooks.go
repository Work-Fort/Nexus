// SPDX-License-Identifier: Apache-2.0
package service

import (
	"context"
	"fmt"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// errWebhooksOff: the daemon runs without the webhook dispatcher.
var errWebhooksOff = fmt.Errorf("webhooks are not available on this daemon: %w", rootdomain.ErrUnavailable)

// Webhooks returns the webhook subscription admin, or one that refuses every call when the
// daemon has none.
func (s *Service) Webhooks() domain.WebhookAdmin {
	if s.webhooks == nil {
		return webhooksOff{}
	}
	return s.webhooks
}

type webhooksOff struct{}

func (webhooksOff) CreateWebhook(context.Context, domain.WebhookInput) (domain.CreatedWebhook, error) {
	return domain.CreatedWebhook{}, errWebhooksOff
}
func (webhooksOff) ListWebhooks(context.Context) ([]domain.WebhookSubscription, error) {
	return nil, errWebhooksOff
}
func (webhooksOff) GetWebhook(context.Context, string) (domain.WebhookSubscription, error) {
	return domain.WebhookSubscription{}, errWebhooksOff
}
func (webhooksOff) DeleteWebhook(context.Context, string) error { return errWebhooksOff }
func (webhooksOff) ReplayWebhook(context.Context, string, string) (int, error) {
	return 0, errWebhooksOff
}
func (webhooksOff) WebhookDeliveries(context.Context, string, int) ([]domain.WebhookDelivery, error) {
	return nil, errWebhooksOff
}
