package service_test

import (
	"context"

	"nexus/internal/domain"
	"nexus/internal/service"
)

// queueRead is the status as it is once the refreshers have looked at the machine: tests that
// do not start them make the readings by hand.
func queueRead(ctx context.Context, s *service.Service) (*domain.QueueState, error) {
	s.RefreshReadings(ctx)
	return s.Queue(ctx)
}
