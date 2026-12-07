// Package none is the GPU clocks adapter of a daemon with the feature off (gpu_clocks.driver
// none): there is no device, and every call says so.
package none

import (
	"context"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// Adapter has no device.
type Adapter struct{}

var _ domain.GPUClocker = Adapter{}

func unavailable() error { return &domain.GPUUnavailable{Reason: "disabled"} }

func (Adapter) Describe(context.Context) (domain.GPUDevice, error) {
	return domain.GPUDevice{}, unavailable()
}
func (Adapter) Read(context.Context) (domain.GPUClockState, error) {
	return domain.GPUClockState{}, unavailable()
}
func (Adapter) Apply(context.Context, domain.GPUClockSetting) error { return unavailable() }
func (Adapter) Restore(context.Context, domain.GPUClockState) error {
	return unavailable()
}
