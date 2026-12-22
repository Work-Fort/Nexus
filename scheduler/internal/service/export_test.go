package service

import "time"

// SetGPUClockForTest sets the clock of the GPU status reading's cache (see Runner.gpuClock),
// so a test steps past the cache time instead of sleeping through it. Set it before the
// runner or the readings start.
func SetGPUClockForTest(r *Runner, now func() time.Time) { r.gpuNow = now }
