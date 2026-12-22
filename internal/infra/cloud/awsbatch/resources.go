// SPDX-License-Identifier: Apache-2.0
package awsbatch

import (
	"fmt"
	"strconv"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/batch/types"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// Platforms a pool's job queue can run on.
const (
	PlatformFargate = "fargate"
	PlatformEC2     = "ec2"
)

const mib = 1 << 20

// Resources is what a task is submitted with, after rounding. These are the
// figures recorded for accounting.
type Resources struct {
	CPUMilli  int64 // vCPU × 1000
	MemoryMiB int64
	GPUs      int
}

// VCPUString renders CPUMilli the way the provider expects ("0.25", "2").
func (r Resources) VCPUString() string {
	return strconv.FormatFloat(float64(r.CPUMilli)/1000, 'f', -1, 64)
}

// initShare is the stager init container's fixed share of a task.
var initShare = Resources{CPUMilli: 250, MemoryMiB: 128}

// Split is a task's resources divided between its containers. Task is what
// the provider bills and what is recorded for accounting; Init is zero when
// the task has no init container.
type Split struct {
	Task, Main, Init Resources
}

// SplitResources rounds spec for the platform and divides the result between
// the main container and, when withInit is set, the stager init container.
// Every container carries its own VCPU and MEMORY requirement (the provider
// refuses a multi-container definition otherwise). On Fargate the provider
// sizes the task from the sum of its containers, and that sum must be a
// supported size, so the init share is added before rounding and the main
// container gets the rest, never less than the request. On EC2 the init
// share is added on top of the main container's.
func SplitResources(platform string, spec domain.WorkloadSpec, withInit bool) (Split, error) {
	if !withInit {
		res, err := RoundResources(platform, spec)
		return Split{Task: res, Main: res}, err
	}
	if spec.Resources.MemoryBytes <= 0 {
		return Split{}, fmt.Errorf("aws batch: a memory request is required: %w", domain.ErrValidation)
	}
	switch platform {
	case PlatformFargate, "":
		s := spec
		if s.CPUMilli <= 0 {
			s.CPUMilli = 1000
		}
		s.CPUMilli += initShare.CPUMilli
		s.Resources.MemoryBytes += initShare.MemoryMiB * mib
		task, err := RoundResources(platform, s)
		if err != nil {
			return Split{}, err
		}
		main := Resources{CPUMilli: task.CPUMilli - initShare.CPUMilli, MemoryMiB: task.MemoryMiB - initShare.MemoryMiB}
		return Split{Task: task, Main: main, Init: initShare}, nil
	default:
		main, err := RoundResources(platform, spec)
		if err != nil {
			return Split{}, err
		}
		task := Resources{CPUMilli: main.CPUMilli + initShare.CPUMilli, MemoryMiB: main.MemoryMiB + initShare.MemoryMiB, GPUs: main.GPUs}
		return Split{Task: task, Main: main, Init: initShare}, nil
	}
}

// requirements renders r as the provider's resource requirements.
func (r Resources) requirements() []types.ResourceRequirement {
	reqs := []types.ResourceRequirement{
		{Type: types.ResourceTypeVcpu, Value: aws.String(r.VCPUString())},
		{Type: types.ResourceTypeMemory, Value: aws.String(strconv.FormatInt(r.MemoryMiB, 10))},
	}
	if r.GPUs > 0 {
		reqs = append(reqs, types.ResourceRequirement{Type: types.ResourceTypeGpu, Value: aws.String(strconv.Itoa(r.GPUs))})
	}
	return reqs
}

// fargateCombo is one supported Fargate CPU size and its memory choices.
type fargateCombo struct {
	cpuMilli int64
	memMiB   []int64
}

func memRange(from, to, step int64) []int64 {
	var out []int64
	for m := from; m <= to; m += step {
		out = append(out, m)
	}
	return out
}

// fargateCombos lists the provider's supported CPU and memory pairs in
// ascending order.
var fargateCombos = []fargateCombo{
	{250, []int64{512, 1024, 2048}},
	{500, memRange(1024, 4096, 1024)},
	{1000, memRange(2048, 8192, 1024)},
	{2000, memRange(4096, 16384, 1024)},
	{4000, memRange(8192, 30720, 1024)},
	{8000, memRange(16384, 61440, 4096)},
	{16000, memRange(32768, 122880, 8192)},
}

// RoundResources returns the resources a spec is submitted with on the given
// platform. Fargate requests are rounded up to the nearest supported CPU and
// memory pair; Fargate refuses GPUs. EC2 requests round CPU up to a whole
// vCPU and memory up to a whole MiB. No maximum is hard-coded beyond what the
// platform itself offers; the pool's limits are the bound.
func RoundResources(platform string, spec domain.WorkloadSpec) (Resources, error) {
	cpu := spec.CPUMilli
	if cpu <= 0 {
		cpu = 1000
	}
	memMiB := (spec.Resources.MemoryBytes + mib - 1) / mib
	if memMiB <= 0 {
		return Resources{}, fmt.Errorf("aws batch: a memory request is required: %w", domain.ErrValidation)
	}
	switch platform {
	case PlatformFargate, "":
		if spec.GPUs > 0 {
			return Resources{}, fmt.Errorf("aws batch: fargate does not support gpus (use an ec2-backed queue): %w", domain.ErrValidation)
		}
		for _, c := range fargateCombos {
			if c.cpuMilli < cpu {
				continue
			}
			for _, m := range c.memMiB {
				if m >= memMiB {
					return Resources{CPUMilli: c.cpuMilli, MemoryMiB: m}, nil
				}
			}
		}
		return Resources{}, fmt.Errorf("aws batch: no fargate size fits %d mCPU and %d MiB: %w", cpu, memMiB, domain.ErrValidation)
	case PlatformEC2:
		whole := (cpu + 999) / 1000 * 1000
		return Resources{CPUMilli: whole, MemoryMiB: memMiB, GPUs: spec.GPUs}, nil
	default:
		return Resources{}, fmt.Errorf("aws batch: unknown platform %q: %w", platform, domain.ErrValidation)
	}
}
