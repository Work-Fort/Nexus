// SPDX-License-Identifier: Apache-2.0

// Package cloudwire translates the scheduler's cloud domain types into the shared Proto
// types of workfort.nexus.v1 (cloud.proto): the bodies of the cloud pool, pool check and
// cloud usage routes and the remote object of a cloud job's status. The wire package of
// Proto encodes them (snake_case ProtoJSON: an empty field is left out, and an int64 is a
// JSON string, which decoders accept as a number too).
package cloudwire

import (
	"sort"
	"time"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// JobRemote is r as the generated JobRemoteStatus.
func JobRemote(r *domain.JobRemote) *nexusv1.JobRemoteStatus {
	if r == nil {
		return nil
	}
	return &nexusv1.JobRemoteStatus{
		Pool: r.Pool, Provider: r.Provider, TaskName: r.TaskName, ProviderJobId: r.ProviderJobID,
		LogCursor: r.LogCursor, State: r.State, StatusReason: r.StatusReason,
		QueuedSeconds: r.QueuedSeconds, RunningSeconds: r.RunningSeconds,
		EstimatedCost: r.EstimatedCost, Currency: r.Currency,
	}
}

// CloudPool is a pool as the generated CloudPool: the list view, and with detail the
// admin detail too (account, region, queue, roles, bucket, last check). Never credentials.
func CloudPool(name string, p *domain.CloudPool, st domain.CloudPoolStatus, detail bool) *nexusv1.CloudPool {
	out := &nexusv1.CloudPool{
		Name: name, Running: int32(st.Running), Pending: int32(st.Pending),
		Paused: st.Paused, Healthy: st.Healthy, Brokered: st.Brokered,
		EstimatedSpendToday: st.EstimatedSpendToday,
	}
	for _, m := range st.Unfit {
		out.UnfitProfiles = append(out.UnfitProfiles, &nexusv1.CloudProfileMisfit{Profile: m.Profile, Reason: m.Reason})
	}
	if p == nil {
		return out
	}
	out.Provider = p.Provider
	out.Limits = &nexusv1.CloudPoolLimits{
		Vcpus: int32(p.Limits.VCPUs), MemoryGib: int32(p.Limits.MemoryGiB),
		Gpus: int32(p.Limits.GPUs), DiskGib: int32(p.Limits.DiskGiB),
	}
	out.MaxConcurrent, out.MaxJobMinutes, out.MaxQueueMinutes = int32(p.MaxConcurrent), int32(p.MaxJobMinutes), int32(p.MaxQueueMinutes)
	if p.Price != nil {
		out.Currency = p.Price.Currency
	}
	out.DailyBudget = p.DailyBudget
	out.DeviceClasses = append([]string(nil), p.DeviceClasses...)
	out.Architectures = append([]string(nil), p.Architectures...)
	if !detail {
		return out
	}
	out.Account, out.Region, out.Bucket = p.Account, st.Region, p.Staging.Bucket
	if b := p.AWSBatch; b != nil {
		out.Queue, out.ExecutionRole, out.JobRole = b.JobQueue, b.ExecutionRoleARN, b.JobRoleARN
	}
	out.LastCheck = CloudPoolCheck(st.LastCheck)
	return out
}

// ListCloudPools is the body of GET /v1/cloud/pools: every pool in name order, list
// view only; status gives each pool's live state.
func ListCloudPools(pools domain.CloudPools, status func(name string) domain.CloudPoolStatus) *nexusv1.ListCloudPoolsResponse {
	out := &nexusv1.ListCloudPoolsResponse{}
	for _, name := range pools.Names() {
		var st domain.CloudPoolStatus
		if status != nil {
			st = status(name)
		}
		out.Pools = append(out.Pools, CloudPool(name, pools[name], st, false))
	}
	return out
}

// CloudPoolCheck is c as the generated CloudPoolCheck.
func CloudPoolCheck(c *domain.CloudPoolCheck) *nexusv1.CloudPoolCheck {
	if c == nil {
		return nil
	}
	out := &nexusv1.CloudPoolCheck{Pool: c.Pool, Healthy: c.Healthy()}
	if !c.CheckedAt.IsZero() {
		out.CheckedAt = timestamppb.New(c.CheckedAt)
	}
	for _, it := range c.Items {
		out.Items = append(out.Items, &nexusv1.CloudPoolCheckItem{Name: it.Name, Required: it.Required, Status: it.Status, Detail: it.Detail})
	}
	return out
}

func protoTime(t *time.Time) *timestamppb.Timestamp {
	if t == nil || t.IsZero() {
		return nil
	}
	return timestamppb.New(*t)
}

// CloudUsageRow is r as the generated CloudUsageRow.
func CloudUsageRow(r *domain.CloudUsageRow) *nexusv1.CloudUsageRow {
	return &nexusv1.CloudUsageRow{
		JobId: r.JobID, Attempt: int32(r.Attempt), Owner: r.Owner, Pool: r.Pool, Provider: r.Provider,
		ProviderJobId: r.ProviderJobID, VcpusMilli: int32(r.VCPUsMilli), MemoryMib: int32(r.MemoryMiB),
		Gpus: int32(r.GPUs), DiskGib: int32(r.DiskGiB), Arch: r.Arch,
		SubmittedAt: protoTime(r.SubmittedAt), StartedAt: protoTime(r.StartedAt), FinishedAt: protoTime(r.FinishedAt),
		BilledSeconds: r.BilledSeconds, Outcome: r.Outcome, Reason: r.Reason,
		EstimatedCost: r.EstimatedCost, Currency: r.Currency,
	}
}

// CloudUsage is the body of GET /v1/usage/cloud: the rows in the order given, and one
// total per currency in currency order (rows without a price in the total with an empty
// currency).
func CloudUsage(rows []domain.CloudUsageRow) *nexusv1.CloudUsageResponse {
	out := &nexusv1.CloudUsageResponse{}
	totals := map[string]*nexusv1.CloudUsageTotal{}
	for i := range rows {
		r := &rows[i]
		out.Rows = append(out.Rows, CloudUsageRow(r))
		t := totals[r.Currency]
		if t == nil {
			t = &nexusv1.CloudUsageTotal{Currency: r.Currency}
			totals[r.Currency] = t
		}
		t.Tasks++
		t.BilledSeconds += r.BilledSeconds
		t.EstimatedCost += r.EstimatedCost
	}
	cur := make([]string, 0, len(totals))
	for c := range totals {
		cur = append(cur, c)
	}
	sort.Strings(cur)
	for _, c := range cur {
		out.Totals = append(out.Totals, totals[c])
	}
	return out
}
