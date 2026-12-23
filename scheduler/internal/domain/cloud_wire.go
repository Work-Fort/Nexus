// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"sort"
	"time"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"github.com/Work-Fort/Proto/wire"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// The bodies of the cloud pool, pool check and cloud usage routes and the remote object of a
// cloud job's status are the shared Proto types of workfort.nexus.v1 (cloud.proto). The
// types here hold what Nexus knows; their Proto methods build the generated messages, and
// the wire package of Proto encodes them (snake_case ProtoJSON: an empty field is left out,
// and an int64 is a JSON string, which decoders accept as a number too).

// JobRemote is the remote object of a cloud job's status (run.build.remote): the provider
// task behind the job. It is absent for a local job. Its JSON is the Proto JobRemoteStatus
// wire form.
type JobRemote struct {
	Pool           string
	Provider       string
	TaskName       string
	ProviderJobID  string
	LogCursor      string
	State          string
	StatusReason   string
	QueuedSeconds  int64
	RunningSeconds int64
	EstimatedCost  float64
	Currency       string
}

// Proto is r as the generated JobRemoteStatus.
func (r *JobRemote) Proto() *nexusv1.JobRemoteStatus {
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

// MarshalJSON encodes r in the Proto wire form.
func (r JobRemote) MarshalJSON() ([]byte, error) { return wire.Marshal(r.Proto()) }

// UnmarshalJSON decodes the Proto wire form (an int64 as a string or a number).
func (r *JobRemote) UnmarshalJSON(b []byte) error {
	var m nexusv1.JobRemoteStatus
	if err := wire.Unmarshal(b, &m); err != nil {
		return err
	}
	*r = JobRemote{
		Pool: m.GetPool(), Provider: m.GetProvider(), TaskName: m.GetTaskName(), ProviderJobID: m.GetProviderJobId(),
		LogCursor: m.GetLogCursor(), State: m.GetState(), StatusReason: m.GetStatusReason(),
		QueuedSeconds: m.GetQueuedSeconds(), RunningSeconds: m.GetRunningSeconds(),
		EstimatedCost: m.GetEstimatedCost(), Currency: m.GetCurrency(),
	}
	return nil
}

// CloudProfileMisfit is a local build profile that names a pool but no longer fits it.
type CloudProfileMisfit struct {
	Profile string
	Reason  string
}

// CloudPoolStatus is the live state of a pool, beside its definition, for the pool routes.
type CloudPoolStatus struct {
	Running             int
	Pending             int
	Paused              bool
	Healthy             bool
	Brokered            bool
	EstimatedSpendToday float64
	Unfit               []CloudProfileMisfit
	// Region (the bootstrap account's) and LastCheck are shown in the admin detail only.
	Region    string
	LastCheck *CloudPoolCheck
}

// CloudPoolProto is a pool as the generated CloudPool: the list view, and with detail the
// admin detail too (account, region, queue, roles, bucket, last check). Never credentials.
func CloudPoolProto(name string, p *CloudPool, st CloudPoolStatus, detail bool) *nexusv1.CloudPool {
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
	out.LastCheck = st.LastCheck.Proto()
	return out
}

// ListCloudPoolsProto is the body of GET /v1/cloud/pools: every pool in name order, list
// view only; status gives each pool's live state.
func ListCloudPoolsProto(pools CloudPools, status func(name string) CloudPoolStatus) *nexusv1.ListCloudPoolsResponse {
	out := &nexusv1.ListCloudPoolsResponse{}
	for _, name := range pools.Names() {
		var st CloudPoolStatus
		if status != nil {
			st = status(name)
		}
		out.Pools = append(out.Pools, CloudPoolProto(name, pools[name], st, false))
	}
	return out
}

// CloudPoolCheckItem is one preflight item of a pool check.
type CloudPoolCheckItem struct {
	Name     string
	Required bool
	// Status: ok, failed, warning or skipped.
	Status string
	Detail string
}

// Check item results.
const (
	CheckOK      = "ok"
	CheckFailed  = "failed"
	CheckWarning = "warning"
	CheckSkipped = "skipped"
)

// CloudPoolCheck is the result of a pool check.
type CloudPoolCheck struct {
	Pool      string
	CheckedAt time.Time
	Items     []CloudPoolCheckItem
}

// Healthy reports whether no required item failed (a skipped required item counts as
// failed: it was not proven).
func (c *CloudPoolCheck) Healthy() bool {
	if c == nil {
		return false
	}
	for _, it := range c.Items {
		if it.Required && it.Status != CheckOK && it.Status != CheckWarning {
			return false
		}
	}
	return true
}

// Proto is c as the generated CloudPoolCheck.
func (c *CloudPoolCheck) Proto() *nexusv1.CloudPoolCheck {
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

// CloudUsageRow is one provider task (one attempt of one job).
type CloudUsageRow struct {
	JobID         string
	Attempt       int
	Owner         string
	Pool          string
	Provider      string
	ProviderJobID string
	VCPUsMilli    int
	MemoryMiB     int
	GPUs          int
	DiskGiB       int
	Arch          string
	SubmittedAt   *time.Time
	StartedAt     *time.Time
	FinishedAt    *time.Time
	BilledSeconds int64
	Outcome       string
	Reason        string
	EstimatedCost float64
	Currency      string
}

func protoTime(t *time.Time) *timestamppb.Timestamp {
	if t == nil || t.IsZero() {
		return nil
	}
	return timestamppb.New(*t)
}

// Proto is r as the generated CloudUsageRow.
func (r *CloudUsageRow) Proto() *nexusv1.CloudUsageRow {
	return &nexusv1.CloudUsageRow{
		JobId: r.JobID, Attempt: int32(r.Attempt), Owner: r.Owner, Pool: r.Pool, Provider: r.Provider,
		ProviderJobId: r.ProviderJobID, VcpusMilli: int32(r.VCPUsMilli), MemoryMib: int32(r.MemoryMiB),
		Gpus: int32(r.GPUs), DiskGib: int32(r.DiskGiB), Arch: r.Arch,
		SubmittedAt: protoTime(r.SubmittedAt), StartedAt: protoTime(r.StartedAt), FinishedAt: protoTime(r.FinishedAt),
		BilledSeconds: r.BilledSeconds, Outcome: r.Outcome, Reason: r.Reason,
		EstimatedCost: r.EstimatedCost, Currency: r.Currency,
	}
}

// CloudUsageProto is the body of GET /v1/usage/cloud: the rows in the order given, and one
// total per currency in currency order (rows without a price in the total with an empty
// currency).
func CloudUsageProto(rows []CloudUsageRow) *nexusv1.CloudUsageResponse {
	out := &nexusv1.CloudUsageResponse{}
	totals := map[string]*nexusv1.CloudUsageTotal{}
	for i := range rows {
		r := &rows[i]
		out.Rows = append(out.Rows, r.Proto())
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
