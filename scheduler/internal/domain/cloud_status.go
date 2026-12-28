// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

// What Nexus knows about its cloud pools, pool checks, cloud usage and the provider task of
// a cloud job. The bodies of those routes are the shared Proto types of workfort.nexus.v1
// (cloud.proto); scheduler/internal/infra/cloudwire translates these types into them.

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

// jobRemoteJSON is the stored and served form of JobRemote: that of the Proto
// JobRemoteStatus (snake_case, empty fields left out, an int64 as a string), with the
// fields in the order of the message. cloudwire's tests hold the two equal byte for byte.
type jobRemoteJSON struct {
	Pool           string    `json:"pool,omitempty"`
	Provider       string    `json:"provider,omitempty"`
	TaskName       string    `json:"task_name,omitempty"`
	ProviderJobID  string    `json:"provider_job_id,omitempty"`
	LogCursor      string    `json:"log_cursor,omitempty"`
	State          string    `json:"state,omitempty"`
	StatusReason   string    `json:"status_reason,omitempty"`
	QueuedSeconds  wireInt64 `json:"queued_seconds,omitempty"`
	RunningSeconds wireInt64 `json:"running_seconds,omitempty"`
	EstimatedCost  float64   `json:"estimated_cost,omitempty"`
	Currency       string    `json:"currency,omitempty"`
}

// wireInt64 is an int64 written as a JSON string and read from a string or a number.
type wireInt64 int64

func (n wireInt64) MarshalJSON() ([]byte, error) {
	return []byte(`"` + strconv.FormatInt(int64(n), 10) + `"`), nil
}

func (n *wireInt64) UnmarshalJSON(b []byte) error {
	s := string(b)
	if s == "null" {
		return nil
	}
	v, err := strconv.ParseInt(strings.Trim(s, `"`), 10, 64)
	if err != nil {
		return err
	}
	*n = wireInt64(v)
	return nil
}

// MarshalJSON encodes r in the Proto wire form.
func (r JobRemote) MarshalJSON() ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	// HTML escaping is left to the encoder r is part of.
	enc.SetEscapeHTML(false)
	err := enc.Encode(jobRemoteJSON{
		Pool: r.Pool, Provider: r.Provider, TaskName: r.TaskName, ProviderJobID: r.ProviderJobID,
		LogCursor: r.LogCursor, State: r.State, StatusReason: r.StatusReason,
		QueuedSeconds: wireInt64(r.QueuedSeconds), RunningSeconds: wireInt64(r.RunningSeconds),
		EstimatedCost: r.EstimatedCost, Currency: r.Currency,
	})
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), err
}

// UnmarshalJSON decodes the Proto wire form (an int64 as a string or a number).
func (r *JobRemote) UnmarshalJSON(b []byte) error {
	var m jobRemoteJSON
	if err := json.Unmarshal(b, &m); err != nil {
		return err
	}
	*r = JobRemote{
		Pool: m.Pool, Provider: m.Provider, TaskName: m.TaskName, ProviderJobID: m.ProviderJobID,
		LogCursor: m.LogCursor, State: m.State, StatusReason: m.StatusReason,
		QueuedSeconds: int64(m.QueuedSeconds), RunningSeconds: int64(m.RunningSeconds),
		EstimatedCost: m.EstimatedCost, Currency: m.Currency,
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
