// SPDX-License-Identifier: Apache-2.0

package domain

import "time"

// JobEventHeader holds the fields every job event carries.
type JobEventHeader struct {
	JobID   string
	Owner   string
	Labels  map[string]string
	State   string
	At      time.Time
	LinkAPI string
	LinkWeb string
}

// JobSubmittedData is the data of job.submitted.
type JobSubmittedData struct {
	JobEventHeader
	Priority int
	Lane     string
	Attempt  int
	RetryOf  string
}

// JobStartedData is the data of job.started.
type JobStartedData struct {
	JobEventHeader
	Attempt   int
	Lane      string
	Runtime   string
	CloudPool string
}

// JobStepFinishedData is the data of job.step_finished.
type JobStepFinishedData struct {
	JobEventHeader
	StepIndex int
	Step      string
	Tool      string
	Outcome   string
	ExitCode  *int
	Error     string
	SkipWhen  string
	PassWhen  string
}

// JobArtifactLink is an artifact with its download link.
type JobArtifactLink struct {
	Name   string
	Bytes  int64
	SHA256 string
	URL    string
}

// JobArtifactsReadyData is the data of job.artifacts_ready.
type JobArtifactsReadyData struct {
	JobEventHeader
	Commit        string
	Artifacts     []JobArtifactLink
	ArtifactBytes int64
}

// JobFinishedData is the data of job.finished.
type JobFinishedData struct {
	JobEventHeader
	Error       string
	ErrorDetail string
	SinkReceipt *OutputSinkReceipt
	Runtime     string
	CloudPool   string
}
