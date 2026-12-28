// SPDX-License-Identifier: Apache-2.0

package webhooks

import (
	"fmt"

	commonv1 "github.com/Work-Fort/Proto/gen/go/workfort/common/v1"
	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// Message is an event payload as its Proto message: a domain job event data value is
// translated to its workfort.nexus.v1 message; a payload that already is a message (VM
// events, translated by their adapter) is returned as is.
func Message(payload any) (proto.Message, error) {
	switch d := payload.(type) {
	case proto.Message:
		return d, nil
	case *domain.JobSubmittedData:
		meta, at, links := header(d.JobEventHeader)
		return &nexusv1.JobSubmitted{
			Meta: meta, JobId: d.JobID, Owner: d.Owner, Labels: d.Labels, State: d.State, At: at, Links: links,
			Priority: int32(d.Priority), Lane: d.Lane, Attempt: int32(d.Attempt), RetryOf: d.RetryOf, //nolint:gosec // small numbers
		}, nil
	case *domain.JobStartedData:
		meta, at, links := header(d.JobEventHeader)
		return &nexusv1.JobStarted{
			Meta: meta, JobId: d.JobID, Owner: d.Owner, Labels: d.Labels, State: d.State, At: at, Links: links,
			Attempt: int32(d.Attempt), Lane: d.Lane, Runtime: d.Runtime, CloudPool: d.CloudPool, //nolint:gosec // small number
		}, nil
	case *domain.JobStepFinishedData:
		meta, at, links := header(d.JobEventHeader)
		var exit *int32
		if d.ExitCode != nil {
			exit = proto.Int32(int32(*d.ExitCode)) //nolint:gosec // a process exit code
		}
		return &nexusv1.JobStepFinished{
			Meta: meta, JobId: d.JobID, Owner: d.Owner, Labels: d.Labels, State: d.State, At: at, Links: links,
			StepIndex: int32(d.StepIndex), Step: d.Step, Tool: d.Tool, Outcome: d.Outcome, ExitCode: exit, Error: d.Error, //nolint:gosec // a step index
			SkipWhen: d.SkipWhen, PassWhen: d.PassWhen,
		}, nil
	case *domain.JobArtifactsReadyData:
		meta, at, links := header(d.JobEventHeader)
		arts := make([]*nexusv1.ArtifactRef, 0, len(d.Artifacts))
		for _, a := range d.Artifacts {
			arts = append(arts, &nexusv1.ArtifactRef{Name: a.Name, Bytes: a.Bytes, Sha256: a.SHA256, Url: a.URL})
		}
		return &nexusv1.JobArtifactsReady{
			Meta: meta, JobId: d.JobID, Owner: d.Owner, Labels: d.Labels, State: d.State, At: at, Links: links,
			Commit: d.Commit, Artifacts: arts, ArtifactBytes: d.ArtifactBytes,
		}, nil
	case *domain.JobFinishedData:
		meta, at, links := header(d.JobEventHeader)
		var receipt *nexusv1.OutputSinkReceipt
		if r := d.SinkReceipt; r != nil {
			receipt = &nexusv1.OutputSinkReceipt{Type: r.Type, Ref: r.Ref, Digest: r.Digest}
		}
		return &nexusv1.JobFinished{
			Meta: meta, JobId: d.JobID, Owner: d.Owner, Labels: d.Labels, State: d.State, At: at, Links: links,
			Error: d.Error, ErrorDetail: d.ErrorDetail, SinkReceipt: receipt,
			Runtime: d.Runtime, CloudPool: d.CloudPool,
		}, nil
	}
	return nil, fmt.Errorf("unknown event payload %T", payload)
}

func header(h domain.JobEventHeader) (*commonv1.EventMeta, *timestamppb.Timestamp, *nexusv1.JobLinks) {
	return &commonv1.EventMeta{Source: "nexus", Subject: h.JobID}, timestamppb.New(h.At), &nexusv1.JobLinks{Api: h.LinkAPI, Web: h.LinkWeb}
}
