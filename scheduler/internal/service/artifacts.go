package service

import (
	"context"
	"io"
	"path"
	"sort"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// Build artifacts over the API (README, "Artifacts"): listed and fetched only with
// builds.serve_artifacts on, because they are files built from a repository's code and the API
// has no login. The job's record always has their names, sizes and digests.

// ArtifactsEnabled reports whether the artifact endpoints answer.
func (s *Service) ArtifactsEnabled() bool {
	b := s.policy().Builds
	_, ok := s.outputs.(domain.ArtifactReader)
	return b != nil && b.ServeArtifacts && ok
}

// ArtifactList is a build job's artifacts.
type ArtifactList struct {
	Job       string            `json:"job"`
	State     string            `json:"state"`
	Commit    string            `json:"commit,omitempty"`
	Artifacts []domain.Artifact `json:"artifacts"`
	Bytes     int64             `json:"bytes"`
	// Removed: the retention removed the files (the list is what the job kept).
	Removed bool `json:"removed,omitempty"`
}

// Artifacts lists a build job's artifacts.
func (s *Service) Artifacts(ctx context.Context, id string) (*ArtifactList, error) {
	if !s.ArtifactsEnabled() {
		return nil, domain.ErrArtifactsDisabled
	}
	job, err := s.store.GetJob(ctx, id)
	if err != nil {
		return nil, err
	}
	if err := s.mayRead(ctx, job); err != nil {
		return nil, err
	}
	if !job.Spec.IsBuild() {
		return nil, domain.ErrNotABuild
	}
	out := &ArtifactList{Job: job.ID, State: job.State.String(), Artifacts: []domain.Artifact{}}
	if b := job.Run.Build; b != nil {
		out.Commit, out.Bytes, out.Removed = b.Commit, b.ArtifactBytes, b.ArtifactsRemoved
		if len(b.Artifacts) > 0 {
			out.Artifacts = b.Artifacts
		}
	}
	s.audit(id, "artifacts", "", 0)
	return out, nil
}

// OpenArtifact opens one artifact of a build job by its recorded name. Only a name the job
// recorded can be opened, and the file must still have the recorded size.
func (s *Service) OpenArtifact(ctx context.Context, id, name string) (io.ReadCloser, domain.Artifact, error) {
	if !s.ArtifactsEnabled() {
		return nil, domain.Artifact{}, domain.ErrArtifactsDisabled
	}
	job, err := s.store.GetJob(ctx, id)
	if err != nil {
		return nil, domain.Artifact{}, err
	}
	if err := s.mayRead(ctx, job); err != nil {
		return nil, domain.Artifact{}, err
	}
	if !job.Spec.IsBuild() {
		return nil, domain.Artifact{}, domain.ErrNotABuild
	}
	b := job.Run.Build
	if b == nil || b.ArtifactsRemoved {
		return nil, domain.Artifact{}, domain.ErrNotFound
	}
	var art *domain.Artifact
	for i := range b.Artifacts {
		if b.Artifacts[i].Name == name {
			art = &b.Artifacts[i]
		}
	}
	if art == nil {
		s.auditRefused(id, "artifact", name, domain.ErrOutputPath)
		return nil, domain.Artifact{}, domain.ErrNotFound
	}
	rc, size, err := s.outputs.(domain.ArtifactReader).OpenFile(ctx, id, path.Join(domain.ArtifactsDir, art.Name))
	if err != nil {
		s.auditRefused(id, "artifact", name, err)
		return nil, domain.Artifact{}, err
	}
	if size != art.Bytes {
		_ = rc.Close()
		return nil, domain.Artifact{}, domain.ErrOutputPath
	}
	s.audit(id, "artifact", name, int(size))
	return rc, *art, nil
}

// sweepArtifacts ends the artifacts of finished build jobs: those finished more than
// builds.retention_days ago, then the oldest while all of them are over max_artifacts_gib. The
// record of what was kept stays, marked removed.
func (r *Runner) sweepArtifacts(ctx context.Context) {
	set := r.policy().Builds
	rm, ok := r.artifacts.(domain.ArtifactReader)
	if set == nil || !ok {
		return
	}
	jobs, _, err := r.store.ListJobs(ctx, domain.JobFilter{States: []domain.JobState{domain.JobDone, domain.JobFailed, domain.JobCancelled}, Lane: domain.LaneBuild, Limit: 1000})
	if err != nil {
		r.log.Warn("list build jobs for the artifact retention", "error", errText(err))
		return
	}
	var kept []*domain.Job
	for _, j := range jobs {
		if b := j.Run.Build; b != nil && len(b.Artifacts) > 0 && !b.ArtifactsRemoved && j.FinishedAt != nil {
			kept = append(kept, j)
		}
	}
	sort.Slice(kept, func(i, k int) bool { return kept[i].FinishedAt.Before(*kept[k].FinishedAt) })
	var total int64
	for _, j := range kept {
		total += j.Run.Build.ArtifactBytes
	}
	limit := int64(set.MaxArtifactsGiB * bytesPerGiB)
	cutoff := r.now().Add(-time.Duration(set.RetentionDays) * 24 * time.Hour)
	for _, j := range kept {
		old := j.FinishedAt.Before(cutoff)
		if !old && total <= limit {
			continue
		}
		if err := rm.RemoveDir(ctx, j.ID, domain.ArtifactsDir); err != nil {
			r.log.Warn("build artifacts could not be removed", "job", j.ID, "error", errText(err))
			continue
		}
		total -= j.Run.Build.ArtifactBytes
		j.Run.Build.ArtifactsRemoved = true
		if err := r.store.UpdateJob(ctx, j); err != nil {
			r.log.Warn("record the removed artifacts", "job", j.ID, "error", errText(err))
		}
		why := "retention_days"
		if !old {
			why = "max_artifacts_gib"
		}
		r.log.Info("build artifacts removed", "job", j.ID, "by", why, "bytes", j.Run.Build.ArtifactBytes)
	}
}
