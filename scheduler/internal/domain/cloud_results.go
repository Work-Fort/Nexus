// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"context"
	"errors"
	"io"
)

// ErrNoSource: a commit could not be read as the source of a cloud task.
var ErrNoSource = errors.New("the commit could not be read")

// CloudSource is a build's checkout packed into object storage for its cloud task.
type CloudSource struct {
	Key    string `json:"key"`
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
}

// SourceArchiver packs one commit of a repository as a zstd tar without a checkout on disk.
type SourceArchiver interface {
	// Archive fetches r.URL at r.Ref and writes its files to w; it writes what it does to
	// log. r.Dir and r.LogPath are not used. It returns the commit.
	Archive(ctx context.Context, r FetchRequest, w, log io.Writer) (commit string, err error)
}

// CloudCollect says which files of a cloud task's outputs to keep as artifacts.
type CloudCollect struct {
	JobID    string
	Steps    []string // the names of the job's steps: artifacts/<step>/spans/*.json are its spans
	Globs    []string // relative to the workspace, placeholders replaced
	MaxFile  int64
	MaxTotal int64
}

// CloudResults keeps what the jobs of a broker without a disk leave behind: in the database
// and in the object storage of the pool (runtime is cloud:<pool>) that runs them.
type CloudResults interface {
	// FetchCloudSource packs the commit r names into object storage, where it stays until
	// DropCloudSource. What it did is appended to the log of step.
	FetchCloudSource(ctx context.Context, runtime, jobID, step string, r FetchRequest) (commit string, src CloudSource, err error)
	DropCloudSource(ctx context.Context, runtime, jobID string) error
	// CollectCloudResults moves the outputs of an ended task to the job's results: the
	// files the globs match and everything of the task's artifacts directory. It returns
	// the matched ones. Collecting a job again returns what was kept.
	CollectCloudResults(ctx context.Context, runtime, task string, c CloudCollect) ([]Artifact, error)
	// NoteCloudJob appends text to the job's log called name.
	NoteCloudJob(ctx context.Context, runtime, jobID, name, text string) error
}
