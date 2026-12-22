// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// Output sinks: a build job may name a sink its declared outputs are uploaded to once its
// last step succeeds (Proto workfort.nexus.v1.JobOutputSink). The caller sets it; the build
// script never sees the target or any credentials. The daemon uploads with its own service
// identity, and the job ends done only once the sink accepted the upload; the sink's receipt
// (Proto workfort.nexus.v1.OutputSinkReceipt) is kept on the run record.
//
// Nexus is generic over sink types: a sink type is registered by name with the check of its
// target, and its uploader is the only code that reads the target.

// CodeOutputUploadFailed: the sink refused the outputs, or could not be reached within the
// bounded retries; the error detail carries the sink's error.
const CodeOutputUploadFailed = "output_upload_failed"

// MaxOutputNames bounds output_sink.output_names.
const MaxOutputNames = 64

// OutputSink is a job's output sink, as stored.
type OutputSink struct {
	// Type: a registered sink type; it defines how Target is read.
	Type string `json:"type"`
	// Target: the resource the outputs go to, opaque to everything but the sink type.
	Target string `json:"target"`
	// OutputNames: the artifacts to upload. Each names an artifact (its path under the
	// artifacts directory) or a directory of artifacts.
	OutputNames []string `json:"output_names"`
}

// OutputSinkReceipt is what the sink returned for an accepted upload: its type, an opaque
// reference to the stored result and the digest the sink computed (Nexus never computes it).
type OutputSinkReceipt struct {
	Type   string `json:"type"`
	Ref    string `json:"ref"`
	Digest string `json:"digest"`
}

var (
	sinkTypesMu sync.RWMutex
	sinkTypes   = map[string]func(target string) error{}
)

// RegisterOutputSinkType registers a sink type by name with the check of its target, run
// when a job naming it is submitted. Registering a name again replaces it.
func RegisterOutputSinkType(name string, checkTarget func(target string) error) {
	sinkTypesMu.Lock()
	defer sinkTypesMu.Unlock()
	sinkTypes[name] = checkTarget
}

// OutputSinkTypes lists the registered sink types, sorted.
func OutputSinkTypes() []string {
	sinkTypesMu.RLock()
	defer sinkTypesMu.RUnlock()
	names := make([]string, 0, len(sinkTypes))
	for n := range sinkTypes {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

func outputSinkCheck(name string) (func(string) error, bool) {
	sinkTypesMu.RLock()
	defer sinkTypesMu.RUnlock()
	c, ok := sinkTypes[name]
	return c, ok
}

// parseOutputSink checks a job's output_sink block.
func parseOutputSink(raw json.RawMessage) (*OutputSink, []string) {
	var s OutputSink
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return nil, []string{"output_sink: an object with type, target and output_names"}
	}
	var errs []string
	check, ok := outputSinkCheck(s.Type)
	switch {
	case !ok:
		errs = append(errs, "output_sink.type: one of "+strings.Join(OutputSinkTypes(), ", ")+"; not "+strconv.Quote(ctrlRE.ReplaceAllString(s.Type, "?")))
	case s.Target == "":
		errs = append(errs, "output_sink.target: required")
	default:
		if check != nil {
			if err := check(s.Target); err != nil {
				errs = append(errs, "output_sink.target: "+err.Error())
			}
		}
	}
	if len(s.OutputNames) == 0 || len(s.OutputNames) > MaxOutputNames {
		errs = append(errs, "output_sink.output_names: 1 to 64 artifact names")
	}
	for _, n := range s.OutputNames {
		if !ValidOutputName(n) {
			errs = append(errs, "output_sink.output_names: "+ctrlRE.ReplaceAllString(n, "?")+" is not a relative artifact path")
		}
	}
	if len(errs) > 0 {
		return nil, errs
	}
	return &s, nil
}

// ValidOutputName reports whether n is a normalized relative path: no leading or trailing
// "/", no empty, "." or ".." segment, no "\" or control characters.
func ValidOutputName(n string) bool {
	if n == "" || len(n) > 1024 || strings.HasPrefix(n, "/") || strings.HasSuffix(n, "/") ||
		strings.Contains(n, `\`) || ctrlRE.MatchString(n) {
		return false
	}
	return !slices.ContainsFunc(strings.Split(n, "/"), func(seg string) bool { return seg == "" || seg == "." || seg == ".." })
}

// SinkFile is one file of a job's outputs: its path in the upload and the artifact.
type SinkFile struct {
	Path     string
	Artifact Artifact
}

// SelectOutputs picks the artifacts the output names declare. A name that is an artifact
// gives that file at its base name; a name that is a directory gives every artifact under
// it, at its path below the directory. It returns the files sorted by path and the names
// that matched nothing or clash.
func SelectOutputs(names []string, arts []Artifact) (files []SinkFile, problems []string) {
	seen := map[string]bool{}
	for _, n := range names {
		matched := false
		for _, a := range arts {
			var path string
			switch {
			case a.Name == n:
				path = n[strings.LastIndex(n, "/")+1:]
			case strings.HasPrefix(a.Name, n+"/"):
				path = strings.TrimPrefix(a.Name, n+"/")
			default:
				continue
			}
			matched = true
			if seen[path] {
				problems = append(problems, "two outputs give the path "+path)
				continue
			}
			seen[path] = true
			files = append(files, SinkFile{Path: path, Artifact: a})
		}
		if !matched {
			problems = append(problems, "output "+n+" matched no artifact")
		}
	}
	slices.SortFunc(files, func(a, b SinkFile) int { return strings.Compare(a.Path, b.Path) })
	return files, problems
}

// OutputUpload is one job's outputs for its sink: the job's identity (the sink binds the
// receipt to it) and the files on disk.
type OutputUpload struct {
	Sink      OutputSink
	JobID     string
	SourceSHA string
	// Owner: the job's owner (the submitting principal), passed on so the sink decides
	// whether the target may receive the outputs.
	Owner string
	Root  string // the job's artifacts directory
	Files []SinkFile
}

// OutputUploader uploads a job's outputs to their sink and returns the sink's receipt.
// Uploading the same job again returns that job's receipt. It retries what can succeed
// later within its own bounds; its error says why it gave up.
type OutputUploader interface {
	UploadOutputs(ctx context.Context, u OutputUpload) (OutputSinkReceipt, error)
}
