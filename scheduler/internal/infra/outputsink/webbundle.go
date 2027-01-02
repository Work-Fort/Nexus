// SPDX-License-Identifier: Apache-2.0
package outputsink

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"strings"

	combinev1 "github.com/Work-Fort/Proto/gen/go/workfort/combine/v1"
	"github.com/Work-Fort/Proto/wire"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// WebBundleType is the sink type that uploads a job's outputs to Combine as a web bundle.
// Its target is "<project_id>/<app_id>".
const WebBundleType = "web-bundle"

// WebBundleLaunchFile is the optional file at the bundle root holding the launch metadata
// (Proto workfort.combine.v1.WebBundleLaunch as ProtoJSON). It is not uploaded as a file.
const WebBundleLaunchFile = "workfort-bundle.json"

const maxLaunchBytes = 64 << 10

// webBundleIDRE is Combine's rule for project and app IDs.
var webBundleIDRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

func init() {
	domain.RegisterOutputSinkType(WebBundleType, domain.OutputSinkType{
		CheckTarget: func(target string) error {
			_, _, err := ParseWebBundleTarget(target)
			return err
		},
		TypedOwner: true, // Combine takes the owner as a typed UploadOwner
	})
}

// ParseWebBundleTarget reads a web-bundle target, "<project_id>/<app_id>": split at the
// first "/", each part a Combine ID.
func ParseWebBundleTarget(target string) (projectID, appID string, err error) {
	projectID, appID, ok := strings.Cut(target, "/")
	switch {
	case !ok || projectID == "" || appID == "":
		return "", "", errors.New(`a web-bundle target is "<project_id>/<app_id>"`)
	case strings.Contains(appID, "/"):
		return "", "", errors.New(`a web-bundle target is "<project_id>/<app_id>", with one "/"`)
	case !webBundleIDRE.MatchString(projectID):
		return "", "", errors.New("the project ID must match " + webBundleIDRE.String())
	case !webBundleIDRE.MatchString(appID):
		return "", "", errors.New("the app ID must match " + webBundleIDRE.String())
	}
	return projectID, appID, nil
}

// WebBundle is the web-bundle sink type's uploader over a Combine client.
type WebBundle struct{ Client *Client }

var _ domain.OutputUploader = WebBundle{}

// UploadOutputs uploads the outputs as one web bundle and maps Combine's receipt to the
// generic receipt.
func (s WebBundle) UploadOutputs(ctx context.Context, u domain.OutputUpload) (domain.OutputSinkReceipt, error) {
	projectID, appID, err := ParseWebBundleTarget(u.Sink.Target)
	if err != nil {
		return domain.OutputSinkReceipt{}, &Error{Code: "invalid_sink", Message: err.Error(), Terminal: true}
	}
	launch := &combinev1.WebBundleLaunch{}
	files := make([]File, 0, len(u.Files))
	for _, f := range u.Files {
		abs := filepath.Join(u.Root, filepath.FromSlash(f.Artifact.Name))
		file := File{Path: f.Path, Abs: abs, Size: f.Artifact.Bytes, SHA256: f.Artifact.SHA256}
		if u.Open != nil {
			file.Open = func(ctx context.Context) (io.ReadCloser, error) { return u.Open(ctx, f.Artifact.Name) }
		}
		if f.Path == WebBundleLaunchFile {
			if f.Artifact.Bytes > maxLaunchBytes {
				return domain.OutputSinkReceipt{}, &Error{Code: "invalid_bundle", Message: WebBundleLaunchFile + " is over 64 KiB", Terminal: true}
			}
			b, err := readAll(ctx, file)
			if err != nil {
				return domain.OutputSinkReceipt{}, &Error{Code: "invalid_bundle", Message: WebBundleLaunchFile + " could not be read", Terminal: true}
			}
			if err := wire.Unmarshal(b, launch); err != nil {
				return domain.OutputSinkReceipt{}, &Error{Code: "invalid_bundle", Message: WebBundleLaunchFile + " is not a WebBundleLaunch: " + err.Error(), Terminal: true}
			}
			continue
		}
		files = append(files, file)
	}
	if launch.GetEntryPoint() == "" {
		launch.EntryPoint = "index.html"
	}
	if launch.GetTitle() == "" {
		launch.Title = appID
	}
	owner, err := uploadOwner(u.Owner)
	if err != nil {
		return domain.OutputSinkReceipt{}, err
	}
	receipt, err := s.Client.Upload(ctx, Request{ProjectID: projectID, AppID: appID, SourceSHA: u.SourceSHA,
		JobID: u.JobID, Owner: owner, Files: files, Launch: launch})
	if err != nil {
		return domain.OutputSinkReceipt{}, err
	}
	return domain.OutputSinkReceipt{Type: WebBundleType, Ref: webBundleRef(receipt), Digest: receipt.GetDigest()}, nil
}

// readAll reads a launch file, whose recorded size is checked already.
func readAll(ctx context.Context, f File) ([]byte, error) {
	rc, err := f.open(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	return io.ReadAll(io.LimitReader(rc, maxLaunchBytes+1))
}

// webBundleRef is the receipt's reference to the stored build: its project, app and commit.
func webBundleRef(r *combinev1.WebBundleReceipt) string {
	return fmt.Sprintf("%s/%s@%s", r.GetProjectId(), r.GetAppId(), r.GetSourceSha())
}

// uploadOwner is the job's owner as Combine's typed owner. Submit refuses a web-bundle job
// whose owner is not "user:<id>" or "agent:<id>"; any other owner reaching here (a job stored
// before the rule) is refused, never guessed.
func uploadOwner(owner string) (*combinev1.UploadOwner, error) {
	kind, id, ok := domain.TypedOwner(owner)
	if !ok {
		return nil, &Error{Code: "invalid_owner", Message: "the job's owner is not " + domain.TypedOwnerRule, Terminal: true}
	}
	return &combinev1.UploadOwner{Kind: kind, Id: id}, nil
}
