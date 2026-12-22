// SPDX-License-Identifier: Apache-2.0
package outputsink

import (
	"context"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// Registry is the daemon's OutputUploader: it hands each upload to the uploader of its
// sink type. A type with no uploader on this machine fails the upload.
type Registry map[string]domain.OutputUploader

var _ domain.OutputUploader = Registry{}

// UploadOutputs uploads with the uploader of u.Sink.Type.
func (r Registry) UploadOutputs(ctx context.Context, u domain.OutputUpload) (domain.OutputSinkReceipt, error) {
	up, ok := r[u.Sink.Type]
	if !ok || up == nil {
		return domain.OutputSinkReceipt{}, &Error{Code: "invalid_sink", Message: "no uploader for output sink type " + u.Sink.Type + " on this machine", Terminal: true}
	}
	return up.UploadOutputs(ctx, u)
}
