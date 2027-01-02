// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"context"
	"errors"
	"io"
	"time"
)

// Errors returned by StagingStore implementations. Callers test with errors.Is.
var (
	// ErrStagingNotFound reports that a staged object does not exist.
	ErrStagingNotFound = errors.New("staged object not found")
	// ErrStagingTooLarge reports that an object exceeds the caller's byte limit.
	ErrStagingTooLarge = errors.New("staged object exceeds size limit")
	// ErrStagingCredentialsTTL reports that the store's credentials expire
	// before a requested signature lifetime has passed.
	ErrStagingCredentialsTTL = errors.New("staging credentials expire before the requested lifetime")
)

// Signed upload methods.
const (
	SignedUploadPOST = "POST" // form policy; Fields are sent as form fields
	SignedUploadPUT  = "PUT"  // plain body; Fields is empty
)

// StagingStore is the object store a cloud task reads its inputs from and
// writes its outputs to. The node uses its own credentials; the task gets only
// pre-signed URLs.
type StagingStore interface {
	// Kind names the driver (for example "s3").
	Kind() string
	// Upload writes size bytes from r to key, replacing any existing object.
	Upload(ctx context.Context, key string, r io.Reader, size int64) error
	// Download copies the object at key to w and returns the bytes written.
	// It fails with ErrStagingTooLarge, without writing past the limit, when
	// the object is larger than maxBytes, and with ErrStagingNotFound when it
	// does not exist. maxBytes must be positive.
	Download(ctx context.Context, key string, w io.Writer, maxBytes int64) (int64, error)
	// Stat reports an object's size and whether it exists.
	Stat(ctx context.Context, key string) (size int64, found bool, err error)
	// DeletePrefix removes every object whose key starts with prefix.
	DeletePrefix(ctx context.Context, prefix string) error
	// SignGet and SignUpload return what the task needs to read or write one
	// object without credentials. They fail if the store's credentials expire
	// before ttl has passed.
	SignGet(ctx context.Context, key string, ttl time.Duration) (string, error)
	SignUpload(ctx context.Context, key string, ttl time.Duration, maxBytes int64) (SignedUpload, error)
}

// RangeReader is a StagingStore that can read a part of an object.
type RangeReader interface {
	// DownloadRange copies length bytes of the object at key from offset on to w, fewer when
	// the object ends before, and returns the bytes written.
	DownloadRange(ctx context.Context, key string, w io.Writer, offset, length int64) (int64, error)
}

// SignedUpload is a pre-signed upload: a URL, the method, and form fields
// to send with it. SizeEnforced says whether the store itself refuses a
// body above maxBytes.
type SignedUpload struct {
	Method       string // SignedUploadPOST (form policy) or SignedUploadPUT
	URL          string
	Fields       map[string]string // form fields for POST; empty for PUT
	SizeEnforced bool
}
