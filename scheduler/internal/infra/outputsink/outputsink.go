// SPDX-License-Identifier: Apache-2.0

// Package outputsink holds the output sink types build jobs upload their declared outputs
// to, dispatched by type (Registry). The web-bundle type uploads them to Combine as a web
// bundle: Begin, send each file Combine is missing, Complete.
package outputsink

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"time"

	combinev1 "github.com/Work-Fort/Proto/gen/go/workfort/combine/v1"
	"github.com/Work-Fort/Proto/wire"
	"google.golang.org/protobuf/proto"
)

// Size limits checked before the sink is called.
const (
	MaxFileBytes   int64 = 2 << 30
	MaxBundleBytes int64 = 2 << 30
)

const (
	defaultAttempts  = 5
	maxBackoff       = time.Minute
	maxResponseBytes = 16 << 20

	codeTooLarge     = "too_large"
	codeJobConflict  = "job_conflict"
	codeHashMismatch = "hash_mismatch"
	codeUnreachable  = "unreachable"
	codeInternal     = "internal"
)

// File is one file of the bundle.
type File struct {
	Path   string                                           // bundle-relative path
	Abs    string                                           // file on disk
	Open   func(ctx context.Context) (io.ReadCloser, error) // opens it instead of Abs when set
	Size   int64
	SHA256 string
}

func (f File) open(ctx context.Context) (io.ReadCloser, error) {
	if f.Open != nil {
		return f.Open(ctx)
	}
	return os.Open(f.Abs)
}

// Request is one job's bundle upload.
type Request struct {
	ProjectID, AppID, SourceSHA, JobID string
	// Owner: the principal the upload is made for (the job's owner); nil uploads for Nexus.
	Owner  *combinev1.UploadOwner
	Files  []File
	Launch *combinev1.WebBundleLaunch
}

// Error is a refused or given-up upload. Code is the WebBundleError code (or
// "unreachable"/"internal"), Message the sink's detail, Terminal whether
// retrying can't help.
type Error struct {
	Code, Message string
	Terminal      bool
	// Existing: with job_conflict, the receipt of the upload the job already completed.
	Existing *combinev1.WebBundleReceipt
}

func (e *Error) Error() string {
	return fmt.Sprintf("output sink: %s: %s", e.Code, e.Message)
}

// Client uploads bundles to Combine.
type Client struct {
	BaseURL  string
	HTTP     *http.Client                    // carries the service's mTLS identity; nil = http.DefaultClient
	Attempts int                             // whole-upload attempts, default 5
	Backoff  func(attempt int) time.Duration // default 2s doubling, max 1m
	// Sleep waits between attempts; the default honors ctx.
	Sleep func(ctx context.Context, d time.Duration) error
}

// Upload sends the bundle and returns Combine's receipt. Repeating it for the
// same job and content resumes the upload or returns the existing receipt. A
// non-nil error is always an *Error, except that it wraps ctx.Err() when the
// context ended the upload.
func (c *Client) Upload(ctx context.Context, r Request) (*combinev1.WebBundleReceipt, error) {
	begin, files, err := prepare(r)
	if err != nil {
		return nil, err
	}
	attempts := c.Attempts
	if attempts <= 0 {
		attempts = defaultAttempts
	}
	backoff, sleep := c.Backoff, c.Sleep
	if backoff == nil {
		backoff = defaultBackoff
	}
	if sleep == nil {
		sleep = defaultSleep
	}

	var last *Error
	for attempt := 1; attempt <= attempts; attempt++ {
		if attempt > 1 {
			if err := sleep(ctx, backoff(attempt-1)); err != nil {
				return nil, interrupted(last, err)
			}
		}
		receipt, err := c.attempt(ctx, begin, files)
		if err == nil {
			if !r.owns(receipt) {
				return nil, &Error{Code: codeJobConflict, Message: "the sink returned a receipt for a different build", Terminal: true}
			}
			return receipt, nil
		}
		if !errors.As(err, &last) {
			last = &Error{Code: codeInternal, Message: err.Error()}
		}
		if last.Code == codeJobConflict && last.Existing != nil {
			// the job already completed an upload: it stands only when it is this build's
			if r.owns(last.Existing) {
				return last.Existing, nil
			}
			return nil, &Error{Code: codeJobConflict, Message: "the job already uploaded a different build: " + last.Message, Terminal: true}
		}
		if ctx.Err() != nil {
			return nil, interrupted(last, ctx.Err())
		}
		if last.Terminal {
			break
		}
	}
	return nil, last
}

// owns reports whether receipt is bound to this request's project, app, commit and job.
func (r Request) owns(receipt *combinev1.WebBundleReceipt) bool {
	return receipt.GetProjectId() == r.ProjectID && receipt.GetAppId() == r.AppID &&
		receipt.GetSourceSha() == r.SourceSHA && receipt.GetJobId() == r.JobID
}

func interrupted(last *Error, cause error) error {
	if last == nil {
		return fmt.Errorf("output sink: %w", cause)
	}
	return fmt.Errorf("%w (%w)", last, cause)
}

// prepare builds the Begin request and indexes the files by SHA-256.
func prepare(r Request) (*combinev1.BeginWebBundleUploadRequest, map[string]File, error) {
	manifest := &combinev1.WebBundleManifest{Launch: r.Launch}
	files := make(map[string]File, len(r.Files))
	var total int64
	for _, f := range r.Files {
		// Compared by subtraction so the running total can't overflow.
		if f.Size > MaxFileBytes || f.Size > MaxBundleBytes-total {
			return nil, nil, &Error{Code: codeTooLarge, Message: fmt.Sprintf("bundle exceeds the size limit at %q", f.Path), Terminal: true}
		}
		total += f.Size
		files[f.SHA256] = f
		manifest.Files = append(manifest.Files, &combinev1.WebBundleFile{
			Path: f.Path, Sha256: f.SHA256, Size: f.Size, MediaType: MediaType(f.Path),
		})
	}
	return &combinev1.BeginWebBundleUploadRequest{
		ProjectId: r.ProjectID, AppId: r.AppID, SourceSha: r.SourceSHA, JobId: r.JobID,
		Manifest: manifest, Owner: r.Owner,
	}, files, nil
}

// attempt runs Begin, the missing files and Complete once.
func (c *Client) attempt(ctx context.Context, begin *combinev1.BeginWebBundleUploadRequest, files map[string]File) (*combinev1.WebBundleReceipt, error) {
	var started combinev1.BeginWebBundleUploadResponse
	if err := c.postProto(ctx, "/bundles/uploads", begin, &started); err != nil {
		return nil, err
	}
	if started.Receipt != nil {
		return started.Receipt, nil
	}
	id := started.GetUploadId()
	if id == "" {
		return nil, &Error{Code: codeInternal, Message: "the sink returned neither an upload ID nor a receipt"}
	}
	base := "/bundles/uploads/" + url.PathEscape(id)
	for _, sha := range started.GetMissingSha256() {
		f, ok := files[sha]
		if !ok {
			return nil, &Error{Code: codeInternal, Message: "the sink asked for a file that is not in the bundle"}
		}
		if err := c.putFile(ctx, base+"/files/"+url.PathEscape(sha), f); err != nil {
			return nil, err
		}
	}
	var done combinev1.CompleteWebBundleUploadResponse
	if err := c.postProto(ctx, base+"/complete", &combinev1.CompleteWebBundleUploadRequest{UploadId: id}, &done); err != nil {
		return nil, err
	}
	if done.Receipt == nil {
		return nil, &Error{Code: codeInternal, Message: "the sink completed the upload without a receipt"}
	}
	return done.Receipt, nil
}

func (c *Client) postProto(ctx context.Context, route string, in, out proto.Message) error {
	body, err := wire.Marshal(in)
	if err != nil {
		return &Error{Code: codeInternal, Message: err.Error(), Terminal: true}
	}
	return c.do(ctx, http.MethodPost, route, bytes.NewReader(body), int64(len(body)), "application/json", out)
}

// putFile streams one file from disk. A hash_mismatch is returned as
// retryable, so the next attempt's Begin asks for the file again.
func (c *Client) putFile(ctx context.Context, route string, f File) error {
	fh, err := f.open(ctx)
	if err != nil {
		return &Error{Code: codeInternal, Message: fmt.Sprintf("open %q: %v", f.Path, err), Terminal: true}
	}
	defer fh.Close()
	var body io.Reader = fh
	if f.Size == 0 {
		body = http.NoBody // a zero ContentLength with another body means "unknown"
	}
	var out combinev1.UploadWebBundleFileResponse
	return c.do(ctx, http.MethodPut, route, body, f.Size, "application/octet-stream", &out)
}

func (c *Client) do(ctx context.Context, method, route string, body io.Reader, size int64, contentType string, out proto.Message) error {
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.BaseURL, "/")+route, body)
	if err != nil {
		return &Error{Code: codeInternal, Message: err.Error(), Terminal: true}
	}
	req.ContentLength = size
	req.Header.Set("Content-Type", contentType)
	client := c.HTTP
	if client == nil {
		client = http.DefaultClient
	}
	res, err := client.Do(req)
	if err != nil {
		return &Error{Code: codeUnreachable, Message: transportMessage(err)}
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxResponseBytes))
	if err != nil {
		return &Error{Code: codeUnreachable, Message: "reading the sink's response: " + err.Error()}
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return refusal(res.StatusCode, raw)
	}
	if err := wire.Unmarshal(raw, out); err != nil {
		return &Error{Code: codeInternal, Message: "decoding the sink's response: " + err.Error()}
	}
	return nil
}

// transportMessage classifies a transport error without its text, which can name internal
// hosts and addresses (the URL, a DNS lookup, a certificate's names).
func transportMessage(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()):
		return "the sink did not answer in time"
	case errors.Is(err, context.Canceled):
		return "the upload was stopped"
	default:
		var ue *url.Error
		if errors.As(err, &ue) {
			return "the sink could not be reached"
		}
		return "the request to the sink failed"
	}
}

// refusal turns a non-2xx response into an *Error.
func refusal(status int, raw []byte) *Error {
	var body combinev1.WebBundleError
	if err := wire.Unmarshal(raw, &body); err != nil || body.Code == "" {
		body.Code, body.Message = codeInternal, fmt.Sprintf("the sink answered HTTP %d", status)
	}
	e := &Error{Code: body.Code, Message: body.Message, Existing: body.GetExistingReceipt()}
	switch body.Code {
	case codeTooLarge, "over_budget", "invalid_bundle", "invalid_cover", codeJobConflict:
		e.Terminal = true
	case codeHashMismatch, "upload_not_found", "missing_files":
	default:
		e.Terminal = status >= 400 && status < 500 &&
			status != http.StatusRequestTimeout && status != http.StatusTooManyRequests
	}
	return e
}

// MediaType returns the media type a bundle file is served with, by extension.
func MediaType(p string) string {
	const fallback = "application/octet-stream"
	ext := strings.ToLower(path.Ext(p))
	switch ext {
	case ".wasm":
		return "application/wasm"
	case ".html":
		return "text/html; charset=utf-8"
	case ".js":
		return "text/javascript; charset=utf-8"
	case ".pck":
		return fallback
	}
	t := mime.TypeByExtension(ext)
	if t == "" || strings.IndexFunc(t, func(r rune) bool { return r < 0x20 || r > 0x7e }) >= 0 {
		return fallback
	}
	return t
}

func defaultBackoff(attempt int) time.Duration {
	d := 2 * time.Second
	for i := 1; i < attempt && d < maxBackoff; i++ {
		d *= 2
	}
	return min(d, maxBackoff)
}

func defaultSleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
