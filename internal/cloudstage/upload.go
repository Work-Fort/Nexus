// SPDX-License-Identifier: Apache-2.0
package cloudstage

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"sort"
	"strings"
)

// HTTPStatusError is returned for a non-2xx response. Body is the start of
// the response, which for a store is its error document (for example S3's
// Code and Message), so a failed upload says why.
type HTTPStatusError struct {
	Op     string
	Status int
	Body   string
}

func (e *HTTPStatusError) Error() string {
	if e.Body == "" {
		return fmt.Sprintf("%s: HTTP %d", e.Op, e.Status)
	}
	return fmt.Sprintf("%s: HTTP %d: %s", e.Op, e.Status, e.Body)
}

// maxErrorBody bounds how much of an error response is kept.
const maxErrorBody = 512

// errorBody returns the start of an error response on one line.
func errorBody(r io.Reader) string {
	b, _ := io.ReadAll(io.LimitReader(r, maxErrorBody))
	return strings.Join(strings.Fields(string(b)), " ")
}

// Get fetches url and returns the response body, which the caller closes.
func Get(ctx context.Context, c *http.Client, url string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode/100 != 2 {
		defer resp.Body.Close()
		return nil, &HTTPStatusError{Op: "GET", Status: resp.StatusCode, Body: errorBody(resp.Body)}
	}
	return resp.Body, nil
}

// UploadBytes sends data through a pre-signed upload.
func UploadBytes(ctx context.Context, c *http.Client, u Upload, data []byte) error {
	return send(ctx, c, u, func() (io.ReadCloser, int64, error) {
		return io.NopCloser(bytes.NewReader(data)), int64(len(data)), nil
	})
}

// UploadFile sends the file at path through a pre-signed upload.
func UploadFile(ctx context.Context, c *http.Client, u Upload, path string) error {
	return send(ctx, c, u, func() (io.ReadCloser, int64, error) {
		f, err := os.Open(path)
		if err != nil {
			return nil, 0, err
		}
		st, err := f.Stat()
		if err != nil {
			_ = f.Close()
			return nil, 0, err
		}
		return f, st.Size(), nil
	})
}

func send(ctx context.Context, c *http.Client, u Upload, open func() (io.ReadCloser, int64, error)) error {
	if err := u.Validate(); err != nil {
		return err
	}
	body, size, err := open()
	if err != nil {
		return err
	}
	defer body.Close()
	var req *http.Request
	switch u.Method {
	case UploadPUT:
		req, err = http.NewRequestWithContext(ctx, http.MethodPut, u.URL, body)
		if err != nil {
			return err
		}
		req.ContentLength = size
		if size == 0 {
			// A zero length with a non-nil body would be sent chunked.
			req.Body = http.NoBody
		}
	case UploadPOST:
		// The form is sent with its length: S3's POST upload refuses a chunked
		// body. Only the fields and the closing boundary are held in memory.
		head, tail, ctype, err := formFrame(u.Fields)
		if err != nil {
			return err
		}
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, u.URL,
			io.MultiReader(bytes.NewReader(head), body, bytes.NewReader(tail)))
		if err != nil {
			return err
		}
		req.ContentLength = int64(len(head)) + size + int64(len(tail))
		req.Header.Set("Content-Type", ctype)
	default:
		return errors.New("unreachable upload method")
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return &HTTPStatusError{Op: u.Method, Status: resp.StatusCode, Body: errorBody(resp.Body)}
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	return nil
}

// formFrame returns the multipart form around the file's content: head holds
// the policy fields in a stable order and the file part's header (the file
// field comes last, as form-policy stores require), tail the closing boundary.
func formFrame(fields map[string]string) (head, tail []byte, contentType string, err error) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if err := mw.WriteField(k, fields[k]); err != nil {
			return nil, nil, "", err
		}
	}
	if _, err := mw.CreateFormFile("file", "upload"); err != nil {
		return nil, nil, "", err
	}
	n := buf.Len()
	if err := mw.Close(); err != nil {
		return nil, nil, "", err
	}
	all := buf.Bytes()
	return append([]byte(nil), all[:n]...), append([]byte(nil), all[n:]...), mw.FormDataContentType(), nil
}
