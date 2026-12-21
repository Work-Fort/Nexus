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
)

// HTTPStatusError is returned for a non-2xx response.
type HTTPStatusError struct {
	Op     string
	Status int
}

func (e *HTTPStatusError) Error() string { return fmt.Sprintf("%s: HTTP %d", e.Op, e.Status) }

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
		_ = resp.Body.Close()
		return nil, &HTTPStatusError{Op: "GET", Status: resp.StatusCode}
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
		pr, pw := io.Pipe()
		mw := multipart.NewWriter(pw)
		go func() {
			pw.CloseWithError(writeForm(mw, u.Fields, body))
		}()
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, u.URL, pr)
		if err != nil {
			_ = pr.Close()
			return err
		}
		req.Header.Set("Content-Type", mw.FormDataContentType())
	default:
		return errors.New("unreachable upload method")
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return &HTTPStatusError{Op: u.Method, Status: resp.StatusCode}
	}
	return nil
}

// writeForm writes the policy fields in a stable order, then the file field
// last, as form-policy stores require.
func writeForm(mw *multipart.Writer, fields map[string]string, body io.Reader) error {
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if err := mw.WriteField(k, fields[k]); err != nil {
			return err
		}
	}
	fw, err := mw.CreateFormFile("file", "upload")
	if err != nil {
		return err
	}
	if _, err := io.Copy(fw, body); err != nil {
		return err
	}
	return mw.Close()
}
