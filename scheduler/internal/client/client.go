// Package client is a small REST client for the nexus daemon, used by the command line.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync/atomic"
	"time"
)

// Client talks to a daemon on a loopback address.
type Client struct {
	base string
	http *http.Client
}

// New returns a client for the daemon at base (for example http://<test-machine>:8377).
func New(base string) *Client {
	return NewWithTransport(base, nil)
}

// NewWithTransport returns a client for the daemon at base using rt (or Transport() when nil).
func NewWithTransport(base string, rt http.RoundTripper) *Client {
	if rt == nil {
		rt = Transport()
	}
	return &Client{base: strings.TrimRight(base, "/"), http: &http.Client{Transport: rt}}
}

// APIError is an error answer from the daemon.
type APIError struct {
	Status   int
	Title    string
	Detail   string
	Problems []string
}

func (e *APIError) Error() string {
	msg := e.Detail
	if msg == "" {
		msg = e.Title
	}
	if len(e.Problems) > 0 {
		msg += ":\n  " + strings.Join(e.Problems, "\n  ")
	}
	return msg
}

// Do sends one request and returns the response body. Answers of 400 and above become an
// *APIError.
func (c *Client) Do(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	return c.do(ctx, method, path, body, method != http.MethodGet && method != http.MethodHead)
}

// Ask sends a POST that changes nothing (a question with a body, such as POST /v1/claims):
// it has a read's time limit, and an answer that does not come is an error like a read's.
func (c *Client) Ask(ctx context.Context, path string, body []byte) ([]byte, error) {
	return c.do(ctx, http.MethodPost, path, body, false)
}

func (c *Client) do(ctx context.Context, method, path string, body []byte, write bool) ([]byte, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	// a few seconds to connect (see Transport); the whole call gets 30 s, a long poll 90 s, a
	// write (WriteTimeout, 60 s unless set): a busy machine may be slow to answer one
	limit := 30 * time.Second
	if strings.HasPrefix(path, "/v1/changes") {
		limit = 90 * time.Second
	} else if write {
		limit = WriteTimeout()
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return nil, err
	}
	if tok := BearerToken(); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	var sent atomic.Bool
	req = req.WithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{WroteRequest: func(httptrace.WroteRequestInfo) { sent.Store(true) }}))
	resp, err := c.http.Do(req)
	if err != nil {
		if write && sent.Load() && (errors.Is(err, context.DeadlineExceeded) || isTimeout(err)) {
			return nil, &UncertainWriteError{Base: c.base, Method: method, Path: path, After: limit}
		}
		return nil, Explain(c.base, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		return nil, apiError(resp, b)
	}
	return b, nil
}

// UncertainWriteError: a write was sent and no answer came in time. The daemon may have applied
// it; a write is never sent again by itself.
type UncertainWriteError struct {
	Base, Method, Path string
	After              time.Duration
}

func (e *UncertainWriteError) Error() string {
	return fmt.Sprintf("the nexus daemon at %s did not answer the %s %s within %s. The request was sent, so it may still have been applied: check with `nexus status ID` (a job) or `nexus list` before sending it again (--timeout or write_timeout in machines.yaml allows more time)", e.Base, e.Method, e.Path, e.After)
}

var writeTimeout atomic.Int64

// DefaultWriteTimeout is how long a write may take until the daemon answers.
const DefaultWriteTimeout = 60 * time.Second

// SetWriteTimeout sets the time a write may take; zero or less restores the default.
func SetWriteTimeout(d time.Duration) { writeTimeout.Store(int64(d)) }

var bearerToken atomic.Value // string

// SetBearerToken sets a process-wide Bearer token attached to subsequent client calls.
func SetBearerToken(token string) {
	bearerToken.Store(strings.TrimSpace(token))
}

// BearerToken returns the configured process-wide Bearer token, or "".
func BearerToken() string {
	v, _ := bearerToken.Load().(string)
	return v
}

// WriteTimeout is the time a write may take.
func WriteTimeout() time.Duration {
	if d := time.Duration(writeTimeout.Load()); d > 0 {
		return d
	}
	return DefaultWriteTimeout
}

// apiError reads an error answer.
func apiError(resp *http.Response, b []byte) *APIError {
	var doc struct {
		Title  string `json:"title"`
		Detail string `json:"detail"`
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	_ = json.Unmarshal(b, &doc)
	e := &APIError{Status: resp.StatusCode, Title: doc.Title, Detail: doc.Detail}
	for _, d := range doc.Errors {
		e.Problems = append(e.Problems, d.Message)
	}
	if e.Title == "" && e.Detail == "" {
		e.Title = resp.Status
	}
	return e
}

// Stream sends a GET and copies the answer's body to w as it arrives, with no time limit
// (the caller's context ends it): for a log that is followed. It returns the answer's
// headers. Answers of 400 and above become an *APIError.
func (c *Client) Stream(ctx context.Context, path string, w io.Writer) (http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return nil, err
	}
	if tok := BearerToken(); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, Explain(c.base, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 400 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return nil, apiError(resp, b)
	}
	if _, err := io.Copy(w, resp.Body); err != nil && ctx.Err() == nil {
		return resp.Header, err
	}
	return resp.Header, nil
}

// JSON sends a request and decodes the answer into out.
func (c *Client) JSON(ctx context.Context, method, path string, body []byte, out any) error {
	b, err := c.Do(ctx, method, path, body)
	if err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(b, out); err != nil {
		return errors.New("the daemon's answer is not JSON")
	}
	return nil
}

// Upload sends a request whose body is streamed from r, with no time limit (the caller's
// context ends it): for a large upload such as an image archive. It returns the response
// body. Answers of 400 and above become an *APIError.
func (c *Client) Upload(ctx context.Context, method, path, contentType string, r io.Reader) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, r)
	if err != nil {
		return nil, err
	}
	if tok := BearerToken(); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, Explain(c.base, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		return nil, apiError(resp, b)
	}
	return b, nil
}
