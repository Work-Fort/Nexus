// Package client is a small REST client for the nexus daemon, used by the command line.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
)

// Client talks to a daemon on a loopback address.
type Client struct {
	base string
	http *http.Client
}

// New returns a client for the daemon at base (for example http://<test-machine>:8377).
func New(base string) *Client {
	return &Client{base: strings.TrimRight(base, "/"), http: &http.Client{Transport: Transport(SystemResolver())}}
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
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	// a few seconds to connect (see Transport); the whole call gets 30 s, a long poll 90 s
	limit := 30 * time.Second
	if strings.HasPrefix(path, "/v1/changes") {
		limit = 90 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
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
