// SPDX-License-Identifier: Apache-2.0
package client

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Heartbeat is the answer to a VM heartbeat.
type Heartbeat struct {
	ID           string `json:"id"`
	LastActivity string `json:"last_activity"`
}

// VMEvent is a VM lifecycle event from GET /v1/vms/events.
type VMEvent struct {
	Type      string `json:"type"` // exited, reaped, healthy, unhealthy, health_error, health_restart or gave_up
	VMID      string `json:"vm_id"`
	VMName    string `json:"vm_name"`
	NodeID    string `json:"node_id"`
	Owner     string `json:"owner"`
	ExitCode  *int   `json:"exit_code,omitempty"`
	Reason    string `json:"reason"` // exited, crashed, oom_killed, runtime_lost, idle_timeout, max_duration, stopped_ttl; what the health check found; or for gave_up: health, exits
	Timestamp string `json:"timestamp"`

	// Sent by daemons that encode events as workfort.nexus.v1.VmEvent; empty
	// from older ones.
	RunsAs        string   `json:"runs_as,omitempty"`        // identity the VM runs as
	State         string   `json:"state,omitempty"`          // the VM's state after the event
	Tags          []string `json:"tags,omitempty"`           // the VM's tags
	DrainDeadline string   `json:"drain_deadline,omitempty"` // RFC 3339; set while a stop is draining
	Metadata      struct {
		ExitDetail string `json:"exit_detail,omitempty"` // diagnostic detail on the reason of an exited event
	} `json:"metadata,omitzero"`
}

// VMEventsFilter narrows an event subscription; empty fields match all.
type VMEventsFilter struct {
	Owner  string
	VMID   string // VM ID or name
	NodeID string
}

// headerLogNotCaptured is the response header that says why a VM's output is
// not being captured.
const headerLogNotCaptured = "X-Nexus-Log-Not-Captured"

// VMLogsOptions controls VMLogs.
type VMLogsOptions struct {
	Tail   int  // lines of existing output; 0 = server default (200)
	Follow bool // keep streaming new output until the VM stops or ctx ends

	// OnNotCaptured, if set, is called before any output is written when the
	// output of the VM's last start is not being captured, with the reason,
	// but there is output from earlier starts. Without any, VMLogs fails with
	// an APIError of status 501.
	OnNotCaptured func(reason string)
}

// HeartbeatVM resets a running VM's idle timer.
func (c *Client) HeartbeatVM(ctx context.Context, ref string) (*Heartbeat, error) {
	resp, err := c.post(ctx, "/v1/vms/"+url.PathEscape(ref)+"/heartbeat", nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusOK); err != nil {
		return nil, err
	}
	return decodeJSON[Heartbeat](resp)
}

// streamGet issues a GET whose response may stay open indefinitely.
func (c *Client) streamGet(ctx context.Context, path string) (*http.Response, error) {
	return c.stream(ctx, http.MethodGet, path, nil)
}

// streamPost issues a JSON POST whose response may stay open indefinitely.
func (c *Client) streamPost(ctx context.Context, path string, body any) (*http.Response, error) {
	return c.stream(ctx, http.MethodPost, path, body)
}

// stream issues a request without the client's overall timeout, which would
// cut off the response body. The timeout bounds only getting a connection, so
// an unreachable daemon still fails promptly; after that only ctx ends it.
func (c *Client) stream(ctx context.Context, method, path string, body any) (*http.Response, error) {
	sc := *c
	hc := *c.http
	hc.Timeout = 0
	sc.http = &hc

	limit := c.http.Timeout
	if limit <= 0 {
		return sc.doJSON(ctx, method, path, body)
	}

	ctx, cancel := context.WithCancelCause(ctx)
	errConnect := fmt.Errorf("connect to %s: no connection after %s: %w", c.base, limit, context.DeadlineExceeded)
	timer := time.AfterFunc(limit, func() { cancel(errConnect) })
	resp, err := sc.doJSON(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) { timer.Stop() },
	}), method, path, body)
	if err != nil {
		timer.Stop()
		if context.Cause(ctx) == errConnect {
			err = errConnect
		}
		cancel(nil)
		return nil, err
	}
	resp.Body = &cancelOnClose{ReadCloser: resp.Body, cancel: func() { cancel(nil) }}
	return resp, nil
}

// cancelOnClose releases a streaming request's context with its body.
type cancelOnClose struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (b *cancelOnClose) Close() error {
	defer b.cancel()
	return b.ReadCloser.Close()
}

// VMLogs writes a VM's main-process output to w, one line per log line.
func (c *Client) VMLogs(ctx context.Context, ref string, opts VMLogsOptions, w io.Writer) error {
	q := url.Values{}
	if opts.Tail > 0 {
		q.Set("tail", strconv.Itoa(opts.Tail))
	}
	if opts.Follow {
		q.Set("follow", "true")
	}
	path := "/v1/vms/" + url.PathEscape(ref) + "/logs"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	resp, err := c.streamGet(ctx, path)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusOK); err != nil {
		return err
	}
	if reason := resp.Header.Get(headerLogNotCaptured); reason != "" && opts.OnNotCaptured != nil {
		opts.OnNotCaptured(reason)
	}
	if !opts.Follow {
		_, err := io.Copy(w, resp.Body)
		return err
	}
	return readSSE(resp.Body, func(event, data string) error {
		if event == "log" {
			// A VmLogEvent; older servers send the bare line.
			var ev struct {
				Line    *string `json:"line"`
				Partial bool    `json:"partial"`
			}
			if json.Unmarshal([]byte(data), &ev) == nil && strings.HasPrefix(data, "{") {
				line := ""
				if ev.Line != nil {
					line = *ev.Line
				}
				if ev.Partial {
					_, err := io.WriteString(w, line)
					return err
				}
				data = line
			}
			_, err := fmt.Fprintln(w, data)
			return err
		}
		return nil
	})
}

// WatchVMEvents calls fn for each VM lifecycle event until ctx ends, the
// stream closes, or fn returns an error.
func (c *Client) WatchVMEvents(ctx context.Context, filter VMEventsFilter, fn func(VMEvent) error) error {
	q := url.Values{}
	if filter.Owner != "" {
		q.Set("owner", filter.Owner)
	}
	if filter.VMID != "" {
		q.Set("vm_id", filter.VMID)
	}
	if filter.NodeID != "" {
		q.Set("node_id", filter.NodeID)
	}
	path := "/v1/vms/events"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	resp, err := c.streamGet(ctx, path)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusOK); err != nil {
		return err
	}
	return readSSE(resp.Body, func(_, data string) error {
		var ev VMEvent
		if err := json.Unmarshal([]byte(data), &ev); err != nil {
			return nil // not an event payload
		}
		return fn(ev)
	})
}

// readSSE calls fn with each server-sent event's name and data.
func readSSE(r io.Reader, fn func(event, data string) error) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 8<<20)
	var event string
	var data []string
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "":
			if len(data) > 0 {
				if err := fn(event, strings.Join(data, "\n")); err != nil {
					return err
				}
			}
			event, data = "", nil
		case strings.HasPrefix(line, ":"):
		case strings.HasPrefix(line, "event:"):
			event = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
		case strings.HasPrefix(line, "data:"):
			data = append(data, strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
		}
	}
	return sc.Err()
}
