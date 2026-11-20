// Package mcpbridge is the "nexus mcp" subcommand: a stdio-to-HTTP relay between an MCP
// client and the daemon's /mcp endpoint. It holds no logic: every tool runs in the daemon.
package mcpbridge

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	api "nexus/internal/client"
)

// NewCmd returns the mcp subcommand. base yields the daemon's base URL.
func NewCmd(base func() string) *cobra.Command {
	return &cobra.Command{
		Use:   "mcp",
		Short: "MCP bridge: relay MCP over stdio to the daemon",
		Long:  "Reads MCP (JSON-RPC, one message per line) from standard input, forwards each message to the daemon's /mcp endpoint (the daemon's URL comes from --url, NEXUS_URL or the configuration), and writes the answers to standard output.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return Relay(cmd.Context(), os.Stdin, os.Stdout, base()+"/mcp")
		},
	}
}

// Relay forwards messages until in ends.
func Relay(ctx context.Context, in io.Reader, out io.Writer, url string) error {
	// a few seconds to connect; a tool call may wait (queue_wait: up to 50 s)
	hc := &http.Client{Timeout: 2 * time.Minute, Transport: api.Transport(api.SystemResolver())}
	w := bufio.NewWriter(out)
	write := func(msg []byte) {
		var compact bytes.Buffer
		if json.Compact(&compact, msg) == nil {
			msg = compact.Bytes()
		}
		_, _ = w.Write(msg)
		_ = w.WriteByte('\n')
		_ = w.Flush()
	}
	session, protocol := "", ""
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 0, 64*1024), 8<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var head struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.Unmarshal(line, &head)
		fail := func(text string) {
			if len(head.ID) == 0 || head.Method == "" {
				return // a notification or a response: nothing to answer
			}
			b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": head.ID, "error": map[string]any{"code": -32000, "message": text}})
			write(b)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(line))
		if err != nil {
			fail("bad request")
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if session != "" {
			req.Header.Set("Mcp-Session-Id", session)
		}
		if protocol != "" {
			req.Header.Set("Mcp-Protocol-Version", protocol)
		}
		resp, err := hc.Do(req)
		if err != nil {
			fail(api.Explain(strings.TrimSuffix(url, "/mcp"), err).Error())
			continue
		}
		if id := resp.Header.Get("Mcp-Session-Id"); id != "" {
			session = id
		}
		answered := false
		handle := func(msg []byte) {
			if len(bytes.TrimSpace(msg)) == 0 {
				return
			}
			answered = true
			if head.Method == "initialize" {
				var init struct {
					Result struct {
						ProtocolVersion string `json:"protocolVersion"`
					} `json:"result"`
				}
				if json.Unmarshal(msg, &init) == nil && init.Result.ProtocolVersion != "" {
					protocol = init.Result.ProtocolVersion
				}
			}
			write(msg)
		}
		if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
			ev := bufio.NewScanner(resp.Body)
			ev.Buffer(make([]byte, 0, 64*1024), 64<<20)
			for ev.Scan() {
				if data, ok := strings.CutPrefix(ev.Text(), "data:"); ok {
					handle([]byte(data))
				}
			}
		} else {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
			if json.Valid(body) {
				handle(body)
			}
		}
		_ = resp.Body.Close()
		if !answered && resp.StatusCode >= 400 {
			fail("the nexus daemon refused the request (HTTP " + resp.Status + ")")
		}
	}
	return sc.Err()
}
