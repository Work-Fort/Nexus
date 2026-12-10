// SPDX-License-Identifier: Apache-2.0
package vmcli

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/gorilla/websocket"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

func newConsoleCmd(rt *Runtime) *cobra.Command {
	var (
		shell string
		cols  int
		rows  int
	)
	cmd := &cobra.Command{
		Use:   "console <vm>",
		Short: "Attach an interactive console to a VM",
		Long:  "Opens a raw terminal session to the VM over WebSocket. Escape with ~. (tilde-dot after newline).",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			return runConsole(rt, args[0], shell, cols, rows)
		},
	}
	cmd.Flags().StringVar(&shell, "cmd", "", "Shell command to run (default: VM login shell)")
	cmd.Flags().IntVar(&cols, "cols", 0, "Terminal columns (default: current terminal)")
	cmd.Flags().IntVar(&rows, "rows", 0, "Terminal rows (default: current terminal)")
	return cmd
}

func runConsole(rt *Runtime, vmID, shell string, cols, rows int) error {
	if cols == 0 || rows == 0 {
		w, h, err := term.GetSize(int(os.Stdin.Fd()))
		if err == nil {
			if cols == 0 {
				cols = w
			}
			if rows == 0 {
				rows = h
			}
		} else {
			if cols == 0 {
				cols = 80
			}
			if rows == 0 {
				rows = 24
			}
		}
	}

	base := rt.client().BaseURL()
	wsBase := strings.Replace(base, "https://", "wss://", 1)
	wsBase = strings.Replace(wsBase, "http://", "ws://", 1)

	q := url.Values{}
	q.Set("cols", strconv.Itoa(cols))
	q.Set("rows", strconv.Itoa(rows))
	if shell != "" {
		q.Set("cmd", shell)
	}
	wsURL := wsBase + "/v1/vms/" + url.PathEscape(vmID) + "/console?" + q.Encode()

	ws, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		return fmt.Errorf("websocket dial: %w", err)
	}
	defer ws.Close()

	fd := int(os.Stdin.Fd())
	oldState, err := term.MakeRaw(fd)
	if err != nil {
		return fmt.Errorf("raw mode: %w", err)
	}
	defer term.Restore(fd, oldState) //nolint:errcheck

	var (
		wsMu     sync.Mutex
		exitCode int
		done     = make(chan struct{})
	)

	go func() {
		defer close(done)
		for {
			msgType, data, err := ws.ReadMessage()
			if err != nil {
				return
			}
			switch msgType {
			case websocket.BinaryMessage:
				_, _ = os.Stdout.Write(data)
			case websocket.TextMessage:
				var evt struct {
					Type     string `json:"type"`
					ExitCode int    `json:"exit_code"`
				}
				if json.Unmarshal(data, &evt) == nil && evt.Type == "exit" {
					exitCode = evt.ExitCode
					return
				}
				_, _ = os.Stdout.Write(data)
			}
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGWINCH)
	go func() {
		for range sigCh {
			w, h, err := term.GetSize(fd)
			if err != nil {
				continue
			}
			msg, _ := json.Marshal(map[string]any{"type": "resize", "cols": w, "rows": h})
			wsMu.Lock()
			_ = ws.WriteMessage(websocket.TextMessage, msg)
			wsMu.Unlock()
		}
	}()

	go func() {
		const (
			escNone = iota
			escNewline
			escTilde
		)
		buf := make([]byte, 4096)
		state := escNewline
		for {
			n, err := os.Stdin.Read(buf)
			if err != nil {
				wsMu.Lock()
				_ = ws.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""))
				wsMu.Unlock()
				return
			}
			data := buf[:n]
			escape := false
			for _, b := range data {
				switch state {
				case escNewline:
					if b == '~' {
						state = escTilde
					} else if b != '\n' && b != '\r' {
						state = escNone
					}
				case escTilde:
					if b == '.' {
						escape = true
					} else if b == '\n' || b == '\r' {
						state = escNewline
					} else {
						state = escNone
					}
				default:
					if b == '\n' || b == '\r' {
						state = escNewline
					}
				}
				if escape {
					break
				}
			}
			if escape {
				fmt.Fprintf(os.Stderr, "\r\nConnection closed.\r\n")
				wsMu.Lock()
				_ = ws.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""))
				wsMu.Unlock()
				return
			}
			wsMu.Lock()
			werr := ws.WriteMessage(websocket.TextMessage, data)
			wsMu.Unlock()
			if werr != nil {
				return
			}
		}
	}()

	<-done
	signal.Stop(sigCh)
	close(sigCh)
	_ = term.Restore(fd, oldState)
	os.Exit(exitCode)
	return nil
}

// NewMCPBridgeCmd creates the stdio-to-HTTP proxy command for `/mcp`.
func NewMCPBridgeCmd(rt *Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "mcp-bridge",
		Short: "Transparent stdio-to-HTTP proxy for MCP JSON-RPC",
		Long:  "Reads newline-delimited JSON-RPC from stdin, POSTs each line to the daemon's /mcp endpoint, and writes the response to stdout.",
		RunE: func(_ *cobra.Command, _ []string) error {
			return runMCPBridge(rt)
		},
	}
}

func runMCPBridge(rt *Runtime) error {
	c := rt.client()
	endpoint := c.BaseURL() + "/mcp"
	hc := c.HTTPClient()
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 0, 1024*1024), 1024*1024)

	var sessionID string
	connected := false
	for scanner.Scan() {
		line := scanner.Bytes()
		req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(line))
		if err != nil {
			fmt.Fprintf(os.Stderr, "mcp-bridge: request error: %v\n", err)
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		if sessionID != "" {
			req.Header.Set("Mcp-Session-Id", sessionID)
		}
		resp, err := hc.Do(req)
		if err != nil {
			fmt.Fprintf(os.Stderr, "mcp-bridge: POST error: %v\n", err)
			if !connected {
				return fmt.Errorf("daemon unreachable: %w", err)
			}
			continue
		}
		connected = true
		if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
			sessionID = sid
		}
		if resp.StatusCode == http.StatusAccepted {
			_ = resp.Body.Close()
			continue
		}
		ct := resp.Header.Get("Content-Type")
		if strings.HasPrefix(ct, "text/event-stream") {
			sseScanner := bufio.NewScanner(resp.Body)
			sseScanner.Buffer(make([]byte, 0, 1024*1024), 1024*1024)
			for sseScanner.Scan() {
				sseLine := sseScanner.Text()
				if strings.HasPrefix(sseLine, "data: ") {
					payload := sseLine[len("data: "):]
					if HandleStreamingNotification(payload) {
						continue
					}
					_, _ = os.Stdout.WriteString(payload)
					_, _ = os.Stdout.Write([]byte{'\n'})
				}
			}
			_ = resp.Body.Close()
		} else {
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			_, _ = os.Stdout.Write(body)
			_, _ = os.Stdout.Write([]byte{'\n'})
		}
	}
	return scanner.Err()
}

// HandleStreamingNotification checks if a JSON-RPC message is a run_command stdout/stderr notification.
func HandleStreamingNotification(payload string) bool {
	var msg struct {
		Method string `json:"method"`
		Params struct {
			Chunk string `json:"chunk"`
		} `json:"params"`
	}
	if err := json.Unmarshal([]byte(payload), &msg); err != nil {
		return false
	}
	switch msg.Method {
	case "run_command.stdout", "run_command.stderr":
		_, _ = os.Stderr.WriteString(msg.Params.Chunk)
		return true
	}
	return false
}
