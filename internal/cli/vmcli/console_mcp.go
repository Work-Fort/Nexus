// SPDX-License-Identifier: Apache-2.0
package vmcli

import (
	"crypto/tls"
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

// consoleDialer returns the default WebSocket dialer, using tlsCfg (the client
// certificate and CA flags) when set.
func consoleDialer(tlsCfg *tls.Config) *websocket.Dialer {
	dialer := *websocket.DefaultDialer
	if tlsCfg != nil {
		dialer.TLSClientConfig = tlsCfg.Clone()
	}
	return &dialer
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

	var hdr http.Header
	if rt.Token != "" {
		hdr = http.Header{"Authorization": []string{"Bearer " + rt.Token}}
	}
	ws, resp, err := consoleDialer(rt.TLS).Dial(wsURL, hdr)
	if err != nil {
		// A refused console has the reason in the response body.
		if resp != nil {
			body, _ := io.ReadAll(resp.Body)
			if reason := strings.TrimSpace(string(body)); reason != "" {
				return fmt.Errorf("open console: %s", reason)
			}
		}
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
