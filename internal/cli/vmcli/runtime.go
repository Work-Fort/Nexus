// SPDX-License-Identifier: Apache-2.0
package vmcli

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/Work-Fort/Nexus/client"
)

// Runtime supplies HTTP client resolution and formatting settings to VM CLI subcommands.
type Runtime struct {
	ClientFn func() *client.Client
	JSON     bool
	Addr     string
	Token    string
	Timeout  time.Duration
	// TLS, when set, is the mutual-TLS client config (--client-cert/--client-key/--ca-cert).
	TLS *tls.Config
}

// defaultClientTimeout bounds ordinary VM API requests when --vm-timeout is
// not given. It matches client.New's default.
const defaultClientTimeout = 60 * time.Second

// client returns an API client for ordinary requests: --vm-timeout when set,
// otherwise defaultClientTimeout.
func (rt *Runtime) client() *client.Client {
	if rt.ClientFn != nil {
		return rt.ClientFn()
	}
	return rt.newClient(rt.httpClient(false))
}

// longClient returns an API client for requests that may legitimately run
// for a long time (image pull and unpack, VM export and import). An explicit
// --vm-timeout is honoured; otherwise there is no overall deadline and the
// request is bounded only by the command's context and the transport's dial
// and TLS handshake timeouts.
func (rt *Runtime) longClient() *client.Client {
	if rt.ClientFn != nil {
		return rt.ClientFn()
	}
	return rt.newClient(rt.httpClient(true))
}

func (rt *Runtime) httpClient(long bool) *http.Client {
	timeout := rt.Timeout
	if timeout <= 0 {
		timeout = defaultClientTimeout
		if long {
			timeout = 0
		}
	}
	hc := &http.Client{Timeout: timeout}
	if rt.TLS != nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.TLSClientConfig = rt.TLS.Clone()
		hc.Transport = tr
	}
	return hc
}

func (rt *Runtime) newClient(hc *http.Client) *client.Client {
	addr := rt.Addr
	if addr == "" {
		addr = "http://127.0.0.1:8377"
	}
	opts := []client.Option{client.WithHTTPClient(hc)}
	if rt.Token != "" {
		opts = append(opts, client.WithBearerToken(rt.Token))
	}
	return client.New(addr, opts...)
}

func (rt *Runtime) printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return fmt.Errorf("encode JSON: %w", err)
	}
	return nil
}

func newTabWriter() *tabwriter.Writer {
	return tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
}

func flushTabWriter(w *tabwriter.Writer) {
	if err := w.Flush(); err != nil {
		fmt.Fprintf(os.Stderr, "flush: %v\n", err)
	}
}

// formatBytes formats a byte count as a human-readable string (e.g. "1.5 GiB").
func formatBytes(b uint64) string {
	const (
		kib = 1024
		mib = kib * 1024
		gib = mib * 1024
		tib = gib * 1024
	)
	switch {
	case b >= tib:
		return fmt.Sprintf("%.1f TiB", float64(b)/float64(tib))
	case b >= gib:
		return fmt.Sprintf("%.1f GiB", float64(b)/float64(gib))
	case b >= mib:
		return fmt.Sprintf("%.1f MiB", float64(b)/float64(mib))
	case b >= kib:
		return fmt.Sprintf("%.1f KiB", float64(b)/float64(kib))
	default:
		return fmt.Sprintf("%d B", b)
	}
}

// NewCommands returns the VM, console, drive, device, template, network and
// host-shares command trees.
func NewCommands(rt *Runtime) []*cobra.Command {
	return []*cobra.Command{
		newVMCmd(rt),
		newConsoleCmd(rt),
		newDriveCmd(rt),
		newDeviceCmd(rt),
		newTemplateCmd(rt),
		newNetworkCmd(rt),
		newHostSharesCmd(rt),
	}
}
