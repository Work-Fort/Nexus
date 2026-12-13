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

func (rt *Runtime) client() *client.Client {
	if rt.ClientFn != nil {
		return rt.ClientFn()
	}
	addr := rt.Addr
	if addr == "" {
		addr = "http://127.0.0.1:8377"
	}
	timeout := rt.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	hc := &http.Client{Timeout: timeout}
	if rt.TLS != nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.TLSClientConfig = rt.TLS.Clone()
		hc.Transport = tr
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

// NewCommands returns the VM, console, drive, device, template, and network command trees.
func NewCommands(rt *Runtime) []*cobra.Command {
	return []*cobra.Command{
		newVMCmd(rt),
		newConsoleCmd(rt),
		newDriveCmd(rt),
		newDeviceCmd(rt),
		newTemplateCmd(rt),
		newNetworkCmd(rt),
	}
}
