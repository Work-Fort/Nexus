// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/Work-Fort/Nexus/vpn-tailscale/internal/localapi"
)

func TestCLISubcommands(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "ts.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/localapi/v0/status", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(localapi.StatusResponse{
			BackendState: "Running",
			TailscaleIPs: []string{"100.64.0.9"},
		})
	})
	mux.HandleFunc("/localapi/v0/prefs", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(localapi.Prefs{
			ControlURL:      "https://headscale.example",
			AdvertiseRoutes: []string{"10.89.1.0/24"},
		})
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	outFile, err := os.CreateTemp(t.TempDir(), "out")
	if err != nil {
		t.Fatal(err)
	}
	client := localapi.New(sock)
	if err := run(context.Background(), client, "tailscale0", "status", nil, outFile); err != nil {
		t.Fatalf("run status: %v", err)
	}
	_ = outFile.Close()

	raw, err := os.ReadFile(outFile.Name())
	if err != nil {
		t.Fatal(err)
	}
	var st localapi.VPNStatus
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatalf("unmarshal output %q: %v", string(raw), err)
	}
	if st.Provider != "tailscale" || !st.Connected || st.NodeIP != "100.64.0.9" || len(st.AdvertisedRoutes) != 1 {
		t.Fatalf("unexpected VPNStatus: %+v", st)
	}
}
