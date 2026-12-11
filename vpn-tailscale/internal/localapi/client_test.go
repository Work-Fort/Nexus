// SPDX-License-Identifier: Apache-2.0

package localapi

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"sync"
	"testing"
)

func TestClientStatusPrefsAndRouteManagement(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "tailscaled.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var mu sync.Mutex
	routes := []string{"192.168.10.0/24"} // pre-existing unrelated route must be preserved

	mux := http.NewServeMux()
	mux.HandleFunc("/localapi/v0/status", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(StatusResponse{
			BackendState: "Running",
			TailscaleIPs: []string{"100.64.10.2"},
		})
	})
	mux.HandleFunc("/localapi/v0/prefs", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(Prefs{
				ControlURL:      "https://headscale.example.org",
				AdvertiseRoutes: append([]string(nil), routes...),
			})
		case http.MethodPatch:
			var body struct {
				AdvertiseRoutes []string `json:"AdvertiseRoutes"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			routes = append([]string(nil), body.AdvertiseRoutes...)
			w.WriteHeader(http.StatusOK)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})

	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	ctx := context.Background()
	client := New(sock)

	st, err := client.Status(ctx)
	if err != nil || st.BackendState != "Running" || len(st.TailscaleIPs) != 1 {
		t.Fatalf("Status = (%+v, %v)", st, err)
	}

	if err := client.AdvertiseRoutes(ctx, []string{"10.89.1.0/24", "10.89.2.0/24"}); err != nil {
		t.Fatalf("AdvertiseRoutes: %v", err)
	}
	prefs, err := client.GetPrefs(ctx)
	if err != nil {
		t.Fatalf("GetPrefs: %v", err)
	}
	wantAfterAdd := []string{"10.89.1.0/24", "10.89.2.0/24", "192.168.10.0/24"}
	if !slices.Equal(prefs.AdvertiseRoutes, wantAfterAdd) {
		t.Fatalf("routes after advertise = %v, want %v", prefs.AdvertiseRoutes, wantAfterAdd)
	}

	if err := client.WithdrawRoutes(ctx, []string{"10.89.1.0/24"}); err != nil {
		t.Fatalf("WithdrawRoutes: %v", err)
	}
	prefs, err = client.GetPrefs(ctx)
	if err != nil {
		t.Fatalf("GetPrefs after withdraw: %v", err)
	}
	wantAfterWithdraw := []string{"10.89.2.0/24", "192.168.10.0/24"}
	if !slices.Equal(prefs.AdvertiseRoutes, wantAfterWithdraw) {
		t.Fatalf("routes after withdraw = %v, want %v", prefs.AdvertiseRoutes, wantAfterWithdraw)
	}

	if err := client.AdvertiseRoutes(ctx, []string{"invalid-cidr"}); err == nil {
		t.Fatal("expected invalid CIDR error")
	}
}
