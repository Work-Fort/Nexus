// SPDX-License-Identifier: Apache-2.0
package vmguard

import (
	"archive/tar"
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

func manifestArchive(t *testing.T, vms ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw, err := zstd.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(zw)
	for _, vm := range vms {
		raw := `{"vm":` + vm + `}`
		if err := tw.WriteHeader(&tar.Header{Name: "manifest.json", Mode: 0o644, Size: int64(len(raw))}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(tw, raw); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// The peer runs a forwarded request as this host, so vm:nested-containers may
// only pass what names a Kata runtime itself, and never init mode without it.
func TestVMGuardNestedContainersForwarding(t *testing.T) {
	pe, err := auth.ParsePolicy([]byte(`{"nexus": [
		{"principals": ["nester", "scoped", "full", "plain"], "capabilities": ["vm:launch"]},
		{"principals": ["nester"], "capabilities": ["vm:nested-containers"]},
		{"principals": ["scoped"], "capabilities": ["vm:nested-containers"], "vm_scope": {"tags": ["boxes"]}},
		{"principals": ["full"], "capabilities": ["vm:privileged"]}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	const (
		nestedKata = `{"runtime":"io.containerd.kata.v2","nested_containers":true}`
		initRunc   = `{"runtime":"io.containerd.runc.v2","init":true}`
	)
	peerVMs := map[string]string{"nested": nestedKata, "init": initRunc}
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ref := strings.TrimPrefix(r.URL.Path, "/v1/vms/")
		settings, ok := peerVMs[ref]
		if r.Method != http.MethodGet || !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"`+ref+`","name":"`+ref+`","tags":["boxes"],`+settings[1:])
	}))
	defer peer.Close()
	authorize := func(who, method, path string, body []byte) (*http.Request, *Refusal) {
		r := httptest.NewRequest(method, path, bytes.NewReader(body))
		c := Caller{Principal: auth.Principal{Subject: who, AuthMethod: "apikey"}, Policy: pe}
		_, refusal := Authorize(r, c, Peer{URL: peer.URL}, path)
		return r, refusal
	}
	check := func(what, who string, refusal *Refusal, allowed bool) {
		t.Helper()
		if (refusal == nil) != allowed || (refusal != nil && refusal.Status != http.StatusForbidden) {
			t.Errorf("%s as %s: refusal %+v, want allowed = %v", what, who, refusal, allowed)
		}
	}

	for _, tc := range []struct {
		name, vm string
		allowed  bool // for nester
		template bool
	}{
		{"nested on Kata", nestedKata, true, false},
		{"nested and init on Kata", `{"runtime":"io.containerd.kata.v2","nested_containers":true,"init":true}`, true, false},
		{"nested and template on Kata", `{"runtime":"io.containerd.kata.v2","nested_containers":true,"template":"t"}`, true, true},
		{"nested on an unknown default", `{"nested_containers":true}`, false, false},
		{"nested on runc", `{"runtime":"io.containerd.runc.v2","nested_containers":true}`, false, false},
		{"init on runc", initRunc, false, false},
		{"init on an unknown default", `{"init":true}`, false, false},
		{"nested and init on an unknown default", `{"init":true,"nested_containers":true}`, false, false},
		{"template on runc", `{"runtime":"io.containerd.runc.v2","template":"t"}`, false, true},
		{"template on an unknown default", `{"template":"t"}`, false, true},
	} {
		// As for vm:privileged, a scope can't cover a VM the peer will own.
		for who, allowed := range map[string]bool{"nester": tc.allowed, "scoped": false, "plain": false, "full": true} {
			for _, path := range []string{"/v1/vms", "/v1/keyed/vms"} {
				r, refusal := authorize(who, http.MethodPost, path, []byte(tc.vm))
				check(path+" "+tc.name, who, refusal, allowed)
				if refusal == nil {
					if got, _ := io.ReadAll(r.Body); string(got) != tc.vm {
						t.Errorf("%s %s as %s: forwarded %q", path, tc.name, who, got)
					}
				}
			}
			if tc.template {
				continue // an archive has no template
			}
			_, refusal := authorize(who, http.MethodPost, "/v1/vms/import", manifestArchive(t, tc.vm))
			check("import "+tc.name, who, refusal, allowed)
		}
	}
	for _, vms := range [][]string{{nestedKata, initRunc}, {initRunc, nestedKata}} {
		_, refusal := authorize("nester", http.MethodPost, "/v1/vms/import", manifestArchive(t, vms...))
		check("import with one manifest that needs vm:privileged", "nester", refusal, false)
	}

	// Requests whose settings are those of a VM the peer already has.
	for _, tc := range []struct {
		who, vm       string
		change, clone bool
	}{
		{"nester", "nested", true, true},
		{"nester", "init", false, false},
		{"scoped", "nested", true, false},
		{"scoped", "init", false, false},
		{"plain", "nested", false, false},
		{"full", "init", true, true},
	} {
		_, refusal := authorize(tc.who, http.MethodPost, "/v1/vms/"+tc.vm+"/migrate", nil)
		check("migrate "+tc.vm, tc.who, refusal, tc.change)
		_, refusal = authorize(tc.who, http.MethodPost, "/v1/vms/"+tc.vm+"/snapshots/s/clone", nil)
		check("clone "+tc.vm, tc.who, refusal, tc.clone)
	}
}
