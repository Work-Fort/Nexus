// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestPolicyHolder_FetchCacheAndFallback(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	cachePath := filepath.Join(tmpDir, "policy-cache.hujson")

	var serveCode atomic.Int32
	serveCode.Store(http.StatusOK)
	var body atomic.Value
	body.Store(`{
		"nexus": [
			{"principals": ["agent-1"], "capabilities": ["vm:launch"], "limits": {"max_vms": 1}}
		]
	}`)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		code := int(serveCode.Load())
		if code != http.StatusOK {
			w.WriteHeader(code)
			return
		}
		_, _ = w.Write([]byte(body.Load().(string)))
	}))
	defer srv.Close()

	holder, err := NewPolicyHolder(context.Background(), PolicyLoaderConfig{
		PolicyURL:    srv.URL,
		CacheFile:    cachePath,
		PollInterval: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewPolicyHolder: %v", err)
	}

	// Verify initial policy active and cached on disk with 0600 permissions.
	if ok, _ := holder.Engine().CheckCapability(Principal{Subject: "agent-1"}, "vm:launch"); !ok {
		t.Fatal("expected initial policy allow agent-1 vm:launch")
	}
	info, err := os.Stat(cachePath)
	if err != nil {
		t.Fatalf("stat cache file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("cache file mode = %o, want 0600", info.Mode().Perm())
	}

	// Upstream error must keep previous good PolicyEngine intact.
	serveCode.Store(http.StatusInternalServerError)
	if err := holder.RefreshOnce(context.Background()); err == nil {
		t.Fatal("expected RefreshOnce error on HTTP 500")
	}
	if ok, _ := holder.Engine().CheckCapability(Principal{Subject: "agent-1"}, "vm:launch"); !ok {
		t.Fatal("expected last-good policy retained after HTTP 500")
	}

	// When upstream is closed completely, a fresh PolicyHolder starts from CacheFile.
	srv.Close()
	cachedHolder, err := NewPolicyHolder(context.Background(), PolicyLoaderConfig{
		PolicyURL: srv.URL,
		CacheFile: cachePath,
	})
	if err != nil {
		t.Fatalf("NewPolicyHolder cache fallback: %v", err)
	}
	if ok, _ := cachedHolder.Engine().CheckCapability(Principal{Subject: "agent-1"}, "vm:launch"); !ok {
		t.Fatal("expected cached fallback policy allow agent-1 vm:launch")
	}
}
