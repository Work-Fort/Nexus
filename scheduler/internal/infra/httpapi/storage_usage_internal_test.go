package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	commonv1 "github.com/Work-Fort/Proto/gen/go/workfort/common/v1"
	"google.golang.org/protobuf/encoding/protojson"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func i64p(v int64) *int64 { return &v }

func storageFixture() domain.StorageUsageView {
	return domain.StorageUsageView{
		AsOf:             time.Date(2026, 12, 29, 4, 0, 0, 0, time.UTC),
		FortTotals:       &domain.StorageTotalsView{LiveBytes: i64p(60), PendingGCBytes: i64p(0)},
		VisibleLiveBytes: i64p(60),
		Buckets: []domain.StorageBucketView{
			{StorageBucketRef: domain.StorageBucketRef{Kind: "artifact", ID: "j1"}, LiveBytes: i64p(30), EstimatedReclaimableBytes: i64p(30)},
			{StorageBucketRef: domain.StorageBucketRef{Kind: "drive", ID: "d1"}, LiveBytes: i64p(20)},
			{StorageBucketRef: domain.StorageBucketRef{Kind: "artifact", ID: "j2"}, LiveBytes: i64p(10)},
		},
	}
}

func getStorage(t *testing.T, h http.Handler, who string, q url.Values) (*httptest.ResponseRecorder, *commonv1.StorageUsage) {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, StorageUsagePath+"?"+q.Encode(), nil)
	if who != "" {
		r = r.WithContext(rootdomain.WithPrincipal(r.Context(), rootdomain.Principal{Subject: who, AuthMethod: "apikey"}))
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		return w, nil
	}
	var m commonv1.StorageUsage
	if err := protojson.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatalf("body is not StorageUsage ProtoJSON: %v", err)
	}
	return w, &m
}

func TestStorageUsageHandlerWire(t *testing.T) {
	h := storageUsageHandler(func(context.Context) (domain.StorageUsageView, error) { return storageFixture(), nil }, newStoragePager())
	w, m := getStorage(t, h, "alice", nil)
	if m == nil {
		t.Fatalf("status %d", w.Code)
	}
	if got := w.Header().Get("Cache-Control"); got != "private, no-store" {
		t.Fatalf("Cache-Control %q", got)
	}
	var raw map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &raw)
	// snake_case ProtoJSON, int64 as strings
	ft, _ := raw["fort_totals"].(map[string]any)
	if ft["live_bytes"] != "60" || ft["pending_gc_bytes"] != "0" || raw["visible_live_bytes"] != "60" || raw["as_of"] != "2026-12-29T04:00:00Z" {
		t.Fatalf("wire body %s", w.Body.String())
	}
	if _, ok := ft["locked_backup_bytes"]; ok {
		t.Fatal("locked_backup_bytes sent; Nexus owns no locked backups")
	}
	if m.Service != "nexus" || len(m.Buckets) != 3 || m.NextPageToken != "" {
		t.Fatalf("answer %v", m)
	}
}

func TestStorageUsageHandlerKindFilter(t *testing.T) {
	h := storageUsageHandler(func(context.Context) (domain.StorageUsageView, error) { return storageFixture(), nil }, newStoragePager())
	_, m := getStorage(t, h, "alice", url.Values{"bucket_kind": {"artifact"}})
	if len(m.Buckets) != 2 || m.Buckets[0].Id != "j1" || m.Buckets[1].Id != "j2" {
		t.Fatalf("artifact buckets %v", m.Buckets)
	}
	w, m := getStorage(t, h, "alice", url.Values{"bucket_kind": {"nonesuch"}})
	if len(m.Buckets) != 0 || m.FortTotals.GetLiveBytes() != 60 || m.GetVisibleLiveBytes() != 60 {
		t.Fatalf("unknown kind changed totals or kept rows: %s", w.Body.String())
	}
}

func TestStorageUsageHandlerPaging(t *testing.T) {
	p := newStoragePager()
	h := storageUsageHandler(func(context.Context) (domain.StorageUsageView, error) { return storageFixture(), nil }, p)
	_, m := getStorage(t, h, "alice", url.Values{"page_size": {"2"}})
	if len(m.Buckets) != 2 || m.NextPageToken == "" {
		t.Fatalf("first page %v", m)
	}
	tok := m.NextPageToken
	_, m2 := getStorage(t, h, "alice", url.Values{"page_size": {"2"}, "page_token": {tok}})
	if len(m2.Buckets) != 1 || m2.Buckets[0].Id != "j2" || m2.NextPageToken != "" {
		t.Fatalf("second page %v", m2)
	}
	// Bound to the caller and the kind.
	for name, q := range map[string]struct {
		who string
		v   url.Values
	}{
		"other caller": {"bob", url.Values{"page_token": {tok}}},
		"anonymous":    {"", url.Values{"page_token": {tok}}},
		"other kind":   {"alice", url.Values{"page_token": {tok}, "bucket_kind": {"artifact"}}},
		"tampered":     {"alice", url.Values{"page_token": {tok[:len(tok)-2] + "AA"}}},
		"garbage":      {"alice", url.Values{"page_token": {"x"}}},
		"negative":     {"alice", url.Values{"page_size": {"-1"}}},
	} {
		if w, _ := getStorage(t, h, q.who, q.v); w.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d", name, w.Code)
		}
	}
	// Expired.
	p.now = func() time.Time { return time.Now().Add(2 * storageTokenTTL) }
	if w, _ := getStorage(t, h, "alice", url.Values{"page_token": {tok}}); w.Code != http.StatusBadRequest {
		t.Errorf("expired token: status %d", w.Code)
	}
}

func TestStorageUsageHandlerIncomplete(t *testing.T) {
	h := storageUsageHandler(func(context.Context) (domain.StorageUsageView, error) {
		return domain.StorageUsageView{AsOf: time.Now(), Incomplete: true, IncompleteReason: domain.StorageIncompleteNotMeasured}, nil
	}, newStoragePager())
	w, m := getStorage(t, h, "alice", nil)
	if !m.Incomplete || m.IncompleteReason != commonv1.StorageIncompleteReason_STORAGE_INCOMPLETE_REASON_NOT_MEASURED ||
		m.FortTotals != nil || m.VisibleLiveBytes != nil {
		t.Fatalf("incomplete answer %s", w.Body.String())
	}
	h = storageUsageHandler(func(context.Context) (domain.StorageUsageView, error) {
		return domain.StorageUsageView{}, errors.New("boom")
	}, newStoragePager())
	if w, _ := getStorage(t, h, "alice", nil); w.Code != http.StatusInternalServerError || w.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("error: %d", w.Code)
	}
}

// A request a peer proxy forwarded carries X-Nexus-Via: it is refused, never answered with
// the forwarding node's (cluster peer) authority.
func TestStorageUsageHandlerRefusesVia(t *testing.T) {
	called := false
	h := storageUsageHandler(func(context.Context) (domain.StorageUsageView, error) {
		called = true
		return storageFixture(), nil
	}, newStoragePager())
	r := httptest.NewRequest(http.MethodGet, StorageUsagePath, nil)
	r.Header.Set(viaHeader, "head")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden || called {
		t.Fatalf("via request: %d (usage read: %v)", w.Code, called)
	}
	if cc := w.Header().Get("Cache-Control"); cc != "private, no-store" {
		t.Fatalf("Cache-Control %q", cc)
	}
}
