package httpapi

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"net/http"
	"strconv"
	"time"

	commonv1 "github.com/Work-Fort/Proto/gen/go/workfort/common/v1"
	"github.com/Work-Fort/Proto/wire"
	"google.golang.org/protobuf/types/known/timestamppb"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

// StorageUsagePath is the read-only storage usage route every WorkFort service serves.
const StorageUsagePath = "/v1/storage/usage"

const (
	storageDefaultPageSize = 100
	storageMaxPageSize     = 500
	storageTokenTTL        = time.Hour
)

// StorageUsageFunc is the caller's view of what the daemon stores.
type StorageUsageFunc func(ctx context.Context) (domain.StorageUsageView, error)

// storagePager signs page tokens. A token is bound to the caller and the bucket
// kind it was issued for, carries the offset and an expiry, and is refused when
// any of those differ (the key is per process: a restart starts paging again).
type storagePager struct {
	key []byte
	now func() time.Time
}

func newStoragePager() *storagePager {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		panic(err)
	}
	return &storagePager{key: k, now: time.Now}
}

func (p *storagePager) mac(caller, kind string, off, exp int64) []byte {
	h := hmac.New(sha256.New, p.key)
	var n [16]byte
	binary.BigEndian.PutUint64(n[:8], uint64(off))
	binary.BigEndian.PutUint64(n[8:], uint64(exp))
	h.Write(n[:])
	h.Write([]byte(strconv.Itoa(len(caller))))
	h.Write([]byte{0})
	h.Write([]byte(caller))
	h.Write([]byte{0})
	h.Write([]byte(kind))
	return h.Sum(nil)
}

func (p *storagePager) issue(caller, kind string, off int64) string {
	exp := p.now().Add(storageTokenTTL).Unix()
	b := make([]byte, 16, 16+sha256.Size)
	binary.BigEndian.PutUint64(b[:8], uint64(off))
	binary.BigEndian.PutUint64(b[8:], uint64(exp))
	b = append(b, p.mac(caller, kind, off, exp)...)
	return base64.RawURLEncoding.EncodeToString(b)
}

// open returns the offset of a token issued to caller for kind; ok false refuses it.
func (p *storagePager) open(caller, kind, tok string) (int64, bool) {
	b, err := base64.RawURLEncoding.DecodeString(tok)
	if err != nil || len(b) != 16+sha256.Size {
		return 0, false
	}
	off := int64(binary.BigEndian.Uint64(b[:8]))
	exp := int64(binary.BigEndian.Uint64(b[8:16]))
	if off < 0 || exp < p.now().Unix() || !hmac.Equal(b[16:], p.mac(caller, kind, off, exp)) {
		return 0, false
	}
	return off, true
}

// RegisterStorageUsage mounts GET /v1/storage/usage (workfort.common.v1.StorageUsage).
func RegisterStorageUsage(mux *http.ServeMux, usage StorageUsageFunc) {
	mux.Handle("GET "+StorageUsagePath, storageUsageHandler(usage, newStoragePager()))
}

func storageUsageHandler(usage StorageUsageFunc, pager *storagePager) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "private, no-store")
		if r.Header.Get(viaHeader) != "" {
			// A peer proxy forwards with its node certificate, never the original caller.
			problem(w, http.StatusForbidden, "not forwarded", "storage usage is read on each node directly, never through a peer")
			return
		}
		q := r.URL.Query()
		kind := q.Get("bucket_kind")
		size := storageDefaultPageSize
		if s := q.Get("page_size"); s != "" {
			n, err := strconv.ParseInt(s, 10, 32)
			if err != nil || n < 0 {
				problem(w, http.StatusBadRequest, "invalid page_size", "page_size must be a non-negative integer")
				return
			}
			if n > 0 {
				size = int(min(n, storageMaxPageSize))
			}
		}
		caller := ""
		if p, ok := rootdomain.CallerFromContext(r.Context()); ok {
			caller = service.CanonicalPrincipal(p)
		}
		var off int64
		if tok := q.Get("page_token"); tok != "" {
			var ok bool
			if off, ok = pager.open(caller, kind, tok); !ok {
				problem(w, http.StatusBadRequest, "invalid page_token", "the page token is unknown or expired: start again at the first page")
				return
			}
		}
		view, err := usage(r.Context())
		if err != nil {
			problem(w, http.StatusInternalServerError, "storage usage unavailable", "the storage usage could not be read")
			return
		}
		buckets := domain.FilterStorageBuckets(view.Buckets, kind)
		msg := storageUsageProto(view)
		start := min(int(off), len(buckets))
		end := min(start+size, len(buckets))
		for _, b := range buckets[start:end] {
			msg.Buckets = append(msg.Buckets, &commonv1.StorageBucket{
				Kind: b.Kind, Id: b.ID, Name: b.Name,
				LiveBytes: b.LiveBytes, EstimatedReclaimableBytes: b.EstimatedReclaimableBytes,
			})
		}
		if end < len(buckets) {
			msg.NextPageToken = pager.issue(caller, kind, int64(end))
		}
		body, err := wire.Marshal(msg)
		if err != nil {
			problem(w, http.StatusInternalServerError, "internal error", "the answer could not be encoded")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	})
}

func storageUsageProto(v domain.StorageUsageView) *commonv1.StorageUsage {
	m := &commonv1.StorageUsage{
		Service:            "nexus",
		AsOf:               timestamppb.New(v.AsOf),
		Incomplete:         v.Incomplete,
		FortTotalsWithheld: v.FortTotalsWithheld,
		VisibleLiveBytes:   v.VisibleLiveBytes,
	}
	if v.Incomplete {
		m.IncompleteReason = commonv1.StorageIncompleteReason(v.IncompleteReason)
	}
	if t := v.FortTotals; t != nil {
		m.FortTotals = &commonv1.StorageTotals{
			LiveBytes:                 t.LiveBytes,
			EstimatedReclaimableBytes: t.EstimatedReclaimableBytes,
			PendingGcBytes:            t.PendingGCBytes,
			LockedBackupBytes:         t.LockedBackupBytes,
		}
	}
	return m
}
