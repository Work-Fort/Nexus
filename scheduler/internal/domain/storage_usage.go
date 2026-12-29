package domain

import (
	"cmp"
	"slices"
	"time"
)

// Storage usage accounting for GET /v1/storage/usage. The service reports only
// objects it is the authoritative storage owner of (job artifacts, and later
// VM drives). Bytes are those of distinct objects: an object referred to by
// several buckets counts once in every sum.

// StorageIncompleteReason says why counts are missing or may be wrong.
type StorageIncompleteReason int

const (
	StorageIncompleteUnspecified StorageIncompleteReason = iota
	StorageIncompleteCounting
	StorageIncompleteStale
	StorageIncompleteStorageUnavailable
	StorageIncompleteNotMeasured
)

// StorageBucketRef names one resource that refers to stored objects.
type StorageBucketRef struct {
	Kind string
	ID   string
	Name string
	// Estimates: the bucket's kind has a cleanup estimate (a drive can be
	// deleted); without one the bucket's reclaimable count is unknown, never 0.
	Estimates bool
}

// StorageObject is one distinct stored object and the buckets that refer to it.
type StorageObject struct {
	Bytes   int64
	Buckets []string // bucket keys (StorageBucketKey)
	// Reclaimable: a cleanup candidate (an unattached, unprotected drive).
	Reclaimable bool
}

// StorageInventory is everything the service stores, as one reading.
type StorageInventory struct {
	AsOf    time.Time
	Buckets []StorageBucketRef
	Objects []StorageObject
	// PendingGCBytes: unreferenced bytes waiting for removal; nil when unknown.
	PendingGCBytes *int64
	// EstimatedReclaimableBytes for the whole service; nil when unknown.
	EstimatedReclaimableBytes *int64
	// Incomplete marks a reading that misses part of the storage (a peer or
	// volume that could not be read, a part that isn't measured). The counts of
	// what was read are still sent, marked incomplete.
	Incomplete       bool
	IncompleteReason StorageIncompleteReason
	// Unread: nothing could be counted (the store couldn't be read). Every count
	// is then absent, never 0. Implies Incomplete.
	Unread bool
}

// StorageBucketKey is a bucket's key in StorageObject.Buckets.
func StorageBucketKey(kind, id string) string { return kind + "\x00" + id }

// StorageCaller is what the caller may do, decided from its permissions alone,
// before any reference is looked at.
type StorageCaller struct {
	// ReadTotals: may read the Fort-wide totals.
	ReadTotals bool
	// SeeReferenceEffects: may learn the effect of references from buckets it
	// can't read (service-level authority).
	SeeReferenceEffects bool
	// MayRead and MayClean decide per bucket.
	MayRead  func(StorageBucketRef) bool
	MayClean func(StorageBucketRef) bool
}

// StorageTotalsView are the four separate counts; nil is unknown.
type StorageTotalsView struct {
	LiveBytes                 *int64
	EstimatedReclaimableBytes *int64
	PendingGCBytes            *int64
	LockedBackupBytes         *int64
}

// StorageBucketView is one readable bucket.
type StorageBucketView struct {
	StorageBucketRef
	LiveBytes                 *int64
	EstimatedReclaimableBytes *int64
}

// StorageUsageView is what one caller sees: every readable bucket, sorted, not paged.
type StorageUsageView struct {
	AsOf               time.Time
	Incomplete         bool
	IncompleteReason   StorageIncompleteReason
	FortTotals         *StorageTotalsView
	FortTotalsWithheld bool
	VisibleLiveBytes   *int64
	Buckets            []StorageBucketView
}

func i64(v int64) *int64 { return &v }

// ComputeStorageUsage filters the inventory to what the caller may read before it
// adds up and sorts. fort_totals don't depend on the caller; the rest is made only
// from readable buckets. A bucket's reclaimable count (which depends on references
// from other buckets) is sent only when the caller may clean the bucket and has
// SeeReferenceEffects — a decision made before any reference is looked at.
func ComputeStorageUsage(inv StorageInventory, c StorageCaller) StorageUsageView {
	if inv.Unread {
		inv.Incomplete = true
	}
	out := StorageUsageView{AsOf: inv.AsOf, Incomplete: inv.Incomplete}
	if inv.Incomplete {
		out.IncompleteReason = inv.IncompleteReason
	}

	readable := map[string]bool{}
	cleanable := map[string]bool{}
	for _, b := range inv.Buckets {
		k := StorageBucketKey(b.Kind, b.ID)
		if c.MayRead != nil && c.MayRead(b) {
			readable[k] = true
			if c.SeeReferenceEffects && c.MayClean != nil && c.MayClean(b) {
				cleanable[k] = true
			}
		}
	}

	var total, visible int64
	live := map[string]int64{}
	sole := map[string]int64{}
	for _, o := range inv.Objects {
		total += o.Bytes
		seen := false
		for _, k := range o.Buckets {
			if readable[k] {
				live[k] += o.Bytes
				seen = true
			}
		}
		if seen {
			visible += o.Bytes
		}
		if o.Reclaimable && len(o.Buckets) == 1 {
			sole[o.Buckets[0]] += o.Bytes
		}
	}

	if !c.ReadTotals {
		out.FortTotalsWithheld = true
	} else if !inv.Unread {
		out.FortTotals = &StorageTotalsView{
			LiveBytes:                 i64(total),
			EstimatedReclaimableBytes: inv.EstimatedReclaimableBytes,
			PendingGCBytes:            inv.PendingGCBytes,
		}
	}
	if !inv.Unread {
		out.VisibleLiveBytes = i64(visible)
	}

	for _, b := range inv.Buckets {
		k := StorageBucketKey(b.Kind, b.ID)
		if !readable[k] {
			continue
		}
		row := StorageBucketView{StorageBucketRef: b}
		if !inv.Unread {
			row.LiveBytes = i64(live[k])
			if cleanable[k] && b.Estimates {
				row.EstimatedReclaimableBytes = i64(sole[k])
			}
		}
		out.Buckets = append(out.Buckets, row)
	}
	slices.SortStableFunc(out.Buckets, compareStorageBuckets)
	return out
}

// compareStorageBuckets: largest live_bytes first, unknown last, then kind and id.
func compareStorageBuckets(a, b StorageBucketView) int {
	switch {
	case a.LiveBytes != nil && b.LiveBytes == nil:
		return -1
	case a.LiveBytes == nil && b.LiveBytes != nil:
		return 1
	case a.LiveBytes != nil && *a.LiveBytes != *b.LiveBytes:
		return cmp.Compare(*b.LiveBytes, *a.LiveBytes)
	}
	if r := cmp.Compare(a.Kind, b.Kind); r != 0 {
		return r
	}
	return cmp.Compare(a.ID, b.ID)
}

// FilterStorageBuckets keeps only buckets of kind ("" keeps every kind).
func FilterStorageBuckets(bs []StorageBucketView, kind string) []StorageBucketView {
	if kind == "" {
		return bs
	}
	out := []StorageBucketView{}
	for _, b := range bs {
		if b.Kind == kind {
			out = append(out, b)
		}
	}
	return out
}
