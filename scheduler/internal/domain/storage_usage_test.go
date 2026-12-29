package domain_test

import (
	"encoding/json"
	"os"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// The vectors are Work-Fort/Proto v0.140.0 contract-tests/storage_usage.json, copied.
type storageVectors struct {
	Views struct {
		Stores map[string]struct {
			Service        string    `json:"service"`
			AsOf           time.Time `json:"as_of"`
			PendingGCBytes int64     `json:"pending_gc_bytes"`
			Buckets        []struct {
				Kind, ID, Name string
			} `json:"buckets"`
			Objects []struct {
				Bytes   int64    `json:"bytes"`
				Buckets []string `json:"buckets"`
			} `json:"objects"`
		} `json:"stores"`
		Cases []struct {
			ID     string   `json:"id"`
			Stores []string `json:"stores"`
			Caller struct {
				ReadTotals          bool     `json:"read_totals"`
				SeeReferenceEffects bool     `json:"see_reference_effects"`
				Read                []string `json:"read"`
				Clean               []string `json:"clean"`
			} `json:"caller"`
			Body struct {
				FortTotals *struct {
					LiveBytes      *string `json:"live_bytes"`
					PendingGCBytes *string `json:"pending_gc_bytes"`
				} `json:"fort_totals"`
				FortTotalsWithheld bool    `json:"fort_totals_withheld"`
				VisibleLiveBytes   *string `json:"visible_live_bytes"`
				Buckets            []struct {
					Kind                      string  `json:"kind"`
					ID                        string  `json:"id"`
					Name                      string  `json:"name"`
					LiveBytes                 *string `json:"live_bytes"`
					EstimatedReclaimableBytes *string `json:"estimated_reclaimable_bytes"`
				} `json:"buckets"`
			} `json:"body"`
		} `json:"cases"`
	} `json:"views"`
}

func str(p *int64) *string {
	if p == nil {
		return nil
	}
	s := strconv.FormatInt(*p, 10)
	return &s
}

func eqStr(a, b *string) bool { return (a == nil) == (b == nil) && (a == nil || *a == *b) }

func TestStorageUsageContractViews(t *testing.T) {
	raw, err := os.ReadFile("testdata/storage_usage_contract.json")
	if err != nil {
		t.Fatal(err)
	}
	var v storageVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Views.Cases) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range v.Views.Cases {
		for _, sn := range c.Stores {
			st := v.Views.Stores[sn]
			inv := domain.StorageInventory{AsOf: st.AsOf, PendingGCBytes: &st.PendingGCBytes}
			kindOf := map[string]string{}
			for _, b := range st.Buckets {
				kindOf[b.ID] = b.Kind
				inv.Buckets = append(inv.Buckets, domain.StorageBucketRef{Kind: b.Kind, ID: b.ID, Name: b.Name, Estimates: true})
			}
			for _, o := range st.Objects {
				obj := domain.StorageObject{Bytes: o.Bytes, Reclaimable: true}
				for _, id := range o.Buckets {
					obj.Buckets = append(obj.Buckets, domain.StorageBucketKey(kindOf[id], id))
				}
				inv.Objects = append(inv.Objects, obj)
			}
			caller := domain.StorageCaller{
				ReadTotals:          c.Caller.ReadTotals,
				SeeReferenceEffects: c.Caller.SeeReferenceEffects,
				MayRead:             func(b domain.StorageBucketRef) bool { return slices.Contains(c.Caller.Read, b.ID) },
				MayClean:            func(b domain.StorageBucketRef) bool { return slices.Contains(c.Caller.Clean, b.ID) },
			}
			got := domain.ComputeStorageUsage(inv, caller)
			name := c.ID + "/" + sn
			if got.FortTotalsWithheld != c.Body.FortTotalsWithheld {
				t.Errorf("%s: withheld %v", name, got.FortTotalsWithheld)
			}
			if (got.FortTotals == nil) != (c.Body.FortTotals == nil) {
				t.Fatalf("%s: fort_totals presence", name)
			}
			if got.FortTotals != nil {
				if !eqStr(str(got.FortTotals.LiveBytes), c.Body.FortTotals.LiveBytes) ||
					!eqStr(str(got.FortTotals.PendingGCBytes), c.Body.FortTotals.PendingGCBytes) ||
					got.FortTotals.EstimatedReclaimableBytes != nil || got.FortTotals.LockedBackupBytes != nil {
					t.Errorf("%s: fort_totals %+v", name, got.FortTotals)
				}
			}
			if !eqStr(str(got.VisibleLiveBytes), c.Body.VisibleLiveBytes) {
				t.Errorf("%s: visible_live_bytes", name)
			}
			if len(got.Buckets) != len(c.Body.Buckets) {
				t.Fatalf("%s: %d buckets, want %d", name, len(got.Buckets), len(c.Body.Buckets))
			}
			for i, w := range c.Body.Buckets {
				g := got.Buckets[i]
				if g.Kind != w.Kind || g.ID != w.ID || g.Name != w.Name ||
					!eqStr(str(g.LiveBytes), w.LiveBytes) || !eqStr(str(g.EstimatedReclaimableBytes), w.EstimatedReclaimableBytes) {
					t.Errorf("%s: bucket %d = %+v", name, i, g)
				}
			}
		}
	}
}

// Anti-oracle: the reclaimable count is absent for a caller without service-level
// authority whether or not a hidden bucket refers to the same object.
func TestStorageUsageReclaimableNoOracle(t *testing.T) {
	mk := func(hiddenRef bool) domain.StorageInventory {
		a, b := domain.StorageBucketKey("drive", "a"), domain.StorageBucketKey("drive", "b")
		o := domain.StorageObject{Bytes: 10, Buckets: []string{a}, Reclaimable: true}
		if hiddenRef {
			o.Buckets = append(o.Buckets, b)
		}
		return domain.StorageInventory{
			Buckets: []domain.StorageBucketRef{{Kind: "drive", ID: "a", Estimates: true}, {Kind: "drive", ID: "b", Estimates: true}},
			Objects: []domain.StorageObject{o},
		}
	}
	readA := func(b domain.StorageBucketRef) bool { return b.ID == "a" }
	all := func(domain.StorageBucketRef) bool { return true }
	for _, hidden := range []bool{false, true} {
		got := domain.ComputeStorageUsage(mk(hidden), domain.StorageCaller{MayRead: readA, MayClean: all})
		if len(got.Buckets) != 1 || got.Buckets[0].EstimatedReclaimableBytes != nil || *got.Buckets[0].LiveBytes != 10 {
			t.Fatalf("hidden=%v: %+v", hidden, got.Buckets)
		}
		if !got.FortTotalsWithheld || got.FortTotals != nil {
			t.Fatalf("hidden=%v: totals not withheld", hidden)
		}
	}
	// With authority the count reflects references (the caller may learn them).
	for hidden, want := range map[bool]int64{false: 10, true: 0} {
		got := domain.ComputeStorageUsage(mk(hidden), domain.StorageCaller{SeeReferenceEffects: true, MayRead: readA, MayClean: all})
		if r := got.Buckets[0].EstimatedReclaimableBytes; r == nil || *r != want {
			t.Fatalf("hidden=%v: reclaimable %v, want %d", hidden, r, want)
		}
	}
}

// An incomplete reading never reports fort totals or visible sums as 0.
func TestStorageUsageIncompleteNeverZero(t *testing.T) {
	inv := domain.StorageInventory{Unread: true, IncompleteReason: domain.StorageIncompleteStorageUnavailable}
	all := func(domain.StorageBucketRef) bool { return true }
	got := domain.ComputeStorageUsage(inv, domain.StorageCaller{ReadTotals: true, SeeReferenceEffects: true, MayRead: all, MayClean: all})
	if !got.Incomplete || got.IncompleteReason != domain.StorageIncompleteStorageUnavailable {
		t.Fatalf("incomplete: %+v", got)
	}
	if got.FortTotals != nil || got.VisibleLiveBytes != nil || got.FortTotalsWithheld {
		t.Fatalf("counts sent for an incomplete reading: %+v", got)
	}
	// A part not measured: the read counts are still sent, marked incomplete.
	part := domain.ComputeStorageUsage(domain.StorageInventory{
		Incomplete: true, IncompleteReason: domain.StorageIncompleteNotMeasured,
		Buckets: []domain.StorageBucketRef{{Kind: "artifact", ID: "a"}},
		Objects: []domain.StorageObject{{Bytes: 7, Buckets: []string{domain.StorageBucketKey("artifact", "a")}}},
	}, domain.StorageCaller{ReadTotals: true, MayRead: all})
	if !part.Incomplete || part.IncompleteReason != domain.StorageIncompleteNotMeasured || part.FortTotals == nil ||
		*part.FortTotals.LiveBytes != 7 || *part.Buckets[0].LiveBytes != 7 {
		t.Fatalf("not measured: %+v", part)
	}
	complete := domain.ComputeStorageUsage(domain.StorageInventory{}, domain.StorageCaller{ReadTotals: true, MayRead: all})
	if complete.IncompleteReason != domain.StorageIncompleteUnspecified || complete.FortTotals == nil || *complete.FortTotals.LiveBytes != 0 {
		t.Fatalf("known zero: %+v", complete)
	}
}

// A bucket kind without a cleanup estimate (job artifacts) never reports a
// reclaimable count, even to a caller with full authority.
func TestStorageUsageNoEstimateIsUnknown(t *testing.T) {
	k := domain.StorageBucketKey("artifact", "a")
	inv := domain.StorageInventory{
		Buckets: []domain.StorageBucketRef{{Kind: "artifact", ID: "a"}},
		Objects: []domain.StorageObject{{Bytes: 5, Buckets: []string{k}}},
	}
	all := func(domain.StorageBucketRef) bool { return true }
	got := domain.ComputeStorageUsage(inv, domain.StorageCaller{ReadTotals: true, SeeReferenceEffects: true, MayRead: all, MayClean: all})
	if got.Buckets[0].EstimatedReclaimableBytes != nil {
		t.Fatalf("active artifacts reported reclaimable: %v", *got.Buckets[0].EstimatedReclaimableBytes)
	}
}
