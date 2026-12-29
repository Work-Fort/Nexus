package service

import (
	"context"
	"slices"
	"strings"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

const (
	// StorageBucketKindArtifact is the bucket kind of one job's kept artifacts.
	StorageBucketKindArtifact = "artifact"
	// StorageBucketKindDrive is the bucket kind of one VM drive and its snapshots.
	StorageBucketKindDrive = "drive"
)

// storageListPage is how many jobs one store read takes while counting.
const storageListPage = 500

// DriveStorageFunc measures the VM service's drives for the caller in ctx.
type DriveStorageFunc func(ctx context.Context) (rootdomain.DriveStorageReading, error)

// SetStorageUnmeasured marks part of the Fort's storage as not counted by this daemon (for
// example the drives and artifacts of other cluster nodes, which are not aggregated here):
// every answer is then incomplete with reason NOT_MEASURED, so this node's counts are never
// taken for the whole.
func (s *Service) SetStorageUnmeasured(v bool) { s.storageUnmeasured.Store(v) }

// SetDriveStorage sets the VM service's drive measurement (nil: no VM service here).
func (s *Service) SetDriveStorage(f DriveStorageFunc) { s.driveStorage = f }

// StorageUsage is the caller's view of what this daemon stores. Nexus is the single
// authoritative owner of its job artifacts, also when Flow links to them, and of its VM
// drives and drive snapshots: each job's kept artifacts are one "artifact" bucket, each
// drive (with its snapshots) one "drive" bucket.
func (s *Service) StorageUsage(ctx context.Context) (domain.StorageUsageView, error) {
	v := s.viewerOf(ctx)
	var snap *domain.DirectorySnapshot
	if !v.trusted && s.projectDir != nil {
		snap = s.directory(ctx)
	}
	inv, jobs, drives := s.storageInventory(ctx)
	if !s.gate(v, snap) {
		// Quarantined, or job:read_all while the directory can't be read: nothing.
		return domain.ComputeStorageUsage(inv, domain.StorageCaller{}), nil
	}
	caller := s.storageCaller(v, snap, jobs, drives)
	out := domain.ComputeStorageUsage(inv, caller)
	if !v.trusted && !v.all && s.projectDir != nil && snap == nil {
		// Project oversight can't be decided without the directory: the visible sum
		// may miss buckets, so it is unknown rather than a partial count.
		out.Incomplete, out.IncompleteReason = true, domain.StorageIncompleteStorageUnavailable
		out.VisibleLiveBytes = nil
	}
	return out, nil
}

func (s *Service) storageInventory(ctx context.Context) (domain.StorageInventory, map[string]*domain.Job, map[string]rootdomain.DriveStorageEntry) {
	owners := map[string]*domain.Job{}
	drives := map[string]rootdomain.DriveStorageEntry{}
	inv := domain.StorageInventory{AsOf: s.now().UTC()}
	unavailable := func() (domain.StorageInventory, map[string]*domain.Job, map[string]rootdomain.DriveStorageEntry) {
		// Nothing could be counted: unknown, never 0.
		inv.Incomplete, inv.Unread, inv.IncompleteReason = true, true, domain.StorageIncompleteStorageUnavailable
		inv.Buckets, inv.Objects = nil, nil
		return inv, map[string]*domain.Job{}, map[string]rootdomain.DriveStorageEntry{}
	}
	for off := 0; ; off += storageListPage {
		jobs, total, err := s.store.ListJobs(ctx, domain.JobFilter{Limit: storageListPage, Offset: off})
		if err != nil {
			return unavailable()
		}
		for _, j := range jobs {
			b := j.Run.Build
			if b == nil || b.ArtifactsRemoved || b.ArtifactBytes <= 0 {
				continue
			}
			owners[j.ID] = j
			inv.Buckets = append(inv.Buckets, domain.StorageBucketRef{Kind: StorageBucketKindArtifact, ID: j.ID})
			// Kept artifacts are live until the retention removes them (it deletes them
			// at once, so nothing waits for removal): no cleanup estimate applies.
			inv.Objects = append(inv.Objects, domain.StorageObject{
				Bytes:   b.ArtifactBytes,
				Buckets: []string{domain.StorageBucketKey(StorageBucketKindArtifact, j.ID)},
			})
		}
		if len(jobs) == 0 || off+len(jobs) >= total {
			break
		}
	}
	var unmeasured, failed, stale bool
	var reclaim int64
	if s.driveStorage != nil {
		r, err := s.driveStorage(ctx)
		switch {
		case err != nil:
			failed = true
		default:
			unmeasured, failed, stale = r.Unmeasured, r.Unavailable, r.Stale
			for _, d := range r.Drives {
				drives[d.ID] = d
				inv.Buckets = append(inv.Buckets, domain.StorageBucketRef{Kind: StorageBucketKindDrive, ID: d.ID, Name: d.Name, Estimates: true})
				inv.Objects = append(inv.Objects, domain.StorageObject{
					Bytes:       d.Bytes,
					Buckets:     []string{domain.StorageBucketKey(StorageBucketKindDrive, d.ID)},
					Reclaimable: d.Reclaimable,
				})
				if d.Reclaimable {
					reclaim += d.Bytes
				}
			}
		}
	}
	if s.storageUnmeasured.Load() {
		unmeasured = true
	}
	switch {
	case failed:
		inv.Incomplete, inv.IncompleteReason = true, domain.StorageIncompleteStorageUnavailable
	case stale:
		// The drive numbers are out of date (and left out): stale wins over the
		// not-measured parts so it is seen even with VMs or cluster peers.
		inv.Incomplete, inv.IncompleteReason = true, domain.StorageIncompleteStale
	case unmeasured:
		inv.Incomplete, inv.IncompleteReason = true, domain.StorageIncompleteNotMeasured
	default:
		// Everything was measured: retention deletes at once, so nothing waits for
		// removal, and the cleanup estimate is the unattached drives.
		inv.PendingGCBytes = i64ptr(0)
		inv.EstimatedReclaimableBytes = i64ptr(reclaim)
	}
	return inv, owners, drives
}

// storageCaller decides the caller's storage permissions from its grants alone, before any
// reference is looked at, for a viewer that passed the gate with directory reading snap:
// Fort-wide totals and the effect of references from hidden buckets need node:admin (or a
// trusted caller); an artifact bucket is readable when the caller may read its job (an
// isolated job by node:admin only), a drive bucket when the drive read rules cover it.
func (s *Service) storageCaller(v jobViewer, snap *domain.DirectorySnapshot, jobs map[string]*domain.Job, drives map[string]rootdomain.DriveStorageEntry) domain.StorageCaller {
	admin := v.trusted
	if !admin && s.authPolicy != nil {
		admin = s.authPolicy().GrantsAnyCapability(v.principal, capNodeAdmin)
	}
	scope := s.readScopeWith(v, snap)
	mayRead := func(b domain.StorageBucketRef) bool {
		switch b.Kind {
		case StorageBucketKindDrive:
			d, ok := drives[b.ID]
			return ok && (v.trusted || d.Readable)
		case StorageBucketKindArtifact:
		default:
			return false
		}
		j, ok := jobs[b.ID]
		if !ok {
			return false
		}
		if strings.HasPrefix(j.ID, "iso-") && !admin {
			return false
		}
		if scope == nil {
			return true
		}
		if scope.SubmittedBy != "" && j.SubmittedBy == scope.SubmittedBy {
			return true
		}
		return j.HiveProjectID != "" && slices.Contains(scope.HiveProjectIDs, j.HiveProjectID)
	}
	return domain.StorageCaller{
		ReadTotals:          admin,
		SeeReferenceEffects: admin,
		MayRead:             mayRead,
		// Cleaning up is a node:admin operation (retention, deleting another owner's drive).
		MayClean: func(domain.StorageBucketRef) bool { return admin },
	}
}

func i64ptr(v int64) *int64 { return &v }
