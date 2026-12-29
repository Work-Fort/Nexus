package service

import (
	"context"
	"slices"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// StorageBucketKindArtifact is the bucket kind of one job's kept artifacts.
const StorageBucketKindArtifact = "artifact"

// storageListPage is how many jobs one store read takes while counting.
const storageListPage = 500

// SetStorageUnmeasured marks part of what this daemon stores as not counted by
// GET /v1/storage/usage (for example VM drives while they have no accounting
// here): every answer is then incomplete with reason NOT_MEASURED, so the
// artifact counts are never taken for the whole.
func (s *Service) SetStorageUnmeasured(v bool) { s.storageUnmeasured.Store(v) }

// StorageUsage is the caller's view of what this daemon stores. Nexus is the
// single authoritative owner of its job artifacts, also when Flow links to
// them: each job's kept artifacts are one object in one "artifact" bucket.
func (s *Service) StorageUsage(ctx context.Context) (domain.StorageUsageView, error) {
	inv, jobs := s.storageInventory(ctx)
	caller, err := s.storageCaller(ctx, jobs)
	if err != nil {
		return domain.StorageUsageView{}, err
	}
	return domain.ComputeStorageUsage(inv, caller), nil
}

func (s *Service) storageInventory(ctx context.Context) (domain.StorageInventory, map[string]*domain.Job) {
	owners := map[string]*domain.Job{}
	inv := domain.StorageInventory{AsOf: s.now().UTC(), PendingGCBytes: i64ptr(0)}
	for off := 0; ; off += storageListPage {
		jobs, total, err := s.store.ListJobs(ctx, domain.JobFilter{Limit: storageListPage, Offset: off})
		if err != nil {
			// The store couldn't be read: unknown, never 0.
			inv.Incomplete, inv.Unread, inv.IncompleteReason = true, true, domain.StorageIncompleteStorageUnavailable
			inv.Buckets, inv.Objects = nil, nil
			return inv, map[string]*domain.Job{}
		}
		for _, j := range jobs {
			b := j.Run.Build
			if b == nil || b.ArtifactsRemoved || b.ArtifactBytes <= 0 {
				continue
			}
			owners[j.ID] = j
			inv.Buckets = append(inv.Buckets, domain.StorageBucketRef{Kind: StorageBucketKindArtifact, ID: j.ID})
			inv.Objects = append(inv.Objects, domain.StorageObject{
				Bytes:   b.ArtifactBytes,
				Buckets: []string{domain.StorageBucketKey(StorageBucketKindArtifact, j.ID)},
			})
		}
		if len(jobs) == 0 || off+len(jobs) >= total {
			break
		}
	}
	if s.storageUnmeasured.Load() {
		inv.Incomplete, inv.IncompleteReason = true, domain.StorageIncompleteNotMeasured
	}
	return inv, owners
}

// storageCaller decides the caller's storage permissions from its grants alone,
// before any reference is looked at: Fort-wide totals and the effect of
// references from hidden buckets need node:admin (or a trusted caller), and a
// bucket is readable when the caller may read its job.
func (s *Service) storageCaller(ctx context.Context, jobs map[string]*domain.Job) (domain.StorageCaller, error) {
	v := s.viewerOf(ctx)
	admin := v.trusted
	if !admin && s.authPolicy != nil {
		admin = s.authPolicy().GrantsAnyCapability(v.principal, capNodeAdmin)
	}
	scope, err := s.readScope(ctx, v)
	if err != nil {
		return domain.StorageCaller{}, err
	}
	mayRead := func(b domain.StorageBucketRef) bool {
		if b.Kind != StorageBucketKindArtifact {
			return false
		}
		if scope == nil {
			return true
		}
		j, ok := jobs[b.ID]
		if !ok {
			return false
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
		// Cleaning up a job's artifacts is a node:admin operation (retention).
		MayClean: func(domain.StorageBucketRef) bool { return admin },
	}, nil
}

func i64ptr(v int64) *int64 { return &v }
