// SPDX-License-Identifier: Apache-2.0
package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/consensus"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

type fakeLocalKeys struct {
	recs map[string]domain.APIKeyRecord // by hash
	err  error
}

func (f *fakeLocalKeys) CreateAPIKey(context.Context, domain.APIKeyRecord) error { return nil }
func (f *fakeLocalKeys) GetAPIKeyByHash(_ context.Context, h string) (domain.APIKeyRecord, error) {
	if f.err != nil {
		return domain.APIKeyRecord{}, f.err
	}
	r, ok := f.recs[h]
	if !ok {
		return domain.APIKeyRecord{}, domain.ErrNotFound
	}
	return r, nil
}
func (f *fakeLocalKeys) ListAPIKeys(context.Context) ([]domain.APIKey, error)  { return nil, nil }
func (f *fakeLocalKeys) RevokeAPIKey(context.Context, string, time.Time) error { return nil }

type fakeClusterKeys struct {
	recs       map[string]consensus.ClusterAPIKeyRecord // by hash
	tombstones map[string]bool
	err        error
	revErr     error
}

func (f *fakeClusterKeys) GetAPIKeyByHash(h string) (consensus.ClusterAPIKeyRecord, bool, error) {
	if f.err != nil {
		return consensus.ClusterAPIKeyRecord{}, false, f.err
	}
	r, ok := f.recs[h]
	return r, ok, nil
}
func (f *fakeClusterKeys) APIKeyRevocation(id string) (consensus.ClusterAPIKeyRevocation, bool, error) {
	if f.revErr != nil {
		return consensus.ClusterAPIKeyRevocation{}, false, f.revErr
	}
	return consensus.ClusterAPIKeyRevocation{ID: id}, f.tombstones[id], nil
}

func TestValidateAPIKeyToken_FailsClosed(t *testing.T) {
	t.Parallel()
	const token = "nxk_testtoken"
	hash := auth.HashAPIKey(token)
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	future, past := now.Add(time.Hour), now.Add(-time.Hour)
	localRec := func(exp time.Time, revoked bool) *fakeLocalKeys {
		r := domain.APIKeyRecord{APIKey: domain.APIKey{ID: "key-1", Identity: "agent", ExpiresAt: exp}, TokenHash: hash}
		if revoked {
			r.RevokedAt = &past
		}
		return &fakeLocalKeys{recs: map[string]domain.APIKeyRecord{hash: r}}
	}
	clusterRec := func(exp, revokedAt string) *fakeClusterKeys {
		return &fakeClusterKeys{recs: map[string]consensus.ClusterAPIKeyRecord{hash: {
			ID: "key-1", Identity: "agent", TokenHash: hash, ExpiresAt: exp, RevokedAt: revokedAt,
		}}, tombstones: map[string]bool{}}
	}
	yes := func() bool { return true }
	no := func() bool { return false }
	emptyCluster := &fakeClusterKeys{tombstones: map[string]bool{}}

	cases := []struct {
		name    string
		local   domain.APIKeyStore
		cluster ClusterKeyState
		ready   func() bool
		ok      bool
	}{
		{"standalone local valid", localRec(future, false), nil, nil, true},
		{"standalone local revoked", localRec(future, true), nil, nil, false},
		{"standalone local expired", localRec(past, false), nil, nil, false},
		{"local key with raft caught up", localRec(future, false), emptyCluster, yes, true},
		{"local key while raft not caught up", localRec(future, false), emptyCluster, no, false},
		{"raft enabled without readiness", localRec(future, false), emptyCluster, nil, false},
		{"local key tombstoned in raft", localRec(future, false), &fakeClusterKeys{tombstones: map[string]bool{"key-1": true}}, yes, false},
		{"tombstone lookup error", localRec(future, false), &fakeClusterKeys{tombstones: map[string]bool{}, revErr: errors.New("boom")}, yes, false},
		{"raft lookup error does not fall back to local", localRec(future, false), &fakeClusterKeys{err: errors.New("boom")}, yes, false},
		{"local store error", &fakeLocalKeys{err: errors.New("disk")}, clusterRec(future.Format(time.RFC3339Nano), ""), yes, false},
		{"raft key valid", &fakeLocalKeys{}, clusterRec(future.Format(time.RFC3339Nano), ""), yes, true},
		{"raft key revoked", &fakeLocalKeys{}, clusterRec(future.Format(time.RFC3339Nano), past.Format(time.RFC3339Nano)), yes, false},
		{"raft key malformed expiry", &fakeLocalKeys{}, clusterRec("not-a-time", ""), yes, false},
		{"in both, revoked in local only", localRec(future, true), clusterRec(future.Format(time.RFC3339Nano), ""), yes, false},
		{"in both, expired in local only", localRec(past, false), clusterRec(future.Format(time.RFC3339Nano), ""), yes, false},
		{"in both, revoked in raft only", localRec(future, false), clusterRec(future.Format(time.RFC3339Nano), past.Format(time.RFC3339Nano)), yes, false},
		{"in both, expired in raft only", localRec(future, false), clusterRec(past.Format(time.RFC3339Nano), ""), yes, false},
		{"unknown key", &fakeLocalKeys{}, emptyCluster, yes, false},
	}
	for _, tc := range cases {
		p, err := ValidateAPIKeyToken(context.Background(), tc.local, tc.cluster, tc.ready, now, token)
		if tc.ok && (err != nil || p.Subject != "agent") {
			t.Errorf("%s: got (%+v, %v), want agent", tc.name, p, err)
		}
		if !tc.ok && !errors.Is(err, auth.ErrInvalidAPIKey) {
			t.Errorf("%s: got (%+v, %v), want ErrInvalidAPIKey", tc.name, p, err)
		}
	}
}
