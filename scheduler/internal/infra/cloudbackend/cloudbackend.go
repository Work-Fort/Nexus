// SPDX-License-Identifier: Apache-2.0

// Package cloudbackend builds the provider backend (runtime and staging store) of each
// cloud pool this node brokers, from the node's cloud accounts (YAML bootstrap) and the
// pool definitions (cloud_pools). A pool that cannot be built here stays unbrokered,
// and Reason says why.
package cloudbackend

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/Work-Fort/Nexus/internal/infra/cloud/awsbatch"
	"github.com/Work-Fort/Nexus/internal/infra/cloud/credentials"
	"github.com/Work-Fort/Nexus/internal/infra/cloud/s3stage"
	"github.com/Work-Fort/Nexus/scheduler/internal/config"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/steprun"
)

// ProviderAWSBatch is the only pool provider with an adapter.
const ProviderAWSBatch = "aws-batch"

// maxClusterID bounds the cluster ID: task names carry only its first 8 characters
// (steprun.CloudTaskName, design 7.6), so a longer ID would not match NamePrefix.
// "nexus-" + 8 + "-" + a job ID stays well inside the provider's 128-character limit.
const maxClusterID = 8

// ClusterID derives a stable cluster ID from the config: cluster.consensus.node_id when
// set, else machine.name. The result is [a-z0-9-], at most 8 characters; a longer name
// keeps its first 4 characters plus 4 hex digits of a hash of the full name, so it
// stays stable across restarts and distinct between nodes.
func ClusterID(cfg *config.Config) string {
	src := ""
	if cfg.Cluster != nil && cfg.Cluster.Consensus != nil {
		src = strings.TrimSpace(cfg.Cluster.Consensus.NodeID)
	}
	if src == "" {
		src = strings.TrimSpace(cfg.Machine.Name)
	}
	return SanitizeClusterID(src)
}

// SanitizeClusterID maps s to [a-z0-9-], at most 8 characters ("nexus" when empty).
func SanitizeClusterID(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	for strings.Contains(out, "--") {
		out = strings.ReplaceAll(out, "--", "-")
	}
	if out == "" {
		return "nexus"
	}
	if len(out) > maxClusterID {
		sum := sha256.Sum256([]byte(s))
		out = strings.TrimRight(out[:4], "-") + hex.EncodeToString(sum[:])[:4]
	}
	return out
}

// Factory builds pool backends. Its Backend method is a steprun.CloudBackendFactory.
type Factory struct {
	Accounts  map[string]*config.CloudAccountConfig
	ClusterID string
	Log       *slog.Logger // nil: no logging
	// Check validates the credentials file (credentials.Check by default).
	Check func(path, profile string, uid int) (*credentials.Profile, error)

	mu      sync.Mutex
	reasons map[string]string // pool → why it is not brokered ("" when built)
}

// New returns a Factory for cfg's accounts and cluster ID.
func New(cfg *config.Config, log *slog.Logger) *Factory {
	return &Factory{Accounts: cfg.Cloud.Accounts, ClusterID: ClusterID(cfg), Log: log}
}

// Backend builds the backend of pool name. On failure it logs the reason once per pool
// and reports false, so the pool stays unbrokered.
func (f *Factory) Backend(name string, pool *domain.CloudPool) (steprun.CloudBackend, bool) {
	b, err := f.build(name, pool)
	reason := ""
	if err != nil {
		reason = err.Error()
	}
	f.mu.Lock()
	if f.reasons == nil {
		f.reasons = map[string]string{}
	}
	prev, seen := f.reasons[name]
	f.reasons[name] = reason
	f.mu.Unlock()
	if err != nil {
		if f.Log != nil && (!seen || prev != reason) {
			f.Log.Warn("cloud pool not brokered", "pool", name, "reason", reason)
		}
		return steprun.CloudBackend{}, false
	}
	return b, true
}

// Reason returns why pool name is not brokered, "" if it was built, and false if
// Backend has not been asked for it.
func (f *Factory) Reason(name string) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.reasons[name]
	return r, ok
}

// Brokered reports whether pool name gets a runner here, and the reason when not. It
// builds the backend (no provider call is made).
func (f *Factory) Brokered(name string, pool *domain.CloudPool) (bool, string) {
	_, ok := f.Backend(name, pool)
	if ok {
		return true, ""
	}
	r, _ := f.Reason(name)
	return false, r
}

func (f *Factory) build(name string, pool *domain.CloudPool) (steprun.CloudBackend, error) {
	if pool == nil {
		return steprun.CloudBackend{}, fmt.Errorf("empty pool definition")
	}
	if pool.Provider != ProviderAWSBatch {
		return steprun.CloudBackend{}, fmt.Errorf("provider %q has no adapter", pool.Provider)
	}
	acct := f.Accounts[pool.Account]
	if acct == nil {
		return steprun.CloudBackend{}, fmt.Errorf("account %s is not configured on this node", pool.Account)
	}
	if acct.Provider != "aws" {
		return steprun.CloudBackend{}, fmt.Errorf("account %s: provider %q does not serve %s", pool.Account, acct.Provider, pool.Provider)
	}
	if pool.AWSBatch == nil {
		return steprun.CloudBackend{}, fmt.Errorf("aws_batch section missing")
	}
	if pool.Staging.Kind != s3stage.Kind {
		return steprun.CloudBackend{}, fmt.Errorf("staging kind %q has no driver", pool.Staging.Kind)
	}
	if f.ClusterID == "" {
		return steprun.CloudBackend{}, fmt.Errorf("no cluster id")
	}
	check := f.Check
	if check == nil {
		check = credentials.Check
	}
	prof, err := check(acct.CredentialsFile, acct.Profile, os.Getuid())
	if err != nil {
		// config check output never shows the credentials path
		msg := strings.ReplaceAll(err.Error(), acct.CredentialsFile, "credentials_file")
		return steprun.CloudBackend{}, fmt.Errorf("account %s: credentials: %s", pool.Account, msg)
	}
	awsCfg, err := awsbatch.HelperConfig(prof, acct.Region)
	if err != nil {
		return steprun.CloudBackend{}, fmt.Errorf("account %s: %w", pool.Account, err)
	}
	ab := pool.AWSBatch
	rt, err := awsbatch.NewFromConfig(awsCfg, awsbatch.Options{
		Pool:             name,
		ClusterID:        f.ClusterID,
		NamePrefix:       steprun.CloudTaskName(f.ClusterID, ""),
		JobQueue:         ab.JobQueue,
		Platform:         ab.Platform,
		ExecutionRoleARN: ab.ExecutionRoleARN,
		JobRoleARN:       ab.JobRoleARN,
		LogGroup:         ab.LogGroup,
		AssignPublicIP:   ab.AssignPublicIP,
		Tags:             ab.Tags,
		PollInterval:     time.Duration(pool.PollSeconds) * time.Second,
	})
	if err != nil {
		return steprun.CloudBackend{}, err
	}
	store, err := newS3Store(awsCfg, pool.Staging.Bucket)
	if err != nil {
		return steprun.CloudBackend{}, err
	}
	return steprun.CloudBackend{Runtime: rt, Store: store}, nil
}

// newS3Store builds the staging store of a pool. Its prefix stays empty: the remote
// runner puts the pool's staging prefix and the cluster ID in front of every key
// (RemoteRunner.JobPrefix), and signs each URL with its own TTL.
func newS3Store(cfg aws.Config, bucket string) (*s3stage.Store, error) {
	c := s3.NewFromConfig(cfg)
	return s3stage.New(s3stage.Options{
		Bucket:  bucket,
		Client:  c,
		Presign: s3.NewPresignClient(c),
		Creds:   cfg.Credentials,
		Region:  cfg.Region,
	})
}
