// SPDX-License-Identifier: Apache-2.0
package service

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/bundles"
)

// BundleSyncResult summarizes pushing a bundle archive to one peer daemon.
type BundleSyncResult struct {
	Peer   string              `json:"peer"`
	URL    string              `json:"url,omitempty"`
	OK     bool                `json:"ok"`
	Bundle *bundles.BundleInfo `json:"bundle,omitempty"`
	Error  string              `json:"error,omitempty"`
}

func (s *Service) requireBundleStore() (*bundles.Store, error) {
	if s.nodeCtrl == nil || s.nodeCtrl.bundles == nil {
		return nil, fmt.Errorf("bundle store is not configured: %w", rootdomain.ErrValidation)
	}
	return s.nodeCtrl.bundles, nil
}

// ListBundles lists all locally staged tool/input bundles.
func (s *Service) ListBundles() ([]bundles.BundleInfo, error) {
	st, err := s.requireBundleStore()
	if err != nil {
		return nil, err
	}
	return st.List()
}

// GetBundle returns metadata for bundle name.
func (s *Service) GetBundle(name string) (*bundles.BundleInfo, error) {
	st, err := s.requireBundleStore()
	if err != nil {
		return nil, err
	}
	return st.Get(name)
}

// PutBundleFile writes one file into bundle name.
func (s *Service) PutBundleFile(ctx context.Context, name, relPath string, mode os.FileMode, r io.Reader) (*bundles.BundleInfo, error) {
	if err := s.requireAllJobs(ctx, "change bundles"); err != nil {
		return nil, err
	}
	st, err := s.requireBundleStore()
	if err != nil {
		return nil, err
	}
	return st.PutFile(name, relPath, mode, r)
}

// PutBundleArchive extracts a .tar.gz / .tar archive into bundle name.
func (s *Service) PutBundleArchive(ctx context.Context, name string, r io.Reader) (*bundles.BundleInfo, error) {
	if err := s.requireAllJobs(ctx, "change bundles"); err != nil {
		return nil, err
	}
	st, err := s.requireBundleStore()
	if err != nil {
		return nil, err
	}
	return st.PutArchive(name, r)
}

// DeleteBundle removes bundle name from disk.
func (s *Service) DeleteBundle(ctx context.Context, name string) error {
	if err := s.requireAllJobs(ctx, "delete bundles"); err != nil {
		return err
	}
	st, err := s.requireBundleStore()
	if err != nil {
		return err
	}
	return st.Delete(name)
}

// SyncBundle exports bundle name once and uploads it to the named cluster peers (or all
// configured peers when peers is empty) using the failover EndpointPool.
func (s *Service) SyncBundle(ctx context.Context, name string, peers []string) ([]BundleSyncResult, error) {
	if err := s.requireAllJobs(ctx, "sync bundles"); err != nil {
		return nil, err
	}
	st, err := s.requireBundleStore()
	if err != nil {
		return nil, err
	}
	var archive bytes.Buffer
	if err := st.ExportArchive(name, &archive); err != nil {
		return nil, err
	}
	payload := archive.Bytes()

	s.nodeCtrl.mu.RLock()
	pool := s.nodeCtrl.peerPool
	knownNames := append([]string(nil), s.nodeCtrl.peerNames...)
	selfName := s.nodeCtrl.nodeName
	raftNode := s.nodeCtrl.raft
	s.nodeCtrl.mu.RUnlock()
	var removed map[string]bool
	if raftNode != nil {
		removed = raftNode.RemovedNodes()
	}

	targets := peers
	if len(targets) == 0 {
		for _, p := range knownNames {
			if p != "" && p != selfName && !removed[p] {
				targets = append(targets, p)
			}
		}
		slices.Sort(targets)
	}
	if len(targets) == 0 {
		return []BundleSyncResult{}, nil
	}
	if pool == nil {
		return nil, fmt.Errorf("peer endpoint pool not configured: %w", rootdomain.ErrValidation)
	}

	hc := &http.Client{Timeout: 2 * time.Minute}
	results := make([]BundleSyncResult, 0, len(targets))
	path := "/v1/bundles/" + name + "?extract=true"
	for _, peer := range targets {
		resp, chosen, err := pool.Do(ctx, hc, peer, http.MethodPut, path, payload, "application/gzip")
		if err != nil {
			results = append(results, BundleSyncResult{Peer: peer, Error: err.Error()})
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			results = append(results, BundleSyncResult{
				Peer:  peer,
				URL:   chosen,
				Error: fmt.Sprintf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body))),
			})
			continue
		}
		var bInfo bundles.BundleInfo
		if err := json.Unmarshal(body, &bInfo); err == nil {
			results = append(results, BundleSyncResult{Peer: peer, URL: chosen, OK: true, Bundle: &bInfo})
		} else {
			results = append(results, BundleSyncResult{Peer: peer, URL: chosen, OK: true})
		}
	}
	return results, nil
}
