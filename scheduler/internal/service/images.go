// SPDX-License-Identifier: Apache-2.0
package service

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

const imageTaskTimeout = 30 * time.Minute

func (s *Service) requireImages() (domain.ImageManager, error) {
	if s.imgMgr == nil {
		return nil, fmt.Errorf("container image manager is not enabled on this host: %w", rootdomain.ErrValidation)
	}
	return s.imgMgr, nil
}

// ListImages lists container images present in the host runtime image store.
func (s *Service) ListImages(ctx context.Context) ([]domain.ImageInfo, error) {
	mgr, err := s.requireImages()
	if err != nil {
		return nil, err
	}
	return mgr.ListImages(ctx)
}

// PullImage pulls a container image synchronously through the host runtime.
func (s *Service) PullImage(ctx context.Context, ref string) (domain.ImagePullResult, error) {
	mgr, err := s.requireImages()
	if err != nil {
		return domain.ImagePullResult{}, err
	}
	if err := domain.ValidateImageRef(ref); err != nil {
		return domain.ImagePullResult{}, err
	}
	if err := s.mayLoadImage(ctx, ref); err != nil {
		return domain.ImagePullResult{}, err
	}
	return mgr.PullImage(ctx, ref)
}

// StartPullImage validates ref and launches a background image pull task.
func (s *Service) StartPullImage(ctx context.Context, ref string) (*domain.ImageTask, error) {
	mgr, err := s.requireImages()
	if err != nil {
		return nil, err
	}
	if err := domain.ValidateImageRef(ref); err != nil {
		return nil, err
	}
	if err := s.mayLoadImage(ctx, ref); err != nil {
		return nil, err
	}
	return s.startImageTask("pull", ref, "", "", func(ctx context.Context) (domain.ImagePullResult, error) {
		return mgr.PullImage(ctx, ref)
	}), nil
}

// ExportImage streams an oci-archive tarball of ref from the local image store.
func (s *Service) ExportImage(ctx context.Context, ref string, w io.Writer) error {
	mgr, err := s.requireImages()
	if err != nil {
		return err
	}
	if err := domain.ValidateImageRef(ref); err != nil {
		return err
	}
	return mgr.ExportImage(ctx, ref, w)
}

// ImportImage loads an OCI/Docker archive stream into the local image store.
func (s *Service) ImportImage(ctx context.Context, r io.Reader) (domain.ImagePullResult, error) {
	mgr, err := s.requireImages()
	if err != nil {
		return domain.ImagePullResult{}, err
	}
	if a := s.imageAccess(ctx); !a.All() {
		// A limited caller's archive is spooled and its image names checked
		// before anything is loaded.
		f, err := spoolScopedImport(a, r)
		if err != nil {
			return domain.ImagePullResult{}, err
		}
		defer func() {
			_ = f.Close()
			_ = os.Remove(f.Name())
		}()
		r = f
	}
	return mgr.ImportImage(ctx, r)
}

func (s *Service) activeClusterLinks(ctx context.Context) []domain.ClusterPair {
	if s.store != nil {
		if raw, ok, err := s.store.GetConfigSection(ctx, domain.ConfigSectionClusterLinks); err == nil && ok {
			var pairs []domain.ClusterPair
			if json.Unmarshal(raw, &pairs) == nil {
				return pairs
			}
		}
	}
	if s.policy() != nil && s.policy().Cluster != nil {
		return s.policy().Cluster.Links
	}
	return nil
}

// ResolvePeerImageURL returns the HTTP base URL to stream an image from peerName,
// rewriting the host IP over a matching healthy cluster.links link when available.
func (s *Service) ResolvePeerImageURL(ctx context.Context, peerName, linkName string) (string, error) {
	peerName = strings.TrimSpace(peerName)
	if peerName == "" {
		return "", fmt.Errorf("peer name is required: %w", rootdomain.ErrValidation)
	}
	base, ok := s.peerURLs[peerName]
	if !ok {
		return "", fmt.Errorf("unknown peer %q: %w", peerName, domain.ErrNotFound)
	}
	u, err := url.Parse(base)
	if err != nil {
		return "", fmt.Errorf("invalid peer URL for %s: %w", peerName, err)
	}
	pairs := s.EffectiveLinks(s.activeClusterLinks(ctx))
	self := s.cfg.MachineName
	if self == "" || len(pairs) == 0 {
		if linkName != "" {
			return "", fmt.Errorf("cluster link %q to peer %s not configured: %w", linkName, peerName, rootdomain.ErrValidation)
		}
		return base, nil
	}

	var pairMatched bool
	for _, pair := range pairs {
		peerIdx := -1
		switch {
		case pair.Machines[0] == self && pair.Machines[1] == peerName:
			peerIdx = 1
		case pair.Machines[1] == self && pair.Machines[0] == peerName:
			peerIdx = 0
		default:
			continue
		}
		pairMatched = true
		for _, link := range pair.Links {
			if linkName != "" && link.Name != linkName {
				continue
			}
			if link.IsDown() {
				if linkName != "" {
					return "", fmt.Errorf("cluster link %q to peer %s is down: %w", linkName, peerName, rootdomain.ErrValidation)
				}
				continue
			}
			addr := strings.TrimSpace(link.Addresses[peerIdx])
			if addr == "" {
				continue
			}
			port := u.Port()
			if port != "" {
				u.Host = net.JoinHostPort(addr, port)
			} else {
				u.Host = addr
			}
			return strings.TrimRight(u.String(), "/"), nil
		}
	}
	if linkName != "" {
		return "", fmt.Errorf("cluster link %q between %s and %s not found: %w", linkName, self, peerName, rootdomain.ErrValidation)
	}
	_ = pairMatched
	return base, nil
}

// SyncImageFromPeer streams ref from peerName (over cluster.links when configured)
// directly into the local Podman image store without intermediate disk files.
func (s *Service) SyncImageFromPeer(ctx context.Context, peerName, ref, linkName string) (domain.ImagePullResult, error) {
	mgr, err := s.requireImages()
	if err != nil {
		return domain.ImagePullResult{}, err
	}
	if err := domain.ValidateImageRef(ref); err != nil {
		return domain.ImagePullResult{}, err
	}
	if err := s.mayLoadImage(ctx, ref); err != nil {
		return domain.ImagePullResult{}, err
	}
	peerBase, err := s.ResolvePeerImageURL(ctx, peerName, linkName)
	if err != nil {
		return domain.ImagePullResult{}, err
	}
	exportURL := peerBase + "/v1/images/export?ref=" + url.QueryEscape(ref)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, exportURL, nil)
	if err != nil {
		return domain.ImagePullResult{}, fmt.Errorf("build peer export request: %w", err)
	}
	resp, err := s.peerHTTP.Do(req)
	if err != nil {
		return domain.ImagePullResult{}, fmt.Errorf("stream image from peer %s: %w", peerName, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound {
		return domain.ImagePullResult{}, fmt.Errorf("image %q not found on peer %s: %w", ref, peerName, domain.ErrNotFound)
	}
	if resp.StatusCode != http.StatusOK {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return domain.ImagePullResult{}, fmt.Errorf("peer %s image export returned HTTP %d: %s", peerName, resp.StatusCode, strings.TrimSpace(string(errBody)))
	}
	res, err := mgr.ImportImage(ctx, resp.Body)
	if err != nil {
		return domain.ImagePullResult{}, fmt.Errorf("import streamed image from peer %s: %w", peerName, err)
	}
	if res.Ref == "" {
		res.Ref = ref
	}
	res.Source = "peer:" + peerName
	return res, nil
}

// StartSyncImageFromPeer validates inputs and runs SyncImageFromPeer in the background.
func (s *Service) StartSyncImageFromPeer(ctx context.Context, peerName, ref, linkName string) (*domain.ImageTask, error) {
	if _, err := s.requireImages(); err != nil {
		return nil, err
	}
	if err := domain.ValidateImageRef(ref); err != nil {
		return nil, err
	}
	if err := s.mayLoadImage(ctx, ref); err != nil {
		return nil, err
	}
	if _, err := s.ResolvePeerImageURL(context.Background(), peerName, linkName); err != nil {
		return nil, err
	}
	return s.startImageTask("sync", ref, peerName, linkName, func(ctx context.Context) (domain.ImagePullResult, error) {
		return s.SyncImageFromPeer(ctx, peerName, ref, linkName)
	}), nil
}

func (s *Service) startImageTask(op, ref, peer, link string, fn func(context.Context) (domain.ImagePullResult, error)) *domain.ImageTask {
	seq := s.imgSeq.Add(1)
	id := fmt.Sprintf("img_%s_%d", op, seq)
	task := &domain.ImageTask{
		ID:        id,
		Op:        op,
		Ref:       ref,
		Peer:      peer,
		Link:      link,
		Status:    "running",
		StartedAt: time.Now().UTC(),
	}
	s.imgTaskMu.Lock()
	s.imgTasks[id] = task
	cp := cloneImageTask(task)
	s.imgTaskMu.Unlock()

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), imageTaskTimeout)
		defer cancel()
		res, err := fn(ctx)
		finished := time.Now().UTC()
		s.imgTaskMu.Lock()
		defer s.imgTaskMu.Unlock()
		t := s.imgTasks[id]
		t.FinishedAt = &finished
		if err != nil {
			t.Status = "failed"
			t.Error = err.Error()
			return
		}
		t.Status = "done"
		rCopy := res
		t.Result = &rCopy
	}()

	return cp
}

func cloneImageTask(t *domain.ImageTask) *domain.ImageTask {
	cp := *t
	if t.Result != nil {
		r := *t.Result
		cp.Result = &r
	}
	if t.FinishedAt != nil {
		ft := *t.FinishedAt
		cp.FinishedAt = &ft
	}
	return &cp
}

// ListImageTasks returns all tracked asynchronous image pull/sync tasks.
func (s *Service) ListImageTasks() []*domain.ImageTask {
	s.imgTaskMu.Lock()
	defer s.imgTaskMu.Unlock()
	out := make([]*domain.ImageTask, 0, len(s.imgTasks))
	for _, t := range s.imgTasks {
		out = append(out, cloneImageTask(t))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// GetImageTask looks up a single asynchronous image pull/sync task by id.
func (s *Service) GetImageTask(id string) (*domain.ImageTask, bool) {
	s.imgTaskMu.Lock()
	defer s.imgTaskMu.Unlock()
	t, ok := s.imgTasks[id]
	if !ok {
		return nil, false
	}
	return cloneImageTask(t), true
}
