// SPDX-License-Identifier: Apache-2.0
package storage

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/pkg/btrfs"
)

// LiveBtrfsStreamRunner implements BtrfsStreamRunner by creating read-only btrfs snapshots
// and streaming `btrfs send [-p parent]` streams over HTTP to peer `/v1/storage/receive`.
type LiveBtrfsStreamRunner struct {
	BtrfsHelper string
	HTTPClient  *http.Client

	SnapshotFn func(ctx context.Context, subvolPath, snapPath string) error
	SendFn     func(ctx context.Context, snapPath, parentPath string, w io.Writer) error
	DeleteFn   func(ctx context.Context, snapPath string) error
}

var _ BtrfsStreamRunner = (*LiveBtrfsStreamRunner)(nil)

// CreateROSnapshot creates a read-only btrfs snapshot at snapPath.
func (r *LiveBtrfsStreamRunner) CreateROSnapshot(ctx context.Context, subvolPath, snapPath string) error {
	if r.SnapshotFn != nil {
		return r.SnapshotFn(ctx, subvolPath, snapPath)
	}
	return btrfs.CreateSnapshot(subvolPath, snapPath, true)
}

// DeleteSnapshot deletes the btrfs snapshot at snapPath.
func (r *LiveBtrfsStreamRunner) DeleteSnapshot(ctx context.Context, snapPath string) error {
	if r.DeleteFn != nil {
		return r.DeleteFn(ctx, snapPath)
	}
	return removeSubvolumeWith(ctx, r.BtrfsHelper, snapPath)
}

type byteCountWriter struct {
	w io.Writer
	n atomic.Int64
}

func (c *byteCountWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n.Add(int64(n))
	return n, err
}

// SendReceive streams a full or incremental (`-p parentSnapPath`) btrfs send stream over
// HTTP POST to `<target.Address>/v1/storage/receive?dest=<DestRoot>` and returns bytes sent.
func (r *LiveBtrfsStreamRunner) SendReceive(ctx context.Context, snapPath, parentSnapPath string, target domain.ReplicationTarget) (int64, error) {
	base := strings.TrimSpace(target.Address)
	if base == "" {
		return 0, fmt.Errorf("replication target %s address is empty", target.NodeName)
	}
	if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
		base = "http://" + base
	}
	endpoint := strings.TrimRight(base, "/") + "/v1/storage/receive?dest=" + url.QueryEscape(target.DestRoot)

	pr, pw := io.Pipe()
	cw := &byteCountWriter{w: pw}
	sendErr := make(chan error, 1)
	go func() {
		err := r.sendStream(ctx, snapPath, parentSnapPath, cw)
		_ = pw.CloseWithError(err)
		sendErr <- err
	}()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, pr)
	if err != nil {
		_ = pr.CloseWithError(err)
		<-sendErr
		return 0, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")

	hc := r.HTTPClient
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	_ = pr.Close()
	sErr := <-sendErr
	if err != nil {
		return cw.n.Load(), fmt.Errorf("post btrfs stream to %s: %w", endpoint, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if sErr != nil {
		return cw.n.Load(), sErr
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return cw.n.Load(), fmt.Errorf("receive on %s returned %d: %s", endpoint, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return cw.n.Load(), nil
}

func (r *LiveBtrfsStreamRunner) sendStream(ctx context.Context, snapPath, parentPath string, w io.Writer) error {
	if r.SendFn != nil {
		return r.SendFn(ctx, snapPath, parentPath, w)
	}
	if strings.TrimSpace(r.BtrfsHelper) != "" {
		cmd := exec.CommandContext(ctx, r.BtrfsHelper, btrfs.SendArgs(snapPath, parentPath)...)
		cmd.Stdout = w
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("nexus-btrfs send %s: %w: %s", snapPath, err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	return btrfs.SendContext(ctx, snapPath, parentPath, w)
}

func pathWithinAllowedRoots(dest string, roots []string) bool {
	if !filepath.IsAbs(dest) {
		return false
	}
	cleanDest := filepath.Clean(dest)
	for _, root := range roots {
		if root == "" {
			continue
		}
		cleanRoot := filepath.Clean(root)
		rel, err := filepath.Rel(cleanRoot, cleanDest)
		if err != nil {
			continue
		}
		if rel == "." || (!strings.HasPrefix(rel, ".."+string(filepath.Separator)) && rel != "..") {
			return true
		}
	}
	return false
}

// ReceiveHandler exposes `POST /v1/storage/receive?dest=...` validating that dest lies under
// allowedRoots before piping the request body into recvFn (defaulting to btrfs.ReceiveContext).
func ReceiveHandler(allowedRoots []string, recvFn func(ctx context.Context, destDir string, r io.Reader) error) http.Handler {
	if recvFn == nil {
		recvFn = btrfs.ReceiveContext
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		dest := strings.TrimSpace(r.URL.Query().Get("dest"))
		if dest == "" {
			http.Error(w, "dest query parameter is required", http.StatusBadRequest)
			return
		}
		cleanDest := filepath.Clean(dest)
		if !pathWithinAllowedRoots(cleanDest, allowedRoots) {
			http.Error(w, "dest outside allowed replication roots", http.StatusForbidden)
			return
		}
		if err := os.MkdirAll(cleanDest, 0o755); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		rc := http.NewResponseController(w)
		_ = rc.SetReadDeadline(time.Time{})
		_ = rc.SetWriteDeadline(time.Time{})
		if err := recvFn(r.Context(), cleanDest, r.Body); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{"dest": cleanDest, "status": "received"})
	})
}
