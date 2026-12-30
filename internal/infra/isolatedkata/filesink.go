// SPDX-License-Identifier: Apache-2.0

package isolatedkata

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// FileSink is a node-local output sink: each committed archive is stored durably, once, at
// <Root>/<member job id>/<digest>.tar. Its receipts carry no host path.
type FileSink struct{ Root string }

type fileReceipt struct {
	Type   string `json:"type"`
	Ref    string `json:"ref"`
	Digest string `json:"digest"`
}

func (s FileSink) path(memberJobID, digest string) (string, error) {
	if s.Root == "" || !safeComponent(memberJobID) || !hex64.MatchString(digest) {
		return "", errors.New("isolated kata: file sink needs a root, a member job id and a sha256 digest")
	}
	return filepath.Join(s.Root, memberJobID, digest+".tar"), nil
}

func fileSinkReceipt(sinkKey, digest string) (string, error) {
	b, err := json.Marshal(fileReceipt{Type: "local", Ref: sinkKey, Digest: digest})
	return string(b), err
}

// Lookup implements Sink: only a stored archive whose bytes still hash to digest counts.
func (s FileSink) Lookup(_ context.Context, memberJobID, sinkKey, digest string) (string, bool, error) {
	p, err := s.path(memberJobID, digest)
	if err != nil {
		return "", false, err
	}
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("isolated kata: file sink: %w", err)
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", false, fmt.Errorf("isolated kata: file sink: %w", err)
	}
	if hex.EncodeToString(h.Sum(nil)) != digest {
		return "", false, errors.New("isolated kata: file sink: stored archive does not match its digest")
	}
	r, err := fileSinkReceipt(sinkKey, digest)
	return r, err == nil, err
}

// Upload implements Sink: the archive is written to a temp file, verified, synced and renamed.
func (s FileSink) Upload(_ context.Context, memberJobID, sinkKey, digest string, archive io.Reader) (receipt string, err error) {
	p, err := s.path(memberJobID, digest)
	if err != nil {
		return "", err
	}
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("isolated kata: file sink: %w", err)
	}
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return "", fmt.Errorf("isolated kata: file sink: %w", err)
	}
	defer func() {
		_ = f.Close()
		if err != nil {
			_ = os.Remove(f.Name())
		}
	}()
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(f, h), archive); err != nil {
		return "", fmt.Errorf("isolated kata: file sink: %w", err)
	}
	if hex.EncodeToString(h.Sum(nil)) != digest {
		return "", errors.New("isolated kata: file sink: archive does not match its digest")
	}
	if err := f.Sync(); err != nil {
		return "", fmt.Errorf("isolated kata: file sink: %w", err)
	}
	if err := os.Rename(f.Name(), p); err != nil {
		return "", fmt.Errorf("isolated kata: file sink: %w", err)
	}
	for _, d := range []string{dir, s.Root, filepath.Dir(s.Root)} {
		if err := syncDir(d); err != nil {
			return "", fmt.Errorf("isolated kata: file sink: %w", err)
		}
	}
	return fileSinkReceipt(sinkKey, digest)
}
