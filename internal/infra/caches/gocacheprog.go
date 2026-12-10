// SPDX-License-Identifier: Apache-2.0

// Package caches implements the shared GOCACHEPROG server and client protocol adapter.
package caches

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const headerOutputID = "X-GoCache-Output-ID"

// GoCacheServer serves content-addressed Go build cache entries over HTTP.
type GoCacheServer struct {
	RootDir string
}

// NewGoCacheServer constructs an HTTP cache server backed by rootDir.
func NewGoCacheServer(rootDir string) *GoCacheServer {
	return &GoCacheServer{RootDir: rootDir}
}

func validHexID(id string) bool {
	if len(id) < 16 || len(id) > 128 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		ok := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !ok {
			return false
		}
	}
	return true
}

func (s *GoCacheServer) entryPaths(actionID string) (dataPath, metaPath string, ok bool) {
	if !validHexID(actionID) {
		return "", "", false
	}
	norm := strings.ToLower(actionID)
	sub := filepath.Join(s.RootDir, norm[:2])
	return filepath.Join(sub, norm+".dat"), filepath.Join(sub, norm+".meta"), true
}

type cacheMeta struct {
	OutputID string `json:"output_id"`
	Size     int64  `json:"size"`
	ModTime  int64  `json:"mod_time_unix"`
}

// ServeHTTP handles `GET /v1/cache/{actionID}` and `PUT /v1/cache/{actionID}`.
func (s *GoCacheServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id, ok := strings.CutPrefix(r.URL.Path, "/v1/cache/")
	if !ok || id == "" || strings.Contains(id, "/") {
		http.NotFound(w, r)
		return
	}
	dataPath, metaPath, valid := s.entryPaths(id)
	if !valid {
		http.Error(w, "invalid action id", http.StatusBadRequest)
		return
	}

	switch r.Method {
	case http.MethodGet:
		metaBytes, err := os.ReadFile(metaPath)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		var meta cacheMeta
		if err := json.Unmarshal(metaBytes, &meta); err != nil {
			http.NotFound(w, r)
			return
		}
		f, err := os.Open(dataPath)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer func() { _ = f.Close() }()
		w.Header().Set(headerOutputID, meta.OutputID)
		w.Header().Set("Content-Length", strconv.FormatInt(meta.Size, 10))
		w.WriteHeader(http.StatusOK)
		_, _ = io.Copy(w, f)

	case http.MethodPut:
		outputID := strings.TrimSpace(r.Header.Get(headerOutputID))
		if !validHexID(outputID) {
			http.Error(w, "invalid X-GoCache-Output-ID", http.StatusBadRequest)
			return
		}
		dir := filepath.Dir(dataPath)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		tmp, err := os.CreateTemp(dir, ".put-*")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		tmpName := tmp.Name()
		n, err := io.Copy(tmp, r.Body)
		cerr := tmp.Close()
		if err != nil || cerr != nil {
			_ = os.Remove(tmpName)
			http.Error(w, "write body failed", http.StatusInternalServerError)
			return
		}
		if err := os.Rename(tmpName, dataPath); err != nil {
			_ = os.Remove(tmpName)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		metaBytes, _ := json.Marshal(cacheMeta{
			OutputID: strings.ToLower(outputID),
			Size:     n,
			ModTime:  time.Now().UTC().Unix(),
		})
		if err := writeAtomicFile(metaPath, metaBytes, 0o644); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)

	default:
		w.Header().Set("Allow", "GET, PUT")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func writeAtomicFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".meta-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, path)
}

// ProgRequest mirrors cmd/go's GOCACHEPROG JSON request message.
type ProgRequest struct {
	ID       int64  `json:"ID"`
	Command  string `json:"Command"`
	ActionID []byte `json:"ActionID,omitempty"`
	ObjectID []byte `json:"ObjectID,omitempty"`
	Body     []byte `json:"Body,omitempty"`
	BodySize int64  `json:"BodySize,omitempty"`
}

// ProgResponse mirrors cmd/go's GOCACHEPROG JSON response message.
type ProgResponse struct {
	ID            int64      `json:"ID"`
	Err           string     `json:"Err,omitempty"`
	KnownCommands []string   `json:"KnownCommands,omitempty"`
	Miss          bool       `json:"Miss,omitempty"`
	OutputID      []byte     `json:"OutputID,omitempty"`
	Size          int64      `json:"Size,omitempty"`
	Time          *time.Time `json:"Time,omitempty"`
	DiskPath      string     `json:"DiskPath,omitempty"`
}

// ProgClient bridges Go's GOCACHEPROG stdio protocol with a shared GoCacheServer over HTTP.
type ProgClient struct {
	ServerURL string
	LocalDir  string
	HTTP      *http.Client
}

func (c *ProgClient) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return http.DefaultClient
}

// Serve handles a GOCACHEPROG session on in until EOF or a "close" command.
func (c *ProgClient) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	if err := os.MkdirAll(c.LocalDir, 0o755); err != nil {
		return err
	}
	enc := json.NewEncoder(out)
	if err := enc.Encode(ProgResponse{KnownCommands: []string{"get", "put", "close"}}); err != nil {
		return err
	}

	dec := json.NewDecoder(bufio.NewReader(in))
	for {
		var req ProgRequest
		if err := dec.Decode(&req); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}

		switch req.Command {
		case "close":
			return enc.Encode(ProgResponse{ID: req.ID})
		case "get":
			resp := c.handleGet(ctx, req)
			if err := enc.Encode(resp); err != nil {
				return err
			}
		case "put":
			body := req.Body
			if len(body) == 0 && req.BodySize > 0 {
				var b64 string
				if err := dec.Decode(&b64); err != nil {
					return fmt.Errorf("decode put body: %w", err)
				}
				raw, err := base64.StdEncoding.DecodeString(b64)
				if err != nil {
					_ = enc.Encode(ProgResponse{ID: req.ID, Err: err.Error()})
					continue
				}
				body = raw
			}
			resp := c.handlePut(ctx, req, body)
			if err := enc.Encode(resp); err != nil {
				return err
			}
		default:
			if err := enc.Encode(ProgResponse{ID: req.ID, Err: "unknown command: " + req.Command}); err != nil {
				return err
			}
		}
	}
}

func (c *ProgClient) handleGet(ctx context.Context, req ProgRequest) ProgResponse {
	actionHex := hex.EncodeToString(req.ActionID)
	url := strings.TrimSuffix(c.ServerURL, "/") + "/v1/cache/" + actionHex
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return ProgResponse{ID: req.ID, Err: err.Error()}
	}
	resp, err := c.httpClient().Do(httpReq)
	if err != nil {
		return ProgResponse{ID: req.ID, Err: err.Error()}
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return ProgResponse{ID: req.ID, Miss: true}
	}
	if resp.StatusCode != http.StatusOK {
		return ProgResponse{ID: req.ID, Err: fmt.Sprintf("cache server status %d", resp.StatusCode)}
	}
	outHex := resp.Header.Get(headerOutputID)
	outID, err := hex.DecodeString(outHex)
	if err != nil {
		return ProgResponse{ID: req.ID, Err: "invalid server output id"}
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return ProgResponse{ID: req.ID, Err: err.Error()}
	}
	diskPath := filepath.Join(c.LocalDir, outHex)
	if err := writeAtomicFile(diskPath, body, 0o644); err != nil {
		return ProgResponse{ID: req.ID, Err: err.Error()}
	}
	now := time.Now().UTC()
	return ProgResponse{
		ID:       req.ID,
		OutputID: outID,
		Size:     int64(len(body)),
		Time:     &now,
		DiskPath: diskPath,
	}
}

func (c *ProgClient) handlePut(ctx context.Context, req ProgRequest, body []byte) ProgResponse {
	actionHex := hex.EncodeToString(req.ActionID)
	outHex := hex.EncodeToString(req.ObjectID)
	diskPath := filepath.Join(c.LocalDir, outHex)
	if err := writeAtomicFile(diskPath, body, 0o644); err != nil {
		return ProgResponse{ID: req.ID, Err: err.Error()}
	}

	url := strings.TrimSuffix(c.ServerURL, "/") + "/v1/cache/" + actionHex
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPut, url, bytes.NewReader(body))
	if err != nil {
		return ProgResponse{ID: req.ID, Err: err.Error()}
	}
	httpReq.Header.Set(headerOutputID, outHex)
	resp, err := c.httpClient().Do(httpReq)
	if err != nil {
		return ProgResponse{ID: req.ID, Err: err.Error()}
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		return ProgResponse{ID: req.ID, Err: fmt.Sprintf("cache put failed: %d", resp.StatusCode)}
	}
	return ProgResponse{
		ID:       req.ID,
		DiskPath: diskPath,
	}
}
