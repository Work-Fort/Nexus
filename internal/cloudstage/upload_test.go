// SPDX-License-Identifier: Apache-2.0
package cloudstage

import (
	"context"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
)

// recorded is what the fake store saw for one request.
type recorded struct {
	Method        string
	ContentLength int64
	Chunked       bool
	Body          string
	FormOrder     []string // part names in order (POST only)
	Fields        map[string]string
	FileName      string
	FileBody      string
}

type fakeStore struct {
	mu     sync.Mutex
	status int
	reqs   []recorded
}

func (s *fakeStore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rec := recorded{Method: r.Method, ContentLength: r.ContentLength, Chunked: len(r.TransferEncoding) > 0}
	mt, params, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method == http.MethodPost && mt == "multipart/form-data" {
		rec.Fields = map[string]string{}
		mr := multipart.NewReader(r.Body, params["boundary"])
		for {
			p, err := mr.NextPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			b, _ := io.ReadAll(p)
			rec.FormOrder = append(rec.FormOrder, p.FormName())
			if p.FileName() != "" {
				rec.FileName = p.FileName()
				rec.FileBody = string(b)
			} else {
				rec.Fields[p.FormName()] = string(b)
			}
		}
	} else {
		b, _ := io.ReadAll(r.Body)
		rec.Body = string(b)
	}
	s.mu.Lock()
	s.reqs = append(s.reqs, rec)
	status := s.status
	s.mu.Unlock()
	if status == 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	_, _ = io.WriteString(w, "body")
}

func newStore(t *testing.T, status int) (*fakeStore, *httptest.Server) {
	t.Helper()
	fs := &fakeStore{status: status}
	srv := httptest.NewServer(fs)
	t.Cleanup(srv.Close)
	return fs, srv
}

func TestUploadPUT(t *testing.T) {
	tests := []struct {
		name string
		data string
		file bool
	}{
		{"bytes", "hello world", false},
		{"file", "file contents\n", true},
		{"empty bytes", "", false},
		{"empty file", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store, srv := newStore(t, http.StatusOK)
			u := Upload{Method: UploadPUT, URL: srv.URL + "/obj"}
			var err error
			if tt.file {
				p := filepath.Join(t.TempDir(), "f")
				writeFile(t, p, tt.data, 0o644)
				err = UploadFile(context.Background(), srv.Client(), u, p)
			} else {
				err = UploadBytes(context.Background(), srv.Client(), u, []byte(tt.data))
			}
			if err != nil {
				t.Fatalf("upload: %v", err)
			}
			if len(store.reqs) != 1 {
				t.Fatalf("got %d requests", len(store.reqs))
			}
			r := store.reqs[0]
			if r.Method != http.MethodPut || r.Body != tt.data || r.ContentLength != int64(len(tt.data)) || r.Chunked {
				t.Fatalf("request = %+v", r)
			}
		})
	}
}

func TestUploadPOST(t *testing.T) {
	tests := []struct {
		name   string
		fields map[string]string
		data   string
		order  []string
	}{
		{"fields then file", map[string]string{"policy": "p", "key": "out.tar.zst", "x-amz-signature": "sig"}, "payload", []string{"key", "policy", "x-amz-signature", "file"}},
		{"no fields", nil, "only file", []string{"file"}},
		{"empty body", map[string]string{"key": "k"}, "", []string{"key", "file"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store, srv := newStore(t, http.StatusNoContent)
			u := Upload{Method: UploadPOST, URL: srv.URL + "/", Fields: tt.fields}
			if err := UploadBytes(context.Background(), srv.Client(), u, []byte(tt.data)); err != nil {
				t.Fatalf("upload: %v", err)
			}
			if len(store.reqs) != 1 {
				t.Fatalf("got %d requests", len(store.reqs))
			}
			r := store.reqs[0]
			if r.Method != http.MethodPost {
				t.Fatalf("method = %s", r.Method)
			}
			if !reflect.DeepEqual(r.FormOrder, tt.order) {
				t.Errorf("form order = %q, want %q", r.FormOrder, tt.order)
			}
			wantFields := tt.fields
			if wantFields == nil {
				wantFields = map[string]string{}
			}
			if !reflect.DeepEqual(r.Fields, wantFields) {
				t.Errorf("fields = %v, want %v", r.Fields, wantFields)
			}
			if r.FileBody != tt.data || r.FileName == "" {
				t.Errorf("file part = %q (%q), want %q", r.FileBody, r.FileName, tt.data)
			}
			// S3's POST upload refuses a chunked body: the length must be sent.
			if r.Chunked || r.ContentLength <= 0 {
				t.Errorf("chunked %v, content length %d: want a known length", r.Chunked, r.ContentLength)
			}
		})
	}
}

// A failed upload carries the start of the store's error document.
func TestUploadErrorCarriesBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, "<Error>\n  <Code>EntityTooLarge</Code>\n</Error>"+strings.Repeat("x", 2000))
	}))
	t.Cleanup(srv.Close)
	err := UploadBytes(context.Background(), srv.Client(), Upload{Method: UploadPOST, URL: srv.URL + "/"}, []byte("x"))
	var he *HTTPStatusError
	if !errors.As(err, &he) || he.Status != http.StatusBadRequest {
		t.Fatalf("err = %v", err)
	}
	if !strings.Contains(err.Error(), "<Code>EntityTooLarge</Code>") || len(he.Body) > maxErrorBody {
		t.Fatalf("error = %q", err)
	}
}

func TestUploadErrors(t *testing.T) {
	tests := []struct {
		name   string
		method string
		status int
	}{
		{"PUT 403", UploadPUT, http.StatusForbidden},
		{"PUT 500", UploadPUT, http.StatusInternalServerError},
		{"POST 400", UploadPOST, http.StatusBadRequest},
		{"PUT 304", UploadPUT, http.StatusNotModified},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, srv := newStore(t, tt.status)
			err := UploadBytes(context.Background(), srv.Client(), Upload{Method: tt.method, URL: srv.URL}, []byte("x"))
			var he *HTTPStatusError
			if !errors.As(err, &he) {
				t.Fatalf("err = %v, want *HTTPStatusError", err)
			}
			if he.Status != tt.status || he.Op != tt.method {
				t.Fatalf("err = %+v", he)
			}
			if !strings.Contains(he.Error(), tt.method) {
				t.Fatalf("Error() = %q", he.Error())
			}
		})
	}
}

func TestUploadRefusesBeforeSending(t *testing.T) {
	store, srv := newStore(t, http.StatusOK)
	tests := []struct {
		name string
		u    Upload
		file string
	}{
		{"invalid method", Upload{Method: "PATCH", URL: srv.URL}, ""},
		{"put with fields", Upload{Method: UploadPUT, URL: srv.URL, Fields: map[string]string{"a": "b"}}, ""},
		{"missing file", Upload{Method: UploadPUT, URL: srv.URL}, filepath.Join(t.TempDir(), "missing")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var err error
			if tt.file != "" {
				err = UploadFile(context.Background(), srv.Client(), tt.u, tt.file)
			} else {
				err = UploadBytes(context.Background(), srv.Client(), tt.u, []byte("x"))
			}
			if err == nil {
				t.Fatal("upload accepted")
			}
		})
	}
	if len(store.reqs) != 0 {
		t.Fatalf("store saw %d requests", len(store.reqs))
	}
}

func TestGet(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			_, _ = io.WriteString(w, "manifest")
		case "/forbidden":
			w.WriteHeader(http.StatusForbidden)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	body, err := Get(context.Background(), srv.Client(), srv.URL+"/ok")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	b, err := io.ReadAll(body)
	_ = body.Close()
	if err != nil || string(b) != "manifest" {
		t.Fatalf("body = %q, %v", b, err)
	}

	for path, status := range map[string]int{"/forbidden": http.StatusForbidden, "/missing": http.StatusNotFound} {
		_, err := Get(context.Background(), srv.Client(), srv.URL+path)
		var he *HTTPStatusError
		if !errors.As(err, &he) || he.Status != status || he.Op != "GET" {
			t.Errorf("Get(%s) err = %v, want HTTP %d", path, err, status)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Get(ctx, srv.Client(), srv.URL+"/ok"); err == nil {
		t.Error("Get with cancelled context succeeded")
	}
}
