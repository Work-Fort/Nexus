// SPDX-License-Identifier: Apache-2.0

package outputsink

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	combinev1 "github.com/Work-Fort/Proto/gen/go/workfort/combine/v1"
	"github.com/Work-Fort/Proto/wire"
	"google.golang.org/protobuf/proto"
)

type refuse struct {
	status   int
	code     string
	existing *combinev1.WebBundleReceipt
}

// fake is a minimal Combine: it stores files by hash and keeps one receipt.
type fake struct {
	t        *testing.T
	stored   map[string][]byte
	declared *combinev1.BeginWebBundleUploadRequest
	receipt  *combinev1.WebBundleReceipt
	refusals map[string][]refuse // by method, consumed in order
	calls    map[string]int
	owner    *combinev1.UploadOwner
	mangle   bool // return a receipt for another build
}

func (f *fake) reply(w http.ResponseWriter, m proto.Message) {
	b, err := wire.Marshal(m)
	if err != nil {
		f.t.Error(err)
	}
	_, _ = w.Write(b)
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	op := "begin"
	switch {
	case r.Method == http.MethodPut:
		op = "put"
	case strings.HasSuffix(r.URL.Path, "/complete"):
		op = "complete"
	}
	f.calls[op]++
	body, _ := io.ReadAll(r.Body)
	if q := f.refusals[op]; len(q) > 0 {
		f.refusals[op] = q[1:]
		w.WriteHeader(q[0].status)
		f.reply(w, &combinev1.WebBundleError{Code: q[0].code, Message: "no", ExistingReceipt: q[0].existing})
		return
	}
	switch op {
	case "begin":
		var in combinev1.BeginWebBundleUploadRequest
		if err := wire.Unmarshal(body, &in); err != nil {
			f.t.Error(err)
		}
		f.declared = &in
		if !proto.Equal(in.GetOwner(), f.owner) {
			f.t.Errorf("begin: owner %v, want %v", in.GetOwner(), f.owner)
		}
		if f.receipt != nil {
			f.reply(w, &combinev1.BeginWebBundleUploadResponse{Receipt: f.receipt})
			return
		}
		res := &combinev1.BeginWebBundleUploadResponse{UploadId: "up1"}
		for _, file := range in.GetManifest().GetFiles() {
			if _, ok := f.stored[file.Sha256]; !ok {
				res.MissingSha256 = append(res.MissingSha256, file.Sha256)
			}
		}
		f.reply(w, res)
	case "put":
		sha := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		if r.ContentLength != int64(len(body)) || digest(body) != sha {
			f.t.Errorf("put %s: length %d, %d bytes received", sha, r.ContentLength, len(body))
		}
		f.stored[sha] = body
		f.reply(w, &combinev1.UploadWebBundleFileResponse{Sha256: sha, Size: int64(len(body))})
	case "complete":
		d := f.declared
		f.receipt = &combinev1.WebBundleReceipt{ProjectId: d.ProjectId, AppId: d.AppId, SourceSha: d.SourceSha, JobId: d.JobId, Digest: "d"}
		if f.mangle {
			f.receipt.SourceSha = "other"
		}
		f.reply(w, &combinev1.CompleteWebBundleUploadResponse{Receipt: f.receipt})
	}
}

func digest(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func setup(t *testing.T) (*fake, *Client, Request) {
	t.Helper()
	f := &fake{t: t, stored: map[string][]byte{}, refusals: map[string][]refuse{}, calls: map[string]int{}, owner: &combinev1.UploadOwner{Kind: "user", Id: "user-1"}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	c := &Client{BaseURL: srv.URL + "/api/v1/", Sleep: func(context.Context, time.Duration) error { return nil }}

	r := Request{ProjectID: "p", AppID: "a", SourceSHA: "abc", JobID: "j", Owner: &combinev1.UploadOwner{Kind: "user", Id: "user-1"},
		Launch: &combinev1.WebBundleLaunch{EntryPoint: "index.html", Title: "T"}}
	dir := t.TempDir()
	// A slice, not a map: tests rely on Files[0] being index.html.
	for _, nf := range []struct {
		name string
		data []byte
	}{{"index.html", []byte("<html>")}, {"app.wasm", bytes.Repeat([]byte{7}, 100_000)}, {"empty.pck", []byte{}}} {
		name, data := nf.name, nf.data
		abs := filepath.Join(dir, name)
		if err := os.WriteFile(abs, data, 0o600); err != nil {
			t.Fatal(err)
		}
		r.Files = append(r.Files, File{Path: name, Abs: abs, Size: int64(len(data)), SHA256: digest(data)})
	}
	return f, c, r
}

func TestUploadSendsMissingFilesAndResumes(t *testing.T) {
	f, c, r := setup(t)
	f.stored[r.Files[0].SHA256] = nil // already in the sink

	first, err := c.Upload(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	if f.calls["put"] != 2 || f.calls["complete"] != 1 {
		t.Fatalf("calls = %v", f.calls)
	}
	// Crash between Complete and recording done: the job uploads again.
	second, err := c.Upload(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(first, second) || f.calls["put"] != 2 || f.calls["complete"] != 1 {
		t.Fatalf("resume: calls = %v, receipts %v / %v", f.calls, first, second)
	}
}

func TestUploadRetries(t *testing.T) {
	for name, tc := range map[string]struct {
		op   string
		with refuse
	}{
		"503":              {"begin", refuse{503, "internal", nil}},
		"429":              {"put", refuse{429, "slow_down", nil}},
		"hash_mismatch":    {"put", refuse{422, "hash_mismatch", nil}},
		"upload_not_found": {"put", refuse{404, "upload_not_found", nil}},
		"missing_files":    {"complete", refuse{409, "missing_files", nil}},
	} {
		t.Run(name, func(t *testing.T) {
			f, c, r := setup(t)
			f.refusals[tc.op] = []refuse{tc.with}
			if _, err := c.Upload(context.Background(), r); err != nil {
				t.Fatal(err)
			}
			if f.calls["begin"] != 2 || len(f.stored) != 3 {
				t.Fatalf("calls = %v, stored %d", f.calls, len(f.stored))
			}
		})
	}
}

func TestUploadGivesUp(t *testing.T) {
	f, c, r := setup(t)
	c.Attempts = 3
	f.refusals["begin"] = []refuse{{503, "a", nil}, {503, "b", nil}, {503, "c", nil}}
	_, err := c.Upload(context.Background(), r)
	var e *Error
	if !errors.As(err, &e) || e.Terminal || e.Code != "c" || f.calls["begin"] != 3 {
		t.Fatalf("err = %v, calls = %v", err, f.calls)
	}
}

func TestUploadUnreachable(t *testing.T) {
	_, c, r := setup(t)
	c.BaseURL, c.Attempts = "http://127.0.0.1:1", 2
	_, err := c.Upload(context.Background(), r)
	var e *Error
	if !errors.As(err, &e) || e.Terminal || e.Code != "unreachable" || strings.Contains(e.Message, "127.0.0.1") {
		t.Fatalf("err = %v", err)
	}
}

func TestUploadTerminal(t *testing.T) {
	for _, with := range []refuse{{413, "too_large", nil}, {409, "job_conflict", nil}, {507, "over_budget", nil}, {422, "invalid_bundle", nil}, {422, "invalid_cover", nil}, {403, "forbidden", nil}} {
		t.Run(with.code, func(t *testing.T) {
			f, c, r := setup(t)
			f.refusals["begin"] = []refuse{with}
			_, err := c.Upload(context.Background(), r)
			var e *Error
			if !errors.As(err, &e) || !e.Terminal || e.Code != with.code || f.calls["begin"] != 1 {
				t.Fatalf("err = %v, calls = %v", err, f.calls)
			}
		})
	}
}

func TestUploadReceiptMismatch(t *testing.T) {
	f, c, r := setup(t)
	f.mangle = true
	_, err := c.Upload(context.Background(), r)
	var e *Error
	if !errors.As(err, &e) || !e.Terminal || e.Code != "job_conflict" {
		t.Fatalf("err = %v", err)
	}
}

func TestUploadSizeLimit(t *testing.T) {
	for name, sizes := range map[string][]int64{
		"file":  {MaxFileBytes + 1},
		"total": {MaxBundleBytes/2 + 1, MaxBundleBytes / 2},
	} {
		t.Run(name, func(t *testing.T) {
			f, c, r := setup(t)
			r.Files = nil
			for _, n := range sizes {
				r.Files = append(r.Files, File{Path: "big", Size: n, SHA256: "x"})
			}
			_, err := c.Upload(context.Background(), r)
			var e *Error
			if !errors.As(err, &e) || !e.Terminal || e.Code != "too_large" || len(f.calls) != 0 {
				t.Fatalf("err = %v, calls = %v", err, f.calls)
			}
		})
	}
}

func TestMediaType(t *testing.T) {
	for in, want := range map[string]string{
		"a/b.wasm": "application/wasm", "i.HTML": "text/html; charset=utf-8",
		"x.js": "text/javascript; charset=utf-8", "g.pck": "application/octet-stream",
		"noext": "application/octet-stream", "c.png": "image/png",
	} {
		if got := MediaType(in); got != want {
			t.Errorf("MediaType(%q) = %q, want %q", in, got, want)
		}
	}
}

// A job_conflict carrying the job's own earlier receipt finishes with it; one for another
// commit fails terminally.
func TestUploadJobConflictExistingReceipt(t *testing.T) {
	f, c, r := setup(t)
	own := &combinev1.WebBundleReceipt{ProjectId: "p", AppId: "a", SourceSha: "abc", JobId: "j", Digest: "d1"}
	f.refusals["begin"] = []refuse{{status: 409, code: "job_conflict", existing: own}}
	got, err := c.Upload(context.Background(), r)
	if err != nil || got.GetDigest() != "d1" || f.calls["complete"] != 0 {
		t.Fatalf("own receipt: %v %v calls %v", got, err, f.calls)
	}
	other := &combinev1.WebBundleReceipt{ProjectId: "p", AppId: "a", SourceSha: "def", JobId: "j", Digest: "d2"}
	f.refusals["begin"] = []refuse{{status: 409, code: "job_conflict", existing: other}}
	_, err = c.Upload(context.Background(), r)
	var e *Error
	if !errors.As(err, &e) || !e.Terminal || e.Code != "job_conflict" {
		t.Fatalf("other commit: %v", err)
	}
}

// Combine's answers are read with the generated types: int64 as a JSON string
// (the wire form) or a number (hand-written), json_name keys, and defaults
// left out all read the same.
func TestSinkAnswersReadEveryForm(t *testing.T) {
	read := func(body string) *combinev1.UploadWebBundleFileResponse {
		t.Helper()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, body)
		}))
		defer srv.Close()
		var out combinev1.UploadWebBundleFileResponse
		c := &Client{BaseURL: srv.URL}
		if err := c.do(context.Background(), http.MethodPut, "/f", http.NoBody, 0, "application/octet-stream", &out); err != nil {
			t.Fatalf("%s: %v", body, err)
		}
		return &out
	}
	want := read(`{"sha256":"ab","size":42}`)
	for _, body := range []string{`{"sha256":"ab","size":"42"}`, `{"sha256":"ab","size":"42","added_later":true}`} {
		if got := read(body); !proto.Equal(got, want) {
			t.Errorf("%s: %v, want %v", body, got, want)
		}
	}
	if got := read(`{"sha256":"ab"}`); got.GetSize() != 0 || got.GetSha256() != "ab" {
		t.Errorf("defaults left out: %v", got)
	}
}
