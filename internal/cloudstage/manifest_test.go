// SPDX-License-Identifier: Apache-2.0
package cloudstage

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

var testDeadline = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func validManifest() *Manifest {
	put := Upload{Method: UploadPUT, URL: "https://store.example/put"}
	return &Manifest{
		Version:       ManifestVersion,
		Job:           "job-1",
		TaskName:      "task-1",
		Nonce:         "0123456789abcdef",
		StartDeadline: testDeadline,
		Source:        Source{URL: "https://store.example/src.tar.zst", SHA256: strings.Repeat("a", 64), MaxBytes: 1024},
		Steps: []Step{
			{Name: "build", Argv: []string{"make"}, TimeoutS: 60, StatusUpload: put},
			{Name: "test", Argv: []string{"make", "test"}, TimeoutS: 30, StatusUpload: put},
		},
		Env: map[string]string{"FOO": "bar", "_X1": "y"},
		Artifacts: Artifacts{
			Globs:         []string{"out/*.bin", "./report.txt"},
			MaxFileBytes:  10,
			MaxTotalBytes: 100,
			Upload:        Upload{Method: UploadPOST, URL: "https://store.example/", Fields: map[string]string{"key": "out.tar.zst"}},
			IndexUpload:   put,
		},
	}
}

func encodeRaw(t *testing.T, m *Manifest) []byte {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestManifestRoundTrip(t *testing.T) {
	m := validManifest()
	b, err := EncodeManifest(m)
	if err != nil {
		t.Fatalf("EncodeManifest: %v", err)
	}
	got, err := DecodeManifest(bytes.NewReader(b))
	if err != nil {
		t.Fatalf("DecodeManifest: %v", err)
	}
	if !got.StartDeadline.Equal(m.StartDeadline) {
		t.Fatalf("deadline = %v, want %v", got.StartDeadline, m.StartDeadline)
	}
	got.StartDeadline = m.StartDeadline
	if a, b := encodeRaw(t, got), encodeRaw(t, m); !bytes.Equal(a, b) {
		t.Fatalf("round trip mismatch:\n got %s\nwant %s", a, b)
	}
	if got.Steps[0].Timeout() != time.Minute {
		t.Fatalf("Timeout() = %v", got.Steps[0].Timeout())
	}
}

func TestEncodeManifestValidates(t *testing.T) {
	m := validManifest()
	m.Version = 2
	if _, err := EncodeManifest(m); err == nil {
		t.Fatal("EncodeManifest accepted an invalid manifest")
	}
}

func TestDecodeManifestRefuses(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(m *Manifest)
		raw    func(b []byte) []byte
	}{
		{name: "unknown field", raw: func(b []byte) []byte {
			return append([]byte(`{"surprise":1,`), b[1:]...)
		}},
		{name: "not json", raw: func([]byte) []byte { return []byte("not json") }},
		{name: "empty", raw: func([]byte) []byte { return nil }},
		{name: "wrong version", mutate: func(m *Manifest) { m.Version = 2 }},
		{name: "zero version", mutate: func(m *Manifest) { m.Version = 0 }},
		{name: "no job", mutate: func(m *Manifest) { m.Job = "" }},
		{name: "no task name", mutate: func(m *Manifest) { m.TaskName = "" }},
		{name: "nonce too short", mutate: func(m *Manifest) { m.Nonce = "0123456789abcde" }},
		{name: "nonce too long", mutate: func(m *Manifest) { m.Nonce = strings.Repeat("a", 65) }},
		{name: "nonce uppercase", mutate: func(m *Manifest) { m.Nonce = "0123456789ABCDEF" }},
		{name: "nonce not hex", mutate: func(m *Manifest) { m.Nonce = "0123456789abcdeg" }},
		{name: "nonce with separator", mutate: func(m *Manifest) { m.Nonce = "01234567::abcdef" }},
		{name: "empty nonce", mutate: func(m *Manifest) { m.Nonce = "" }},
		{name: "zero deadline", mutate: func(m *Manifest) { m.StartDeadline = time.Time{} }},
		{name: "no source url", mutate: func(m *Manifest) { m.Source.URL = "" }},
		{name: "bad source sha", mutate: func(m *Manifest) { m.Source.SHA256 = "abc" }},
		{name: "negative source cap", mutate: func(m *Manifest) { m.Source.MaxBytes = -1 }},
		{name: "missing steps", mutate: func(m *Manifest) { m.Steps = nil }},
		{name: "step without argv", mutate: func(m *Manifest) { m.Steps[1].Argv = nil }},
		{name: "step with empty argv0", mutate: func(m *Manifest) { m.Steps[0].Argv = []string{""} }},
		{name: "zero timeout", mutate: func(m *Manifest) { m.Steps[1].TimeoutS = 0 }},
		{name: "negative timeout", mutate: func(m *Manifest) { m.Steps[0].TimeoutS = -5 }},
		{name: "bad status upload method", mutate: func(m *Manifest) { m.Steps[0].StatusUpload.Method = "PATCH" }},
		{name: "lowercase method", mutate: func(m *Manifest) { m.Artifacts.Upload.Method = "post" }},
		{name: "empty method", mutate: func(m *Manifest) { m.Artifacts.IndexUpload.Method = "" }},
		{name: "PUT with fields", mutate: func(m *Manifest) {
			m.Artifacts.IndexUpload.Fields = map[string]string{"key": "v"}
		}},
		{name: "non-http upload url", mutate: func(m *Manifest) { m.Artifacts.Upload.URL = "file:///etc/passwd" }},
		{name: "bad env name", mutate: func(m *Manifest) { m.Env = map[string]string{"1BAD": "x"} }},
		{name: "env name with equals", mutate: func(m *Manifest) { m.Env = map[string]string{"A=B": "x"} }},
		{name: "negative file cap", mutate: func(m *Manifest) { m.Artifacts.MaxFileBytes = -1 }},
		{name: "negative total cap", mutate: func(m *Manifest) { m.Artifacts.MaxTotalBytes = -1 }},
		{name: "glob with dotdot", mutate: func(m *Manifest) { m.Artifacts.Globs = []string{"../x"} }},
		{name: "glob with inner dotdot", mutate: func(m *Manifest) { m.Artifacts.Globs = []string{"a/../../x"} }},
		{name: "glob just dotdot", mutate: func(m *Manifest) { m.Artifacts.Globs = []string{".."} }},
		{name: "absolute glob", mutate: func(m *Manifest) { m.Artifacts.Globs = []string{"/etc/*"} }},
		{name: "empty glob", mutate: func(m *Manifest) { m.Artifacts.Globs = []string{""} }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := validManifest()
			if tt.mutate != nil {
				tt.mutate(m)
			}
			b := encodeRaw(t, m)
			if tt.raw != nil {
				b = tt.raw(b)
			}
			if got, err := DecodeManifest(bytes.NewReader(b)); err == nil {
				t.Fatalf("DecodeManifest accepted it: %+v", got)
			}
		})
	}
}

func TestDecodeManifestAcceptsGlobVariants(t *testing.T) {
	for _, g := range []string{"a..b/*", "..hidden", "x/...", "**/*.log"} {
		m := validManifest()
		m.Artifacts.Globs = []string{g}
		if _, err := DecodeManifest(bytes.NewReader(encodeRaw(t, m))); err != nil {
			t.Errorf("glob %q refused: %v", g, err)
		}
	}
}

func TestDecodeManifestSizeCap(t *testing.T) {
	b := encodeRaw(t, validManifest())
	// Pad with leading whitespace so the JSON stays valid.
	exact := append(bytes.Repeat([]byte(" "), maxManifestBytes-len(b)), b...)
	if _, err := DecodeManifest(bytes.NewReader(exact)); err != nil {
		t.Fatalf("manifest of exactly 1 MiB refused: %v", err)
	}
	over := append([]byte(" "), exact...)
	_, err := DecodeManifest(bytes.NewReader(over))
	if err == nil || !strings.Contains(err.Error(), "1 MiB") {
		t.Fatalf("manifest over 1 MiB: err = %v", err)
	}
}

func TestManifestExpired(t *testing.T) {
	m := validManifest()
	tests := []struct {
		name string
		now  time.Time
		want bool
	}{
		{"before", testDeadline.Add(-time.Second), false},
		{"at", testDeadline, false},
		{"after", testDeadline.Add(time.Nanosecond), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := m.Expired(tt.now); got != tt.want {
				t.Fatalf("Expired(%v) = %v, want %v", tt.now, got, tt.want)
			}
		})
	}
}

func TestUploadValidate(t *testing.T) {
	tests := []struct {
		name string
		u    Upload
		ok   bool
	}{
		{"put", Upload{Method: UploadPUT, URL: "https://x/"}, true},
		{"put http", Upload{Method: UploadPUT, URL: "http://x/"}, true},
		{"post fields", Upload{Method: UploadPOST, URL: "https://x/", Fields: map[string]string{"a": "b"}}, true},
		{"post no fields", Upload{Method: UploadPOST, URL: "https://x/"}, true},
		{"put fields", Upload{Method: UploadPUT, URL: "https://x/", Fields: map[string]string{"a": "b"}}, false},
		{"get", Upload{Method: "GET", URL: "https://x/"}, false},
		{"no url", Upload{Method: UploadPUT}, false},
		{"ftp", Upload{Method: UploadPUT, URL: "ftp://x/"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.u.Validate(); (err == nil) != tt.ok {
				t.Fatalf("Validate() = %v, want ok=%v", err, tt.ok)
			}
		})
	}
}

func TestDecodeManifestRefusesTrailingData(t *testing.T) {
	raw := append(encodeRaw(t, validManifest()), []byte(" garbage")...)
	if _, err := DecodeManifest(bytes.NewReader(raw)); err == nil {
		t.Fatal("trailing data accepted")
	}
	raw = append(encodeRaw(t, validManifest()), '\n')
	if _, err := DecodeManifest(bytes.NewReader(raw)); err != nil {
		t.Fatalf("trailing newline refused: %v", err)
	}
}
