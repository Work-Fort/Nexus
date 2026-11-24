package gufo

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

func TestModels(t *testing.T) {
	for name, tc := range map[string]struct {
		code    int
		body    string
		want    []string
		wantErr string
	}{
		"one model":         {200, `{"object":"list","data":[{"id":"example-model","object":"model"}]}`, []string{"example-model"}, ""},
		"two models":        {200, `{"data":[{"id":"a"},{"id":"b/c.gguf"}]}`, []string{"a", "b/c.gguf"}, ""},
		"no models":         {200, `{"data":[]}`, nil, ""},
		"an id with a line": {200, `{"data":[{"id":"a\nb"},{"id":"ok"}]}`, []string{"ok"}, ""},
		"a missing route":   {404, `{"error":"not found"}`, nil, "unexpected status 404"},
		"not JSON":          {200, `<html>`, nil, "not JSON"},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/models" {
					t.Errorf("path %s", r.URL.Path)
				}
				w.WriteHeader(tc.code)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			got, err := New(srv.URL, "/health").Models(context.Background())
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %v %v, want %v", got, err, tc.want)
			}
		})
	}
}

// At most 16 ids are returned.
func TestModelsAreCapped(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"data":[`)
	for i := 0; i < 30; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`{"id":"m` + string(rune('a'+i%26)) + `"}`)
	}
	b.WriteString(`]}`)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(b.String())) }))
	defer srv.Close()
	got, err := New(srv.URL, "/health").Models(context.Background())
	if err != nil || len(got) != 16 {
		t.Errorf("got %d ids, %v", len(got), err)
	}
}
