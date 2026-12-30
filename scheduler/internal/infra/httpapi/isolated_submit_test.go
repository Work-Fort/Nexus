package httpapi_test

import (
	"bytes"
	"net/http"
	"testing"
)

// Default off: POST /v1/jobs carrying "isolation" fails closed (never an ordinary job, never a
// dry run), and no isolated job is stored.
func TestSubmitIsolationFailsClosedByDefault(t *testing.T) {
	a := newIsoReadAPI(t)
	for _, url := range []string{"/v1/jobs", "/v1/jobs?dry_run=true"} {
		body := []byte(`{"id":"iso-sub-1","owner":"alice","isolation":{"profile":1},"steps":[{"tool":"make","args":["make"]}]}`)
		req, _ := http.NewRequest(http.MethodPost, a.srv.URL+url, bytes.NewReader(body))
		req.Header.Set("As", "alice")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode < 400 || resp.StatusCode >= 500 {
			t.Fatalf("%s: status %d", url, resp.StatusCode)
		}
	}
	req, _ := http.NewRequest(http.MethodGet, a.srv.URL+"/v1/jobs/iso-sub-1", nil)
	req.Header.Set("As", "admin")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("job stored after a refused isolated submit: status %d", resp.StatusCode)
	}
}
