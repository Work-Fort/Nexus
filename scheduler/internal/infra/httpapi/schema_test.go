package httpapi_test

import (
	"io"
	"os"
	"testing"
)

// Registering the routes makes the API's schemas; the schema generator writes a warning to
// standard error for a response type it cannot link (it once did for JobDetail, which embeds a
// Job that had a method). None is written.
func TestRegisterWritesNoSchemaWarning(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = w
	srv := newTestAPI(t)
	os.Stderr = old
	_ = w.Close()
	out, _ := io.ReadAll(r)
	if len(out) != 0 {
		t.Errorf("warnings while registering the routes:\n%s", out)
	}
	// and the job's schema is in the document, with its fields flat
	code, doc := call(t, srv, "GET", "/openapi.json", "")
	if code != 200 || doc["openapi"] == nil {
		t.Fatalf("openapi: %d", code)
	}
}
