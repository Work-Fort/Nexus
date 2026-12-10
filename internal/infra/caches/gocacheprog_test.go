// SPDX-License-Identifier: Apache-2.0
package caches

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestGoCacheServer_AndProgClientRoundTrip(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(NewGoCacheServer(t.TempDir()))
	defer srv.Close()

	// Traversal/invalid hex must be rejected with 400/404.
	resp, err := srv.Client().Get(srv.URL + "/v1/cache/not-hex-!")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("bad id status = %d, want 400", resp.StatusCode)
	}

	client := &ProgClient{
		ServerURL: srv.URL,
		LocalDir:  t.TempDir(),
		HTTP:      srv.Client(),
	}

	actionID := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
	outputID := []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, 0x22}
	payload := []byte("compiled-go-archive")

	var in bytes.Buffer
	enc := json.NewEncoder(&in)
	_ = enc.Encode(ProgRequest{ID: 1, Command: "get", ActionID: actionID})
	_ = enc.Encode(ProgRequest{ID: 2, Command: "put", ActionID: actionID, ObjectID: outputID, BodySize: int64(len(payload))})
	_ = enc.Encode(base64.StdEncoding.EncodeToString(payload))
	_ = enc.Encode(ProgRequest{ID: 3, Command: "get", ActionID: actionID})
	_ = enc.Encode(ProgRequest{ID: 4, Command: "close"})

	var out bytes.Buffer
	if err := client.Serve(context.Background(), &in, &out); err != nil {
		t.Fatalf("ProgClient.Serve: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 5 {
		t.Fatalf("got %d response lines, want 5:\n%s", len(lines), out.String())
	}

	var capResp, missResp, putResp, hitResp, closeResp ProgResponse
	_ = json.Unmarshal([]byte(lines[0]), &capResp)
	_ = json.Unmarshal([]byte(lines[1]), &missResp)
	_ = json.Unmarshal([]byte(lines[2]), &putResp)
	_ = json.Unmarshal([]byte(lines[3]), &hitResp)
	_ = json.Unmarshal([]byte(lines[4]), &closeResp)

	if len(capResp.KnownCommands) != 3 {
		t.Errorf("KnownCommands = %v", capResp.KnownCommands)
	}
	if !missResp.Miss || missResp.ID != 1 {
		t.Errorf("expected cache miss on ID 1, got %+v", missResp)
	}
	if putResp.Err != "" || putResp.DiskPath == "" {
		t.Errorf("unexpected put response: %+v", putResp)
	}
	if hitResp.Miss || hitResp.Size != int64(len(payload)) || !bytes.Equal(hitResp.OutputID, outputID) {
		t.Errorf("unexpected cache hit: %+v", hitResp)
	}
	diskData, err := os.ReadFile(hitResp.DiskPath)
	if err != nil || !bytes.Equal(diskData, payload) {
		t.Errorf("disk payload = %q, %v", string(diskData), err)
	}
	if closeResp.ID != 4 || closeResp.Err != "" {
		t.Errorf("unexpected close response: %+v", closeResp)
	}
}
