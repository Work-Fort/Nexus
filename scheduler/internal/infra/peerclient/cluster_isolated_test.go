package peerclient

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func isoServer(t *testing.T, routes map[string]func(w http.ResponseWriter, body string)) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		h, ok := routes[r.Method+" "+r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		h(w, string(b))
	}))
	t.Cleanup(srv.Close)
	return New(map[string]string{"m1": srv.URL + "/"}, nil)
}

func reply(code int, body string) func(http.ResponseWriter, string) {
	return func(w http.ResponseWriter, _ string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_, _ = io.WriteString(w, body)
	}
}

const capsPath = "GET /v1/cluster/placements/v2/isolated/capabilities"

func TestIsolatedCapabilities(t *testing.T) {
	ctx := context.Background()
	c := isoServer(t, map[string]func(http.ResponseWriter, string){capsPath: reply(200, `{"machine":"m1","capabilities":[{"profile":"ISOLATION_PROFILE_KATA_INFERENCE","capabilityToken":"isolation.v1.kata_inference","hypervisor":"qemu","vsockNetnsVerified":true,"inferenceEndpoints":["llm"]}]}`)})
	caps, err := c.Capabilities(ctx, "m1")
	if err != nil || len(caps) != 1 || caps[0].Profile != 2 || caps[0].VMM != "qemu" || caps[0].Token != "isolation.v1.kata_inference" ||
		!caps[0].VsockNetnsVerified || len(caps[0].InferenceEndpoints) != 1 || caps[0].InferenceEndpoints[0] != "llm" {
		t.Fatalf("caps = %+v, %v", caps, err)
	}
	if !domain.IsolatedCapabilitiesCover(caps, domain.IsolationReq{Profile: 2, InferenceEndpoint: "llm"}) {
		t.Fatal("decoded capability does not cover its own requirement")
	}
	for name, h := range map[string]func(http.ResponseWriter, string){
		"wrong machine": reply(200, `{"machine":"m2","capabilities":[]}`),
		"empty machine": reply(200, `{"capabilities":[]}`),
		"empty body":    reply(200, ``),
		"unknown field": reply(200, `{"machine":"m1","extra":1}`),
		"unknown enum":  reply(200, `{"machine":"m1","capabilities":[{"profile":99}]}`),
		"unspecified":   reply(200, `{"machine":"m1","capabilities":[{"profile":0}]}`),
		"5xx":           reply(500, `{}`),
	} {
		c := isoServer(t, map[string]func(http.ResponseWriter, string){capsPath: h})
		if _, err := c.Capabilities(ctx, "m1"); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	// an older member without the route: 404, no placement
	c = isoServer(t, nil)
	if _, err := c.Capabilities(ctx, "m1"); err == nil {
		t.Error("404: no error")
	}
}

func isoBinding() domain.IsolatedBinding {
	return domain.IsolatedBinding{Head: "h", HeadJob: "j", HeadGeneration: 1, Member: "m1",
		MemberJobID: domain.IsolatedMemberJobID("h", "j", 1, 1), Attempt: 1, JobDigest: "sha256:00",
		Isolation: domain.IsolationReq{Profile: 1}}
}

const attemptJSON = `{"binding":{"head":"h","head_job":"j","head_generation":"1","member":"m1","member_job_id":"x","attempt":1,"job_digest":"sha256:00","isolation":{"profile":"ISOLATION_PROFILE_KATA_OFFLINE"}},"status":"ISOLATED_ATTEMPT_STATUS_ADMITTED","job_state":"done","cleanup_status":"ISOLATION_CLEANUP_STATUS_VERIFIED","verified_hypervisor":"qemu","sink_receipt":{"type":"blob-store","ref":"u1","digest":"abababababababababababababababababababababababababababababababab"},"isolation_evidence":[{"job_id":"x","attempt":1,"step":"build","sandbox_generation":"sbx-1","requested_profile":"ISOLATION_PROFILE_KATA_OFFLINE","configured_runtime":"kata","actual_runtime":"kata","resolved_image_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","actual_vmm":"qemu","kvm_vm_active":true,"kvm_vcpu_active":true,"guest_interfaces":{"values":["lo"]},"guest_routes":{"values":["127.0.0.0/8 dev lo"]},"channel_mode":"ISOLATION_CHANNEL_MODE_NONE","verification_result":"ISOLATION_VERIFICATION_RESULT_PASSED"}]}`

func TestIsolatedCallsDecodeStrictly(t *testing.T) {
	ctx := context.Background()
	c := isoServer(t, map[string]func(http.ResponseWriter, string){
		"POST /v1/cluster/placements/v2/isolated": func(w http.ResponseWriter, body string) {
			if !strings.Contains(body, `"raw_job"`) || !strings.Contains(body, `"member_job_id"`) {
				t.Errorf("admit body = %s", body)
			}
			reply(200, `{"outcome":"ADMIT_ISOLATED_OUTCOME_ADMITTED","attempt":`+attemptJSON+`}`)(w, body)
		},
		"POST /v1/cluster/placements/v2/isolated/resolve-or-fence": reply(200, `{"outcome":"RESOLVE_ISOLATED_OUTCOME_ADMITTED_COMPLETED","attempt":`+attemptJSON+`,"other_attempts":[`+attemptJSON+`]}`),
		"POST /v1/cluster/placements/v2/isolated/cancel":           reply(200, `{"outcome":5}`),
	})
	a, err := c.AdmitIsolated(ctx, "m1", isoBinding(), []byte(`{"id":"x"}`))
	if err != nil || a.Outcome != domain.AdmitAdmitted || a.Attempt == nil || a.Attempt.CleanupStatus != domain.CleanupVerified ||
		a.Attempt.VerifiedHypervisor != "qemu" || !strings.Contains(a.Attempt.IsolationEvidence, `"job_id":"x"`) || a.Attempt.Binding.Isolation.Profile != 1 {
		t.Fatalf("admit = %+v, %v", a, err)
	}
	r, err := c.ResolveOrFenceIsolated(ctx, "m1", isoBinding())
	if err != nil || r.Outcome != domain.ResolveAdmittedCompleted || len(r.OtherAttempts) != 1 {
		t.Fatalf("resolve = %+v, %v", r, err)
	}
	x, err := c.CancelIsolated(ctx, "m1", isoBinding())
	if err != nil || x.Outcome != domain.CancelMismatch || x.Attempt != nil {
		t.Fatalf("cancel = %+v, %v", x, err)
	}
}

func TestIsolatedCallsRefuseAmbiguousAnswers(t *testing.T) {
	ctx := context.Background()
	const path = "POST /v1/cluster/placements/v2/isolated/resolve-or-fence"
	for name, h := range map[string]func(http.ResponseWriter, string){
		"unknown outcome number": reply(200, `{"outcome":99}`),
		"unspecified outcome":    reply(200, `{}`),
		"unknown status number":  reply(200, `{"outcome":1,"attempt":{"binding":{"head":"h"},"status":99}}`),
		"unknown cleanup number": reply(200, `{"outcome":1,"attempt":{"binding":{"head":"h"},"status":2,"cleanup_status":99}}`),
		"unknown profile number": reply(200, `{"outcome":1,"attempt":{"binding":{"head":"h","isolation":{"profile":99}},"status":2}}`),
		"unspecified status":     reply(200, `{"outcome":1,"other_attempts":[{"binding":{"head":"h"}}]}`),
		"other without binding":  reply(200, `{"outcome":1,"other_attempts":[{"status":1}]}`),
		"unknown field":          reply(200, `{"outcome":1,"surprise":true}`),
		"untyped legacy 409":     reply(409, `{"title":"conflict"}`),
		"untyped legacy 404":     reply(404, `not found`),
		"server error":           reply(503, `{}`),
		"not json":               reply(200, `<html>`),
	} {
		c := isoServer(t, map[string]func(http.ResponseWriter, string){path: h})
		_, err := c.ResolveOrFenceIsolated(ctx, "m1", isoBinding())
		if err == nil {
			t.Errorf("%s: no error", name)
			continue
		}
		if name != "server error" && !errors.Is(err, ErrIsolatedAnswer) {
			t.Errorf("%s: %v is not ErrIsolatedAnswer", name, err)
		}
	}
	// unknown peer: refused before any request
	if _, err := New(nil, nil).ResolveOrFenceIsolated(ctx, "nope", isoBinding()); err == nil {
		t.Error("unknown peer: no error")
	}
}

// An answer over the bound is refused, never parsed as a truncated (or padded) prefix.
func TestIsolatedCallsRefuseOversizeAnswers(t *testing.T) {
	c := isoServer(t, map[string]func(http.ResponseWriter, string){
		capsPath: reply(200, `{"machine":"m1"}`+strings.Repeat(" ", 1<<20)),
	})
	if _, err := c.Capabilities(context.Background(), "m1"); !errors.Is(err, ErrIsolatedAnswer) || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("oversize answer: %v", err)
	}
}
