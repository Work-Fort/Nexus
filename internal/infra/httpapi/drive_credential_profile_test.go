// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/infra/starportissuer"
)

// validatingIssuer is a fake issuer with the Starport adapter's own subject
// pre-flight check.
type validatingIssuer struct {
	*fakeIssuer
	v *starportissuer.Client
}

func (i validatingIssuer) ValidateCredentialRequest(cn string, dns, uris []string) error {
	return i.v.ValidateCredentialRequest(cn, dns, uris)
}

const appName = "wiki-main.app-upstream.example"

func profileBody(driveID, profile, cn string, dns ...string) string {
	b, _ := json.Marshal(map[string]any{"idempotency_key": "k-enr", "drive_id": driveID, "enrollment_id": "enr-1",
		"node_id": "node-1", "principal_id": "agt-1", "subject_common_name": cn, "dns_sans": dns,
		"issuer_profile": profile, "enrollment_token": "example-single-use"})
	return string(b)
}

// withAppProfile adds a validating "app" profile and returns its issuer.
func (e *credEnv) withAppProfile(t *testing.T) *fakeIssuer {
	t.Helper()
	iss := newFakeIssuer(t, e.clock)
	app.WithCredentialIssuerProfiles(map[string]app.CredentialIssuer{
		"app": validatingIssuer{fakeIssuer: iss, v: &starportissuer.Client{}}})(e.svc)
	return iss
}

func (e *credEnv) noSideEffects(t *testing.T, id string) {
	t.Helper()
	d, err := e.sql.GetDrive(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if d.CredentialProtected {
		t.Fatal("drive was marked credential-protected")
	}
	if list, err := e.store.ListDriveCredentials(context.Background(), id); err != nil || len(list) != 0 {
		t.Fatalf("credentials stored: %v %v", list, err)
	}
	if _, err := os.Stat(filepath.Join(e.base, "drv-sec", "client.key.pending")); !os.IsNotExist(err) {
		t.Fatal("a key was made")
	}
}

func TestDriveCredentialProfileEnrollReturnsProfile(t *testing.T) {
	e := newCredEnv(t)
	iss := e.withAppProfile(t)
	id := e.keyedDrive(t)
	rec := keyedDo(e.h, "", "POST", "/v1/drives/"+id+"/credential", profileBody(id, "app", appName, appName))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	var r struct {
		Credential struct {
			IssuerProfile string `json:"issuer_profile"`
			Status        string `json:"status"`
		} `json:"credential"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	if r.Credential.IssuerProfile != "app" {
		t.Fatalf("answer: %s", rec.Body)
	}
	if len(iss.signCalls) != 1 || len(e.issuer.signCalls) != 0 {
		t.Fatalf("app signs %d, default signs %d", len(iss.signCalls), len(e.issuer.signCalls))
	}
	if got := e.svc.CSRIssuer(); len(got.IssuerProfiles) != 1 || got.IssuerProfiles[0] != "app" {
		t.Fatalf("capability = %+v", got)
	}
}

func TestDriveCredentialUnknownProfileUnavailable(t *testing.T) {
	e := newCredEnv(t)
	e.withAppProfile(t)
	id := e.keyedDrive(t)
	expectCode(t, keyedDo(e.h, "", "POST", "/v1/drives/"+id+"/credential", profileBody(id, "nope", appName, appName)),
		http.StatusServiceUnavailable, "UNAVAILABLE")
	if len(e.issuer.signCalls) != 0 {
		t.Fatal("fell back to the default issuer")
	}
	e.noSideEffects(t, id)
}

func TestDriveCredentialProfileConflict(t *testing.T) {
	e := newCredEnv(t)
	e.withAppProfile(t)
	id := e.keyedDrive(t)
	first := keyedDo(e.h, "", "POST", "/v1/drives/"+id+"/credential", profileBody(id, "app", appName, appName))
	if first.Code != http.StatusOK {
		t.Fatalf("status %d: %s", first.Code, first.Body)
	}
	// The same key and enrollment through the default issuer is another request.
	expectCode(t, keyedDo(e.h, "", "POST", "/v1/drives/"+id+"/credential", profileBody(id, "", appName, appName)),
		http.StatusConflict, "IDEMPOTENCY_CONFLICT")
}

func TestDriveCredentialProfileInvalidSANNoSideEffects(t *testing.T) {
	for label, body := range map[string]func(id string) string{
		"single label":      func(id string) string { return profileBody(id, "app", "wiki", "wiki") },
		"uppercase":         func(id string) string { return profileBody(id, "app", "Wiki.example", "Wiki.example") },
		"wildcard":          func(id string) string { return profileBody(id, "app", "*.example.com", "*.example.com") },
		"empty label":       func(id string) string { return profileBody(id, "app", "a..b", "a..b") },
		"two SANs":          func(id string) string { return profileBody(id, "app", appName, appName, "b.example") },
		"cn differs":        func(id string) string { return profileBody(id, "app", "other", appName) },
		"ip literal":        func(id string) string { return profileBody(id, "app", "10.0.0.1", "10.0.0.1") },
		"trailing dot name": func(id string) string { return profileBody(id, "app", appName+".", appName+".") },
	} {
		t.Run(label, func(t *testing.T) {
			e := newCredEnv(t)
			iss := e.withAppProfile(t)
			id := e.keyedDrive(t)
			rec := keyedDo(e.h, "", "POST", "/v1/drives/"+id+"/credential", body(id))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status %d, want 400: %s", rec.Code, rec.Body)
			}
			if len(iss.signCalls) != 0 || len(e.issuer.signCalls) != 0 {
				t.Fatal("an issuer was called")
			}
			e.noSideEffects(t, id)
		})
	}
}
