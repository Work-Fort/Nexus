// SPDX-License-Identifier: Apache-2.0
package config

import "testing"

func TestGetCredentialIssuerProfiles(t *testing.T) {
	clearEnv(t)
	loadVM(t, `
enrollment:
  issuer-profiles:
    zeta:
      type: starport
      url: https://starport.example
      client_cert: /etc/nexus/node.crt
      client_key: /etc/nexus/node.key
      ca-cert: /etc/nexus/starport-ca.crt
      trust-bundle: /etc/nexus/app-roots.pem
    app:
      type: starport
      url: https://starport.example
      client-cert: /a.crt
      client-key: /a.key
      trust_bundle: /t.pem
`)
	got, err := GetCredentialIssuerProfiles()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Name != "app" || got[1].Name != "zeta" {
		t.Fatalf("profiles = %+v", got)
	}
	want := CredentialIssuerProfileConfig{Name: "zeta", Type: "starport", URL: "https://starport.example",
		ClientCert: "/etc/nexus/node.crt", ClientKey: "/etc/nexus/node.key", CACert: "/etc/nexus/starport-ca.crt",
		TrustBundle: "/etc/nexus/app-roots.pem"}
	if got[1] != want {
		t.Fatalf("zeta = %+v, want %+v", got[1], want)
	}
	if got[0].ClientCert != "/a.crt" || got[0].ClientKey != "/a.key" || got[0].TrustBundle != "/t.pem" || got[0].CACert != "" {
		t.Fatalf("app = %+v", got[0])
	}
}

func TestGetCredentialIssuerProfilesNone(t *testing.T) {
	clearEnv(t)
	loadVM(t, "vm-enabled: true\n")
	got, err := GetCredentialIssuerProfiles()
	if err != nil || len(got) != 0 {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestGetCredentialIssuerProfilesUnknownType(t *testing.T) {
	clearEnv(t)
	loadVM(t, `
enrollment:
  issuer-profiles:
    app:
      type: hive
      url: https://x.example
`)
	if _, err := GetCredentialIssuerProfiles(); err == nil {
		t.Fatal("accepted an unsupported type")
	}
}
