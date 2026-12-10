// SPDX-License-Identifier: Apache-2.0
package config

import "testing"

func TestModelFetchReentrantDefault(t *testing.T) {
	doc := `
listen: ["127.0.0.1:8377"]
machine:
  name: node-a
  kind: fake
  fake_root: /tmp/fake
server:
  base_url: "http://127.0.0.1:8080"
baseline:
  unit_sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
results_root: /tmp/results
tools:
  model_fetch:
    argv: ["/usr/bin/hf"]
  custom_dl:
    argv: ["/usr/bin/aria2c"]
    reentrant: true
  opt_out_fetch:
    argv: ["/usr/bin/curl"]
    reentrant: false
`
	pol := load(t, doc).Policy()
	if mf := pol.Tools["model_fetch"]; !mf.Reentrant || !mf.Resumable {
		t.Fatalf("model_fetch should default Reentrant=true and Resumable=true, got %+v", mf)
	}
	if cd := pol.Tools["custom_dl"]; !cd.Reentrant || !cd.Resumable {
		t.Fatalf("custom_dl with reentrant=true should set Reentrant=true and Resumable=true, got %+v", cd)
	}
	if oo := pol.Tools["opt_out_fetch"]; oo.Reentrant || oo.Resumable {
		t.Fatalf("opt_out_fetch with reentrant=false should not be reentrant, got %+v", oo)
	}
}
