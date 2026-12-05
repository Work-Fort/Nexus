package cmd

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// placeServer answers /v1/queue with its labels and POST /v1/claims with free GiB in builds,
// and takes a submitted job.
func placeServer(t *testing.T, name, labels, free string) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/claims":
			_, _ = w.Write([]byte(`{"machine":"` + name + `","memory":{},"builds":{"free_gib":` + free + `},"build_slots":1,"pending":{},"job":{"lane":"build","pool":"builds","gib":8}}`))
		case "/v1/jobs":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"on-` + name + `","priority":0}`))
		default:
			_, _ = w.Write([]byte(`{"machine":"` + name + `","installed":"baseline","counts":{},"labels":` + labels + `}`))
		}
	}))
	t.Cleanup(s.Close)
	return s
}

// --place chooses among every machine of machines.yaml, or those -l matches; it does not go
// with --machine or --url, and needs machines.yaml.
func TestPlaceCandidates(t *testing.T) {
	head := placeServer(t, "head", `{"role":"head"}`, "90")
	p1 := placeServer(t, "periph", `{"role":"peripheral"}`, "20")
	p2 := placeServer(t, "spare", `{"role":"peripheral"}`, "30")
	yaml := "default: head\nmachines:\n  - {name: head, url: " + head.URL + "}\n  - {name: periph, url: " + p1.URL + "}\n  - {name: spare, url: " + p2.URL + "}\n"
	env := map[string]string{"machines": yaml}
	build := []string{"build", "app", "main", "--repo", "demo", "--place"}
	if out, err := runRoot(t, env, build...); err != nil || !strings.Contains(out, "placed on head") || !strings.Contains(out, "queued build on-head") {
		t.Errorf("every machine: %v\n%s", err, out)
	}
	if out, err := runRoot(t, env, append([]string{"-l", "role=peripheral"}, build...)...); err != nil || !strings.Contains(out, "placed on spare: 30 GiB free") || !strings.Contains(out, "queued build on-spare") {
		t.Errorf("-l role=peripheral: %v\n%s", err, out)
	}
	if _, err := runRoot(t, env, append([]string{"--machine", "head"}, build...)...); err == nil || !strings.Contains(err.Error(), "not --machine or --url") {
		t.Errorf("--place with --machine: %v", err)
	}
	if _, err := runRoot(t, map[string]string{}, build...); err == nil || !strings.Contains(err.Error(), "needs machines.yaml") {
		t.Errorf("--place without machines.yaml: %v", err)
	}
}
