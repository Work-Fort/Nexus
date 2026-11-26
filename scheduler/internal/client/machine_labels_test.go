package client

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMachinesFileLabels(t *testing.T) {
	m, err := LoadMachines(writeMachines(t, "machines:\n  - {name: a, url: \"http://a:1\", labels: {role: head, link: usb4}}\n"))
	if err != nil || m.Machines[0].Labels["role"] != "head" {
		t.Fatalf("%v %+v", err, m)
	}
	if _, err := LoadMachines(writeMachines(t, "machines:\n  - {name: a, url: \"http://a:1\", labels: {role: \"bad value\"}}\n")); err == nil || !strings.Contains(err.Error(), "machine \"a\"") {
		t.Errorf("a bad label: %v", err)
	}
}

// The daemon's own labels win, key by key; the file's labels fill what it does not say and
// stand alone for a daemon that does not answer.
func TestHealthLabels(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"machine":"m","installed":"baseline","labels":{"role":"peripheral","gen":"2"}}`))
	}))
	defer up.Close()
	dead := httptest.NewServer(nil)
	deadURL := dead.URL
	dead.Close()
	rows := Health(context.Background(), []Machine{
		{Name: "up", URL: up.URL, Labels: map[string]string{"role": "head", "rack": "a1"}},
		{Name: "gone", URL: deadURL, Labels: map[string]string{"role": "head"}},
	}, "")
	if got := rows[0].Labels; got["role"] != "peripheral" || got["gen"] != "2" || got["rack"] != "a1" {
		t.Errorf("up: %v", got)
	}
	if got := rows[1].Labels; got["role"] != "head" || !strings.HasPrefix(rows[1].Health, "down") {
		t.Errorf("down: %v %s", got, rows[1].Health)
	}
}
