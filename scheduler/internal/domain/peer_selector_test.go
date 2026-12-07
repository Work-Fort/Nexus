package domain_test

import (
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func TestResolvePeer(t *testing.T) {
	peers := []domain.PeerLabels{
		{Name: "a", Labels: map[string]string{"role": "peripheral", "link": "usb4"}},
		{Name: "b", Labels: map[string]string{"role": "peripheral"}},
		{Name: "c"},
	}
	for _, c := range []struct {
		sel, peer, code, detail string
	}{
		{"link=usb4", "a", "", ""},
		{"role=peripheral,link", "a", "", ""},
		{"role=peripheral,!link", "b", "", ""},
		{"role!=peripheral", "c", "", ""}, // a peer without the key matches !=
		{"role=peripheral", "", domain.CodeWorkerAmbiguousPeer, "a, b"},
		{"role notin (x)", "", domain.CodeWorkerAmbiguousPeer, "a, b, c"},
		{"role=head", "", domain.CodeWorkerNoPeer, "a [link=usb4,role=peripheral], b [role=peripheral], c []"},
		{"role in (", "", domain.CodeWorkerNoPeer, "position"},
	} {
		peer, code, detail := domain.ResolvePeer(c.sel, peers)
		if peer != c.peer || code != c.code || !strings.Contains(detail, c.detail) {
			t.Errorf("%q: got %q %q %q", c.sel, peer, code, detail)
		}
	}
	if _, code, detail := domain.ResolvePeer("role=x", nil); code != domain.CodeWorkerNoPeer || !strings.Contains(detail, "no peer has a link address") {
		t.Errorf("no peers: %q %q", code, detail)
	}
}

func TestWorkerLinkSelector(t *testing.T) {
	ok := &domain.WorkerLink{PeerSelector: "role=peripheral", Engine: "rpc-worker", Port: 50052}
	if err := ok.Validate(); err != nil {
		t.Error(err)
	}
	for _, c := range []struct {
		w    domain.WorkerLink
		want string
	}{
		{domain.WorkerLink{Peer: "p", PeerSelector: "role=x", Engine: "rpc-worker", Port: 1}, "give one"},
		{domain.WorkerLink{Engine: "rpc-worker", Port: 1}, "peer_selector"},
		{domain.WorkerLink{PeerSelector: "role in (", Engine: "rpc-worker", Port: 1}, "position"},
	} {
		if err := c.w.Validate(); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: %v", c.w, err)
		}
	}
}
