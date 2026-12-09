package service

import (
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

// Which containers a daemon may sweep: its own, the older ones of its own engines that carry no
// instance label (an upgrade), and never another daemon's or another configuration's.
func TestContainerOwnership(t *testing.T) {
	t.Parallel()
	p := testkit.Policy(0)
	own := domain.EngineLlamaServer
	for _, c := range []struct {
		name    string
		c       domain.EngineContainer
		noAdopt bool
		want    bool
	}{
		{"labelled with this instance", domain.EngineContainer{Engine: own, Instance: "box"}, false, true},
		{"an old container of my engine, no instance label (after an upgrade)", domain.EngineContainer{Engine: own}, false, true},
		{"another instance's container", domain.EngineContainer{Engine: own, Instance: "other"}, false, false},
		{"another instance's, adoption off", domain.EngineContainer{Engine: own, Instance: "other"}, true, false},
		{"an unlabeled container of an engine not in my configuration", domain.EngineContainer{Engine: "not-mine"}, false, false},
		{"an unlabeled container of my engine, adoption off", domain.EngineContainer{Engine: own}, true, false},
	} {
		if got := ownsLabels(c.c, "box", c.noAdopt, p); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
