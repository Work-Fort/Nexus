package service

import "testing"

func TestAttachUnitPassesCloudUnits(t *testing.T) {
	for in, want := range map[string]string{
		"nexus-step-x.service": "nexus-step-x.service",
		"cloud:p/nexus-a-b#1":  "cloud:p/nexus-a-b#1",
		"nexus-step-x":         "",
	} {
		if got := attachUnit(in); got != want {
			t.Errorf("attachUnit(%q) = %q, want %q", in, got, want)
		}
	}
}
