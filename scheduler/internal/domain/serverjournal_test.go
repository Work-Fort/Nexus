package domain

import (
	"testing"
	"time"
)

// A machine time gets its zone for the record, and the record's time gives back the
// machine's own wall time for the next command.
func TestServerJournalStamps(t *testing.T) {
	got := StampRFC3339("2030-05-04 10:00:07", "+02:00")
	if got != "2030-05-04T10:00:07+02:00" {
		t.Errorf("rfc: %s", got)
	}
	back, err := StampFromRFC3339(got)
	if err != nil || back != "2030-05-04 10:00:07" { // not converted to UTC
		t.Errorf("back: %q %v", back, err)
	}
	if _, err := StampFromRFC3339("2030-05-04 10:00:07"); err == nil {
		t.Error("a time without a zone was accepted")
	}
	if next, err := StampAdd("2030-05-04 23:59:59", time.Second); err != nil || next != "2030-05-05 00:00:00" {
		t.Errorf("add: %q %v", next, err)
	}
	r := &ServerJournalRecord{}
	if r.Closed() {
		t.Error("an open window is closed")
	}
	r.Error = "journal_failed"
	if !r.Closed() {
		t.Error("a failed capture is open")
	}
}
