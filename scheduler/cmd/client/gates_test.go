package client

import (
	"reflect"
	"testing"
	"time"
)

func TestGateLines(t *testing.T) {
	if got := GateLines([]byte(`{"spec":{"steps":[{}]},"run":{}}`)); got != nil {
		t.Errorf("a job without gates: %v", got)
	}
	job := `{"spec":{"start_when":"peers['p'].up","steps":[{"skip_when":"machine.name == 'x'","pass_when":"result.spans > 0"},{"pass_when":"true"}]},
	 "run":{"steps":[{"name":"01-a","skip_result":"false","pass_result":"error: no such key: spans"},{"name":"02-b"}]},
	 "start_wait":{"since":"2026-01-05T10:42:00Z","error":""}}`
	want := []string{
		"start_when: peers['p'].up · waiting since 10:42 (it is false)",
		"step 01-a skip_when: machine.name == 'x' → false",
		"step 01-a pass_when: result.spans > 0 → error: no such key: spans",
		"step 02-b pass_when: true → not evaluated",
	}
	if got := gateLinesAt([]byte(job), time.UTC); !reflect.DeepEqual(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
}
