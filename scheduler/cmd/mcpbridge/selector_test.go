package mcpbridge

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	api "github.com/Work-Fort/Nexus/scheduler/internal/client"
)

func toolErr(m map[string]any) string {
	r, _ := m["result"].(map[string]any)
	if r == nil || r["isError"] != true {
		return ""
	}
	return r["content"].([]any)[0].(map[string]any)["text"].(string)
}

func TestBridgeRoutesBySelector(t *testing.T) {
	head := &fakeMCP{name: "head", labels: `,"labels":{"role":"head"}`}
	per := &fakeMCP{name: "periph", labels: `,"labels":{"role":"peripheral","link":"usb4"}`}
	per2 := &fakeMCP{name: "spare", labels: `,"labels":{"role":"peripheral"}`}
	hs, ps, p2 := head.server(t), per.server(t), per2.server(t)
	down := httptest.NewServer(nil)
	downURL := down.URL
	down.Close()
	ms := []api.Machine{
		{Name: "head", URL: hs.URL},
		{Name: "periph", URL: ps.URL},
		{Name: "spare", URL: p2.URL},
		{Name: "gone", URL: downURL, Labels: map[string]string{"role": "archive"}},
	}
	call := func(id int, args string) string {
		return `{"jsonrpc":"2.0","id":` + string(rune('0'+id)) + `,"method":"tools/call","params":{"name":"queue_status","arguments":` + args + `}}`
	}
	got := relay(t, ms, "head", initLine,
		call(2, `{"selector":"role=head","x":"1"}`),
		call(3, `{"selector":"link=usb4"}`),
		call(4, `{"selector":"role=peripheral"}`),
		call(5, `{"selector":"role=nothing"}`),
		call(6, `{"selector":"role=head","machine":"head"}`),
		call(7, `{"selector":"role in ("}`),
		call(8, `{"selector":"role=archive"}`),
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"machines","arguments":{"selector":"role!=head,link"}}}`,
	)
	if text(got[1]) != "answered by head" || text(got[2]) != "answered by periph" {
		t.Errorf("routing: %v", got)
	}
	if e := toolErr(got[3]); !strings.Contains(e, "matches 2 machines (periph, spare)") {
		t.Errorf("several: %q", e)
	}
	if e := toolErr(got[4]); !strings.Contains(e, "no machine matches") || !strings.Contains(e, "head [role=head]") {
		t.Errorf("none: %q", e)
	}
	if e := toolErr(got[5]); !strings.Contains(e, "not both") {
		t.Errorf("both: %q", e)
	}
	if e := toolErr(got[6]); !strings.Contains(e, "position") {
		t.Errorf("syntax: %q", e)
	}
	// a machine that is down is judged by the labels in machines.yaml; the call then says it is down
	if got[7]["error"] == nil {
		t.Errorf("a down machine: %v", got[7])
	}
	// the selector is removed before the daemon sees it
	if head.args[0] != `{"x":"1"}` {
		t.Errorf("arguments: %v", head.args)
	}
	var list struct {
		Machines []api.HealthRow `json:"machines"`
	}
	if err := json.Unmarshal([]byte(text(got[8])), &list); err != nil || len(list.Machines) != 1 || list.Machines[0].Name != "periph" {
		t.Errorf("machines with a selector: %v %v", err, text(got[8]))
	}
}

func TestBridgeToolsTakeASelector(t *testing.T) {
	d := &fakeMCP{name: "head"}
	s := d.server(t)
	got := relay(t, []api.Machine{{Name: "head", URL: s.URL}}, "head", initLine, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	for _, x := range got[1]["result"].(map[string]any)["tools"].([]any) {
		props := x.(map[string]any)["inputSchema"].(map[string]any)["properties"].(map[string]any)
		if props["selector"] == nil {
			t.Errorf("no selector argument on %v", x)
		}
	}
}
