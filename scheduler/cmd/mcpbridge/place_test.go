package mcpbridge

import (
	"strings"
	"testing"

	api "github.com/Work-Fort/Nexus/scheduler/internal/client"
)

// build_submit and job_submit with place: true go to the machine with the most room for the
// job (among those the selector matches), with place and selector taken out, and the answer
// starts with where the job went and why; place with machine is refused; tools/list offers
// place on those two tools only.
func TestBridgePlacesASubmit(t *testing.T) {
	room := func(free string) string {
		return `{"memory":{},"builds":{"free_gib":` + free + `},"models":{"free_gib":` + free + `},"build_slots":2,"pending":{},"job":{"lane":"build","pool":"builds","gib":8}}`
	}
	head := &fakeMCP{name: "head", labels: `,"labels":{"role":"head"}`, claims: room("90")}
	per := &fakeMCP{name: "periph", labels: `,"labels":{"role":"peripheral"}`, claims: room("20")}
	spare := &fakeMCP{name: "spare", labels: `,"labels":{"role":"peripheral"}`, claims: room("30")}
	ms := []api.Machine{{Name: "head", URL: head.server(t).URL}, {Name: "periph", URL: per.server(t).URL}, {Name: "spare", URL: spare.server(t).URL}}
	got := relay(t, ms, "head", initLine,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"build_submit","arguments":{"place":true,"selector":"role=peripheral","profile":"app","ref":"main","repo":"demo","owner":"o","params":{"package":"cli"}}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"job_submit","arguments":{"place":true,"job":{"owner":"o","steps":[]}}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"job_submit","arguments":{"place":true,"machine":"periph","job":{}}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"job_submit","arguments":{"place":false,"job":{"owner":"o"}}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/list"}`,
	)
	content := func(i int) []any { return got[i]["result"].(map[string]any)["content"].([]any) }
	note := func(i int) string { return content(i)[0].(map[string]any)["text"].(string) }
	if !strings.HasPrefix(note(1), "placed on spare: 30 GiB free in builds (claims 8)") || content(1)[1].(map[string]any)["text"] != "answered by spare" {
		t.Errorf("build_submit placed: %v", got[1])
	}
	if len(spare.args) != 1 || spare.args[0] != `{"owner":"o","params":{"package":"cli"},"profile":"app","ref":"main","repo":"demo"}` {
		t.Errorf("the arguments spare got: %v", spare.args)
	}
	if len(per.asked) != 2 || per.asked[0] != `{"build":{"params":{"package":"cli"},"profile":"app","ref":"main","repo":"demo"},"owner":"o"}` {
		t.Errorf("the job periph was asked about: %v", per.asked)
	}
	if !strings.HasPrefix(note(2), "placed on head: 90 GiB free") || len(head.asked) != 1 || head.asked[0] != `{"owner":"o","steps":[]}` {
		t.Errorf("job_submit placed: %v; head asked %v", got[2], head.asked)
	}
	if e := toolErr(got[3]); !strings.Contains(e, "not machine") {
		t.Errorf("place with machine: %q", e)
	}
	if text(got[4]) != "answered by head" || head.args[len(head.args)-1] != `{"job":{"owner":"o"}}` {
		t.Errorf("place false: %v %v", got[4], head.args)
	}
	for _, x := range got[5]["result"].(map[string]any)["tools"].([]any) {
		tool := x.(map[string]any)
		if tool["name"] == "machines" {
			continue
		}
		props := tool["inputSchema"].(map[string]any)["properties"].(map[string]any)
		if props["place"] != nil {
			t.Errorf("tool %v offers place", tool["name"])
		}
	}
	b := &bridge{machines: ms, def: "head"}
	listed := string(b.addMachineTool([]byte(`{"jsonrpc":"2.0","id":7,"result":{"tools":[{"name":"build_submit","inputSchema":{"type":"object"}},{"name":"job_submit","inputSchema":{"type":"object"}}]}}`)))
	if strings.Count(listed, `"place":{"description":"instead of machine: choose the machine with the most room`) != 2 {
		t.Errorf("build_submit and job_submit do not offer place: %s", listed)
	}
}

// With a cluster head in machines.yaml, job_submit and build_submit without a machine go to
// the head; other tools and a named machine keep their routing.
func TestBridgeSubmitsGoToTheHead(t *testing.T) {
	def, h := &fakeMCP{name: "laptop"}, &fakeMCP{name: "head"}
	ms := []api.Machine{{Name: "laptop", URL: def.server(t).URL}, {Name: "head", URL: h.server(t).URL, Head: true}}
	got := relay(t, ms, "laptop", initLine,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"job_submit","arguments":{"job":{"owner":"o","place":{}}}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"build_submit","arguments":{"profile":"app","ref":"main","repo":"demo","owner":"o"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"queue_status","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"job_submit","arguments":{"machine":"laptop","job":{"owner":"o"}}}}`,
	)
	if text(got[1]) != "answered by head" || text(got[2]) != "answered by head" || text(got[3]) != "answered by laptop" || text(got[4]) != "answered by laptop" {
		t.Errorf("routing: %v", got)
	}
}
