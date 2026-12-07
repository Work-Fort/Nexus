package mcpbridge

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	api "github.com/Work-Fort/Nexus/scheduler/internal/client"
)

// fakeMCP is a daemon's /mcp endpoint with one tool, queue_status, that says who answered.
type fakeMCP struct {
	name   string
	mu     sync.Mutex
	seen   []string // methods received
	inited int
	args   []string // the arguments of the calls received
	labels string   // the labels member of its queue, as JSON ("" for none)
	claims string   // its answer to POST /v1/claims ("" answers 404)
	asked  []string // the job documents POST /v1/claims was asked about
}

func (f *fakeMCP) server(t *testing.T) *httptest.Server {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/claims" {
			b, _ := io.ReadAll(r.Body)
			f.mu.Lock()
			f.asked = append(f.asked, string(b))
			f.mu.Unlock()
			if f.claims == "" {
				http.NotFound(w, r)
				return
			}
			_, _ = io.WriteString(w, f.claims)
			return
		}
		if r.URL.Path == "/v1/queue" {
			_, _ = io.WriteString(w, `{"machine":"`+f.name+`","installed":"baseline","version":"v9","counts":{}`+f.labels+`}`)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var m struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Arguments json.RawMessage `json:"arguments"`
			} `json:"params"`
		}
		_ = json.Unmarshal(body, &m)
		f.mu.Lock()
		f.seen = append(f.seen, m.Method)
		f.mu.Unlock()
		w.Header().Set("Mcp-Session-Id", "sess-"+f.name)
		switch m.Method {
		case "initialize":
			f.mu.Lock()
			f.inited++
			f.mu.Unlock()
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(m.ID)+`,"result":{"protocolVersion":"2025-03-26"}}`)
		case "tools/list":
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(m.ID)+`,"result":{"tools":[{"name":"queue_status","description":"d","inputSchema":{"type":"object","properties":{"x":{"type":"string"}}}},{"name":"bare","inputSchema":null}]}}`)
		case "tools/call":
			f.mu.Lock()
			f.args = append(f.args, string(m.Params.Arguments))
			f.mu.Unlock()
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(m.ID)+`,"result":{"content":[{"type":"text","text":"answered by `+f.name+`"}]}}`)
		default:
			w.WriteHeader(http.StatusAccepted)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func relay(t *testing.T, ms []api.Machine, def string, lines ...string) []map[string]any {
	t.Helper()
	var out bytes.Buffer
	if err := RelayMachines(context.Background(), strings.NewReader(strings.Join(lines, "\n")+"\n"), &out, ms, def); err != nil {
		t.Fatal(err)
	}
	var msgs []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("not JSON: %q", l)
		}
		msgs = append(msgs, m)
	}
	return msgs
}

func text(m map[string]any) string {
	r := m["result"].(map[string]any)
	return r["content"].([]any)[0].(map[string]any)["text"].(string)
}

const initLine = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`

func TestBridgeRoutesByMachineArgument(t *testing.T) {
	head, per := &fakeMCP{name: "head"}, &fakeMCP{name: "periph"}
	hs, ps := head.server(t), per.server(t)
	ms := []api.Machine{{Name: "head", URL: hs.URL}, {Name: "periph", URL: ps.URL}}
	got := relay(t, ms, "head", initLine,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"queue_status","arguments":{"x":"1"}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"queue_status","arguments":{"machine":"periph","x":"2"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"queue_status","arguments":{"machine":"nope"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"queue_status","arguments":{"machine":"head"}}}`,
	)
	if len(got) != 5 {
		t.Fatalf("answers: %v", got)
	}
	if text(got[1]) != "answered by head" || text(got[2]) != "answered by periph" || text(got[4]) != "answered by head" {
		t.Errorf("routing: %v", got)
	}
	if r := got[3]["result"].(map[string]any); r["isError"] != true || !strings.Contains(r["content"].([]any)[0].(map[string]any)["text"].(string), "known: head, periph") {
		t.Errorf("unknown machine: %v", got[3])
	}
	// the machine argument is removed before the daemon sees it; the other arguments stay
	if per.args[0] != `{"x":"2"}` || head.args[0] != `{"x":"1"}` {
		t.Errorf("arguments: periph %v head %v", per.args, head.args)
	}
	// the second machine was initialized once, behind the client's back
	if per.inited != 1 || head.inited != 1 {
		t.Errorf("initialize: head %d periph %d", head.inited, per.inited)
	}
}

func TestBridgeToolsListAndMachinesTool(t *testing.T) {
	head, per := &fakeMCP{name: "head"}, &fakeMCP{name: "periph"}
	hs, ps := head.server(t), per.server(t)
	down := httptest.NewServer(nil)
	downURL := down.URL
	down.Close()
	_ = ps
	ms := []api.Machine{{Name: "head", URL: hs.URL}, {Name: "periph", URL: ps.URL}, {Name: "gone", URL: downURL}}
	got := relay(t, ms, "head", initLine,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"machines","arguments":{}}}`,
	)
	tools := got[1]["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 3 {
		t.Fatalf("tools: %v", tools)
	}
	for _, x := range tools[:2] {
		props := x.(map[string]any)["inputSchema"].(map[string]any)["properties"].(map[string]any)
		if props["machine"] == nil {
			t.Errorf("no machine argument on %v", x)
		}
	}
	if tools[2].(map[string]any)["name"] != "machines" {
		t.Errorf("last tool: %v", tools[2])
	}
	var list struct {
		Machines []api.HealthRow `json:"machines"`
	}
	if err := json.Unmarshal([]byte(text(got[2])), &list); err != nil || len(list.Machines) != 3 {
		t.Fatalf("machines: %v %v", err, text(got[2]))
	}
	byName := map[string]api.HealthRow{}
	for _, r := range list.Machines {
		byName[r.Name] = r
	}
	if byName["head"].Health != "up" || !byName["head"].Default || byName["periph"].Machine != "periph" ||
		!strings.HasPrefix(byName["gone"].Health, "down: ") || byName["head"].Version != "v9" {
		t.Errorf("health: %+v", list.Machines)
	}
}

func TestBridgeADownMachineIsAToolErrorNotACrash(t *testing.T) {
	head := &fakeMCP{name: "head"}
	hs := head.server(t)
	down := httptest.NewServer(nil)
	downURL := down.URL
	down.Close()
	ms := []api.Machine{{Name: "head", URL: hs.URL}, {Name: "gone", URL: downURL}}
	got := relay(t, ms, "head", initLine,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"queue_status","arguments":{"machine":"gone"}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"queue_status","arguments":{}}}`)
	if got[1]["error"] == nil || text(got[2]) != "answered by head" {
		t.Errorf("%v", got)
	}
}

func TestSingleDaemonRelayIsUnchanged(t *testing.T) {
	d := &fakeMCP{name: "solo"}
	s := d.server(t)
	var out bytes.Buffer
	in := initLine + "\n" + `{"jsonrpc":"2.0","id":2,"method":"tools/list"}` + "\n"
	if err := Relay(context.Background(), strings.NewReader(in), &out, s.URL+"/mcp"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), `"machines"`) || strings.Contains(out.String(), `"machine":{`) {
		t.Errorf("a single daemon's tools must be left alone: %s", out.String())
	}
}
