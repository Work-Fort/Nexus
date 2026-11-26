// Package mcpbridge is the "nexus mcp" subcommand: a stdio-to-HTTP relay between an MCP
// client and the daemon's /mcp endpoint. It holds no tool logic: every tool runs in a daemon.
// With a list of machines (machines.yaml) it serves them all: it adds an optional "machine"
// argument to every tool, routes each call to that machine's daemon (the default machine
// when it is left out) and answers the "machines" tool itself.
package mcpbridge

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	api "nexus/internal/client"
	"nexus/internal/labels"
)

// NewCmd returns the mcp subcommand. base yields the daemon's base URL; listed the machines
// of machines.yaml; current the name of the machine the bridge was asked for ("" when it was
// given a URL, or no list exists: the bridge then serves that one daemon as before).
func NewCmd(base func() string, listed func() *api.Machines, current func() string) *cobra.Command {
	return &cobra.Command{
		Use:   "mcp",
		Short: "MCP bridge: relay MCP over stdio to the daemon, or to every machine of machines.yaml",
		Long:  "Reads MCP (JSON-RPC, one message per line) from standard input, forwards each message to a daemon's /mcp endpoint, and writes the answers to standard output. With machines.yaml listing machines, one bridge serves them all: every tool takes an optional machine argument (the default machine when left out) and a machines tool lists them with their health. Without it, the daemon's URL comes from --url, NEXUS_URL or the configuration.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if m := listed(); m != nil && len(m.Machines) > 0 && current() != "" {
				return RelayMachines(cmd.Context(), os.Stdin, os.Stdout, m.Machines, current())
			}
			return Relay(cmd.Context(), os.Stdin, os.Stdout, base()+"/mcp")
		},
	}
}

// Relay forwards messages to one daemon until in ends.
func Relay(ctx context.Context, in io.Reader, out io.Writer, url string) error {
	return RelayMachines(ctx, in, out, []api.Machine{{URL: strings.TrimSuffix(url, "/mcp")}}, "")
}

// session is one daemon's MCP session.
type session struct {
	id, protocol string
	ready        bool
}

type bridge struct {
	hc       *http.Client
	machines []api.Machine
	def      string // "" for a single anonymous daemon: no routing, no extra tool
	sessions map[string]*session
	initMsg  []byte // the client's initialize request, replayed to a machine met later
	ctx      context.Context
}

func (b *bridge) multi() bool { return b.def != "" }

func (b *bridge) find(name string) (api.Machine, bool) {
	if name == "" {
		name = b.def
	}
	for _, m := range b.machines {
		if m.Name == name {
			return m, true
		}
	}
	return api.Machine{}, false
}

func (b *bridge) names() string {
	n := make([]string, 0, len(b.machines))
	for _, m := range b.machines {
		n = append(n, m.Name)
	}
	return strings.Join(n, ", ")
}

// post sends one message to a machine and returns the messages it answers with, and the
// HTTP status when nothing came back.
func (b *bridge) post(m api.Machine, line []byte, method string) (msgs [][]byte, status string, err error) {
	s := b.sessions[m.Name]
	if s == nil {
		s = &session{}
		b.sessions[m.Name] = s
	}
	req, err := http.NewRequestWithContext(b.ctx, http.MethodPost, m.URL+"/mcp", bytes.NewReader(line))
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if s.id != "" {
		req.Header.Set("Mcp-Session-Id", s.id)
	}
	if s.protocol != "" {
		req.Header.Set("Mcp-Protocol-Version", s.protocol)
	}
	resp, err := b.hc.Do(req)
	if err != nil {
		return nil, "", api.Explain(m.URL, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if id := resp.Header.Get("Mcp-Session-Id"); id != "" {
		s.id = id
	}
	handle := func(msg []byte) {
		if len(bytes.TrimSpace(msg)) == 0 {
			return
		}
		if method == "initialize" {
			var init struct {
				Result struct {
					ProtocolVersion string `json:"protocolVersion"`
				} `json:"result"`
			}
			if json.Unmarshal(msg, &init) == nil && init.Result.ProtocolVersion != "" {
				s.protocol = init.Result.ProtocolVersion
			}
		}
		msgs = append(msgs, msg)
	}
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		ev := bufio.NewScanner(resp.Body)
		ev.Buffer(make([]byte, 0, 64*1024), 64<<20)
		for ev.Scan() {
			if data, ok := strings.CutPrefix(ev.Text(), "data:"); ok {
				handle([]byte(data))
			}
		}
	} else {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		if json.Valid(body) {
			handle(body)
		}
	}
	if len(msgs) == 0 && resp.StatusCode >= 400 {
		status = resp.Status
	}
	return msgs, status, nil
}

// ensure starts the session of a machine the client did not initialize: it replays the
// client's initialize request and the initialized notification, and drops the answers.
func (b *bridge) ensure(m api.Machine) error {
	s := b.sessions[m.Name]
	if s != nil && s.ready {
		return nil
	}
	if len(b.initMsg) > 0 {
		if _, st, err := b.post(m, b.initMsg, "initialize"); err != nil {
			return err
		} else if st != "" {
			return fmt.Errorf("the nexus daemon of %s refused the request (HTTP %s)", m.Name, st)
		}
		_, _, _ = b.post(m, []byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`), "notifications/initialized")
	}
	b.sessions[m.Name].ready = true
	return nil
}

// RelayMachines forwards messages until in ends. With def == "" there is one daemon and no
// routing; otherwise tools are routed by their machine argument.
func RelayMachines(ctx context.Context, in io.Reader, out io.Writer, machines []api.Machine, def string) error {
	b := &bridge{
		// a few seconds to connect; a tool call may wait (queue_wait: up to 50 s)
		hc:       &http.Client{Timeout: 2 * time.Minute, Transport: api.Transport(api.SystemResolver())},
		machines: machines, def: def, sessions: map[string]*session{}, ctx: ctx,
	}
	w := bufio.NewWriter(out)
	write := func(msg []byte) {
		var compact bytes.Buffer
		if json.Compact(&compact, msg) == nil {
			msg = compact.Bytes()
		}
		_, _ = w.Write(msg)
		_ = w.WriteByte('\n')
		_ = w.Flush()
	}
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 0, 64*1024), 8<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var head struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		_ = json.Unmarshal(line, &head)
		reply := func(result any) {
			rb, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": head.ID, "result": result})
			write(rb)
		}
		fail := func(text string) {
			if len(head.ID) == 0 || head.Method == "" {
				return // a notification or a response: nothing to answer
			}
			rb, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": head.ID, "error": map[string]any{"code": -32000, "message": text}})
			write(rb)
		}
		toolError := func(text string) {
			reply(map[string]any{"isError": true, "content": []map[string]any{{"type": "text", "text": text}}})
		}

		target, _ := b.find("")
		send := line
		isTools := false
		if b.multi() {
			switch head.Method {
			case "initialize":
				b.initMsg = append([]byte(nil), line...)
				b.sessions = map[string]*session{}
			case "tools/list":
				isTools = true
			case "tools/call":
				var call struct {
					Name      string          `json:"name"`
					Arguments json.RawMessage `json:"arguments"`
				}
				if json.Unmarshal(head.Params, &call) != nil {
					break
				}
				if call.Name == "machines" {
					rows := api.Health(ctx, b.machines, b.def)
					var margs struct {
						Selector string `json:"selector"`
					}
					_ = json.Unmarshal(call.Arguments, &margs)
					if margs.Selector != "" {
						sel, err := labels.Parse(margs.Selector)
						if err != nil {
							toolError(err.Error())
							continue
						}
						kept := make([]api.HealthRow, 0, len(rows))
						for _, r := range rows {
							if sel.Matches(labels.Set(r.Labels)) {
								kept = append(kept, r)
							}
						}
						rows = kept
					}
					text, _ := json.MarshalIndent(map[string]any{"machines": rows}, "", "  ")
					reply(map[string]any{"content": []map[string]any{{"type": "text", "text": string(text)}}})
					continue
				}
				var args map[string]json.RawMessage
				_ = json.Unmarshal(call.Arguments, &args)
				rawMachine, hasMachine := args["machine"]
				rawSelector, hasSelector := args["selector"]
				if hasMachine && hasSelector {
					toolError("use machine or selector, not both")
					continue
				}
				if hasMachine || hasSelector {
					if hasSelector {
						var text string
						if json.Unmarshal(rawSelector, &text) != nil || text == "" {
							toolError("selector must be a non-empty string in Kubernetes label selector syntax, for example role=head")
							continue
						}
						found, err := api.SelectMachines(ctx, b.machines, text)
						if err == nil {
							target, err = api.OneMachine(found, text)
						}
						if err != nil {
							toolError(err.Error())
							continue
						}
						delete(args, "selector")
					} else {
						var name string
						if json.Unmarshal(rawMachine, &name) != nil {
							toolError("machine must be a string: one of " + b.names())
							continue
						}
						m, ok := b.find(name)
						if !ok {
							toolError(fmt.Sprintf("no machine %q (known: %s); the machines tool lists them with their health", name, b.names()))
							continue
						}
						target = m
						delete(args, "machine")
					}
					var doc map[string]json.RawMessage
					_ = json.Unmarshal(line, &doc)
					var params map[string]json.RawMessage
					_ = json.Unmarshal(head.Params, &params)
					params["arguments"], _ = json.Marshal(args)
					doc["params"], _ = json.Marshal(params)
					send, _ = json.Marshal(doc)
				}
			}
			if head.Method != "initialize" && target.Name != b.def {
				if err := b.ensure(target); err != nil {
					fail(err.Error())
					continue
				}
			}
		}

		msgs, status, err := b.post(target, send, head.Method)
		if err != nil {
			fail(err.Error())
			continue
		}
		if head.Method == "initialize" && b.multi() {
			b.sessions[target.Name].ready = true
		}
		for _, m := range msgs {
			if isTools {
				m = b.addMachineTool(m)
			}
			write(m)
		}
		if len(msgs) == 0 && status != "" {
			fail("the nexus daemon refused the request (HTTP " + status + ")")
		}
	}
	return sc.Err()
}

// addMachineTool adds the optional machine argument to every tool of a tools/list answer
// and the machines tool.
func (b *bridge) addMachineTool(msg []byte) []byte {
	var doc map[string]json.RawMessage
	if json.Unmarshal(msg, &doc) != nil || doc["result"] == nil {
		return msg
	}
	var result map[string]json.RawMessage
	var tools []map[string]any
	if json.Unmarshal(doc["result"], &result) != nil || json.Unmarshal(result["tools"], &tools) != nil {
		return msg
	}
	prop := map[string]any{"type": "string", "description": fmt.Sprintf("the machine to run this on, one of: %s (default %s)", b.names(), b.def)}
	selProp := map[string]any{"type": "string", "description": "instead of machine: pick the machine by its labels (Kubernetes label selector syntax, for example role=head or role in (head,spare), comma for AND); it must match exactly one machine. The machines tool shows each machine's labels."}
	for _, t := range tools {
		schema, _ := t["inputSchema"].(map[string]any)
		if schema == nil {
			schema = map[string]any{"type": "object"}
		}
		props, _ := schema["properties"].(map[string]any)
		if props == nil {
			props = map[string]any{}
		}
		props["machine"] = prop
		props["selector"] = selProp
		schema["properties"] = props
		t["inputSchema"] = schema
	}
	tools = append(tools, map[string]any{
		"name":        "machines",
		"description": "List the machines this bridge serves with their labels, health (up or down), the queue state and the daemon version. Every other tool takes an optional machine argument, or a selector that matches one machine by its labels. The optional selector here lists only the machines that match.",
		"inputSchema": map[string]any{"type": "object", "properties": map[string]any{"selector": map[string]any{"type": "string", "description": "only the machines whose labels match (Kubernetes label selector syntax)"}}},
		"annotations": map[string]any{"readOnlyHint": true},
	})
	result["tools"], _ = json.Marshal(tools)
	doc["result"], _ = json.Marshal(result)
	out, err := json.Marshal(doc)
	if err != nil {
		return msg
	}
	return out
}
