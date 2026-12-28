// SPDX-License-Identifier: Apache-2.0

package vsockinference

import (
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
)

// Offline interop: Adjutant-shaped guest payloads, as its openai-loop and responses-loop
// serialise them, through the real Server.

const (
	chatRoute      = "/v1/chat/completions"
	responsesRoute = "/v1/responses"
)

const schemaJSON = `{"type":"object","properties":{"command":{"type":"string"}},"required":["command"],"additionalProperties":false}`

const chatTools = `"tools":[{"type":"function","function":{"name":"bash","description":"Run a command","parameters":` + schemaJSON + `}}],"tool_choice":"auto"`

const responsesTools = `"tools":[{"type":"function","name":"bash","description":"Run a command","parameters":` + schemaJSON + `,"strict":false}],"tool_choice":"auto"`

const chatSystem = `{"role":"system","content":"You are Adjutant."},{"role":"user","content":"List the files."}`

var chatTurns = []struct{ name, body string }{
	{"first turn", `{"model":"m1","messages":[` + chatSystem + `],` + chatTools +
		`,"stream":true,"stream_options":{"include_usage":true},"max_tokens":40}`},
	{"after tool result", `{"model":"m1","messages":[` + chatSystem + `,
		{"role":"assistant","content":null,"reasoning_content":"Use ls.","tool_calls":[{"id":"call_1","type":"function","function":{"name":"bash","arguments":"{\"command\":\"ls\"}"}}]},
		{"role":"tool","tool_call_id":"call_1","content":"a.go\nb.go"}],` + chatTools +
		`,"stream":true,"stream_options":{"include_usage":true},"max_tokens":40}`},
	{"compaction", `{"model":"m1","messages":[{"role":"system","content":"Summarise the conversation."},
		{"role":"user","content":[{"type":"text","text":"transcript"},{"type":"image_url","image_url":{"url":"data:image/png;base64,AAAA","detail":"low"}}]}],
		"stream":true,"stream_options":{"include_usage":true},"max_tokens":40}`},
}

const userItem = `{"type":"message","role":"user","content":[{"type":"input_text","text":"List the files."}]}`

const responsesTail = `,"stream":true,"store":false,"max_output_tokens":40,"reasoning":{"effort":"medium","summary":"auto"}}`

var responsesTurns = []struct{ name, body string }{
	{"first turn", `{"model":"m1","instructions":"You are Adjutant.","input":[` + userItem + `],` + responsesTools + responsesTail},
	{"after tool result", `{"model":"m1","instructions":"You are Adjutant.","input":[` + userItem + `,
		{"type":"reasoning","summary":[{"type":"summary_text","text":"Use ls."}],"content":[{"type":"reasoning_text","text":"ls"}]},
		{"type":"message","status":"completed","role":"assistant","content":[{"type":"output_text","text":"Listing.","annotations":[]}]},
		{"type":"function_call","status":"completed","call_id":"call_1","name":"bash","arguments":"{\"command\":\"ls\"}"},
		{"type":"function_call_output","call_id":"call_1","output":"a.go\nb.go"},
		{"type":"function_call","call_id":"call_2","name":"bash","arguments":"{}"},
		{"type":"function_call_output","call_id":"call_2","output":[{"type":"input_text","text":"shot"},{"type":"input_image","image_url":"data:image/png;base64,AAAA"}]}],` +
		responsesTools + responsesTail},
	{"compaction", `{"model":"m1","instructions":"Summarise the conversation.","input":[` + userItem + `]` + responsesTail},
}

// interopFixture serves route with room for several realistic requests.
func interopFixture(t *testing.T, route string, h http.HandlerFunc) *fixture {
	t.Helper()
	return newFixtureWith(t, h, func(c *Config, g *fakeGrant) {
		c.Ceiling.Route, g.g.Route = route, route
		c.Ceiling.MaxRequestBytes = 64 << 10
		g.g.RequestBudget, g.g.TokenBudget = 10, 1000
	})
}

func TestGuestInteropAccepted(t *testing.T) {
	for _, tc := range []struct {
		route string
		turns []struct{ name, body string }
	}{{chatRoute, chatTurns}, {responsesRoute, responsesTurns}} {
		t.Run(tc.route, func(t *testing.T) {
			var mu sync.Mutex
			var forwarded []string
			f := interopFixture(t, tc.route, func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				mu.Lock()
				forwarded = append(forwarded, string(b))
				mu.Unlock()
				okUpstream(w, r)
			})
			for i, turn := range tc.turns {
				if code := f.raw(t, post(tc.route, "vsock.local", turn.body)); code != http.StatusOK {
					t.Fatalf("%s: %d", turn.name, code)
				}
				f.grant.mu.Lock()
				used, requests := f.grant.g.TokensUsed, f.grant.g.RequestsUsed
				f.grant.mu.Unlock()
				if used != 40*(i+1) || requests != i+1 {
					t.Fatalf("%s: charged %d tokens over %d requests", turn.name, used, requests)
				}
			}
			mu.Lock()
			defer mu.Unlock()
			for i, b := range forwarded {
				_, want, err := strictJSONObject([]byte(tc.turns[i].body))
				if err != nil || b != string(want) {
					t.Fatalf("%s: forwarded body is not the canonical request: %s", tc.turns[i].name, b)
				}
			}
		})
	}
}

func TestGuestInteropRefused(t *testing.T) {
	chat := func(extra string) string {
		return `{"model":"m1","max_tokens":10,"messages":[]` + extra + `}`
	}
	chatMsg := func(msg string) string { return `{"model":"m1","max_tokens":10,"messages":[` + msg + `]}` }
	resp := func(extra string) string {
		return `{"model":"m1","max_output_tokens":10,"store":false,"input":"x"` + extra + `}`
	}
	item := func(it string) string {
		return `{"model":"m1","max_output_tokens":10,"store":false,"input":[` + it + `]}`
	}
	image := func(url string) string {
		return chatMsg(`{"role":"user","content":[{"type":"image_url","image_url":{"url":"` + url + `"}}]}`)
	}
	call := func(extra string) string {
		return chatMsg(`{"role":"assistant","tool_calls":[{"id":"c","type":"function","function":{"name":"f","arguments":"{}"}` + extra + `}]}`)
	}

	chatCases := map[string]string{
		"n 2":                     chat(`,"n":2`),
		"both caps":               chat(`,"max_completion_tokens":10`),
		"store":                   chat(`,"store":true`),
		"extra key":               chat(`,"x_vendor":{}`),
		"provider tool":           chat(`,"tools":[{"type":"web_search"}]`),
		"mcp tool":                chat(`,"tools":[{"type":"mcp","server_url":"https://example.com"}]`),
		"tool extra key":          chat(`,"tools":[{"type":"function","function":{"name":"f","x":1}}]`),
		"stream option":           chat(`,"stream_options":{"include_usage":true,"x":1}`),
		"reasoning budget":        chat(`,"reasoning_budget_tokens":51`),
		"remote image":            image("https://example.com/a.png"),
		"input_file part":         chatMsg(`{"role":"user","content":[{"type":"input_file","file_id":"f"}]}`),
		"file part":               chatMsg(`{"role":"user","content":[{"type":"file","file":{"file_id":"f"}}]}`),
		"message extra_content":   chatMsg(`{"role":"user","content":"x","extra_content":{}}`),
		"tool call extra_content": call(`,"extra_content":{}`),
		"unknown message key":     chatMsg(`{"role":"user","content":"x","audio":{}}`),
		"unknown role":            chatMsg(`{"role":"function","content":"x"}`),
		"user without content":    chatMsg(`{"role":"user"}`),
		"legacy function_call":    chatMsg(`{"role":"user","content":"x","function_call":{}}`),
	}
	responsesCases := map[string]string{
		"store true":            `{"model":"m1","max_output_tokens":10,"store":true,"input":"x"}`,
		"store null":            `{"model":"m1","max_output_tokens":10,"store":null,"input":"x"}`,
		"store missing":         `{"model":"m1","max_output_tokens":10,"input":"x"}`,
		"encrypted_content":     item(`{"type":"reasoning","summary":[],"encrypted_content":"opaque"}`),
		"reasoning id":          item(`{"type":"reasoning","id":"rs_1","summary":[]}`),
		"message id":            item(`{"type":"message","id":"msg_1","role":"assistant","content":"x"}`),
		"function_call id":      item(`{"type":"function_call","id":"fc_1","call_id":"c","name":"f","arguments":"{}"}`),
		"background":            resp(`,"background":true`),
		"previous_response_id":  resp(`,"previous_response_id":"resp_1"`),
		"conversation":          resp(`,"conversation":"c"`),
		"include":               resp(`,"include":["reasoning.encrypted_content"]`),
		"metadata":              resp(`,"metadata":{}`),
		"user":                  resp(`,"user":"u"`),
		"prompt":                resp(`,"prompt":{"id":"p"}`),
		"service_tier":          resp(`,"service_tier":"auto"`),
		"max_tokens":            resp(`,"max_tokens":10`),
		"extra key":             resp(`,"x_vendor":1`),
		"web_search":            resp(`,"tools":[{"type":"web_search"}]`),
		"file_search":           resp(`,"tools":[{"type":"file_search","vector_store_ids":["v"]}]`),
		"code_interpreter":      resp(`,"tools":[{"type":"code_interpreter","container":{"type":"auto"}}]`),
		"mcp":                   resp(`,"tools":[{"type":"mcp","server_url":"https://example.com"}]`),
		"reasoning key":         resp(`,"reasoning":{"effort":"low","x":1}`),
		"remote image":          item(`{"role":"user","content":[{"type":"input_image","image_url":"https://example.com/a.png"}]}`),
		"image file_id":         item(`{"role":"user","content":[{"type":"input_image","file_id":"f"}]}`),
		"input_file":            item(`{"role":"user","content":[{"type":"input_file","file_id":"f"}]}`),
		"output input_file":     item(`{"type":"function_call_output","call_id":"c","output":[{"type":"input_file","file_id":"f"}]}`),
		"item reference":        item(`{"type":"item_reference","id":"msg_1"}`),
		"replayed reasoning":    item(`{"type":"reasoning","summary":[],"x":1}`),
		"reasoning summary":     item(`{"type":"reasoning","summary":[{"type":"summary_text","text":"t","x":1}]}`),
		"assistant message":     item(`{"type":"message","role":"assistant","content":"x","x":1}`),
		"assistant part":        item(`{"type":"message","role":"assistant","content":[{"type":"output_text","text":"t","logprobs":[]}]}`),
		"annotations":           item(`{"role":"assistant","content":[{"type":"output_text","text":"t","annotations":[{}]}]}`),
		"message extra_content": item(`{"role":"user","content":"x","extra_content":{}}`),
		"call extra_content":    item(`{"type":"function_call","call_id":"c","name":"f","arguments":"{}","extra_content":{}}`),
	}
	for route, cases := range map[string]map[string]string{chatRoute: chatCases, responsesRoute: responsesCases} {
		t.Run(route, func(t *testing.T) {
			f := interopFixture(t, route, okUpstream)
			for name, body := range cases {
				if !strings.Contains(body, `"model":"m1"`) {
					t.Fatalf("%s: bad case", name)
				}
				want := http.StatusBadRequest
				if name == "reasoning budget" {
					want = http.StatusForbidden
				}
				if code := f.raw(t, post(route, "vsock.local", body)); code != want {
					t.Errorf("%s: %d, want %d", name, code, want)
				}
			}
			f.grant.mu.Lock()
			used := f.grant.g.RequestsUsed
			f.grant.mu.Unlock()
			if used != 0 || f.up.hits.Load() != 0 {
				t.Fatalf("refused requests charged %d, reached upstream %d", used, f.up.hits.Load())
			}
		})
	}
}
