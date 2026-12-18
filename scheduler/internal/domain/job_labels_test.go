// SPDX-License-Identifier: Apache-2.0
package domain_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

func TestParseJobLabels(t *testing.T) {
	p := testkit.Policy(1)
	doc := func(labels string) []byte {
		return []byte(`{"owner":"o","steps":[{"tool":"fake","args":["exp1"]}],"labels":` + labels + `}`)
	}
	spec, err := domain.ParseJob(doc(`{"flow/item":"wi_1","team":"nexus","empty":""}`), p)
	if err != nil {
		t.Fatal(err)
	}
	if spec.Labels["flow/item"] != "wi_1" || spec.Labels["team"] != "nexus" || len(spec.Labels) != 3 {
		t.Errorf("labels = %v", spec.Labels)
	}
	if spec, err := domain.ParseJob(doc(`{}`), p); err != nil || spec.Labels != nil {
		t.Errorf("empty labels: %v %v", spec, err)
	}

	many := make([]string, 0, 33)
	for i := range 33 {
		many = append(many, fmt.Sprintf(`"k%d":"v"`, i))
	}
	for name, bad := range map[string]string{
		"not an object":   `["a"]`,
		"number value":    `{"a":1}`,
		"empty key":       `{"":"v"}`,
		"space in key":    `{"a b":"v"}`,
		"key too long":    `{"` + strings.Repeat("k", 64) + `":"v"}`,
		"value too long":  `{"a":"` + strings.Repeat("v", 257) + `"}`,
		"too many labels": `{` + strings.Join(many, ",") + `}`,
	} {
		_, err := domain.ParseJob(doc(bad), p)
		var verr *domain.ValidationError
		if !errors.As(err, &verr) || !strings.Contains(strings.Join(verr.Problems, ";"), "labels") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	// the limits themselves pass: 63-character keys, 256-character values (runes, not bytes)
	if _, err := domain.ParseJob(doc(`{"`+strings.Repeat("k", 63)+`":"`+strings.Repeat("é", 256)+`"}`), p); err != nil {
		t.Errorf("labels at the limits refused: %v", err)
	}
	if _, ok := domain.DescribeFormat(p).Fields["labels"]; !ok {
		t.Error("the job format does not describe labels")
	}
}

func TestLabelSelectors(t *testing.T) {
	sels, err := domain.ParseLabelSelectors([]string{"team=nexus", "flow/item", "", "eq=a=b"})
	if err != nil {
		t.Fatal(err)
	}
	if len(sels) != 3 || !sels[0].HasValue || sels[1].HasValue || sels[2].Value != "a=b" || sels[0].String() != "team=nexus" || sels[1].String() != "flow/item" {
		t.Fatalf("selectors = %+v", sels)
	}
	labels := map[string]string{"team": "nexus", "flow/item": "wi_1", "eq": "a=b"}
	if !domain.MatchLabels(labels, sels) {
		t.Error("matching labels refused")
	}
	if !domain.MatchLabels(nil, nil) {
		t.Error("no selector must match everything")
	}
	for _, miss := range []map[string]string{
		{"team": "other", "flow/item": "x", "eq": "a=b"},
		{"team": "nexus", "eq": "a=b"},
		nil,
	} {
		if domain.MatchLabels(miss, sels) {
			t.Errorf("%v matched", miss)
		}
	}
	// key=, an empty value, is a value
	if s, err := domain.ParseLabelSelector("k="); err != nil || !s.HasValue || s.Value != "" || domain.MatchLabels(map[string]string{"k": "x"}, []domain.LabelSelector{s}) {
		t.Errorf("k=: %+v %v", s, err)
	}
	for _, bad := range []string{"=v", "a b=c", strings.Repeat("k", 64)} {
		if _, err := domain.ParseLabelSelectors([]string{bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestWebhookInputAndSubscriptionFilter(t *testing.T) {
	secret := "whsec_" + "MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"
	sels, problems := domain.ValidateWebhookInput(domain.WebhookInput{URL: "https://receiver.example/hook", Secret: secret,
		LabelFilter: []string{"team=nexus"}, Events: []string{domain.EventJobFinished}})
	if len(problems) != 0 || len(sels) != 1 {
		t.Fatalf("valid input: %v %v", sels, problems)
	}
	for name, in := range map[string]domain.WebhookInput{
		"no url":        {},
		"ftp":           {URL: "ftp://x/y"},
		"relative":      {URL: "/hook"},
		"user info":     {URL: "https://u:p@x/hook"},
		"bad secret":    {URL: "https://x/hook", Secret: "not-a-secret"},
		"short secret":  {URL: "https://x/hook", Secret: "whsec_c2hvcnQ="},
		"unknown event": {URL: "https://x/hook", Events: []string{"job.exploded"}},
		"event twice":   {URL: "https://x/hook", Events: []string{"job.started", "job.started"}},
		"bad label":     {URL: "https://x/hook", LabelFilter: []string{"a b"}},
	} {
		if _, problems := domain.ValidateWebhookInput(in); len(problems) == 0 {
			t.Errorf("%s: accepted", name)
		}
	}

	w := domain.WebhookSubscription{LabelFilter: sels, Events: []string{domain.EventJobFinished}}
	if !w.Wants(domain.EventJobFinished, map[string]string{"team": "nexus", "x": "y"}) {
		t.Error("a matching event is not wanted")
	}
	if w.Wants(domain.EventJobStarted, map[string]string{"team": "nexus"}) || w.Wants(domain.EventJobFinished, map[string]string{"team": "other"}) {
		t.Error("an event of another type or job is wanted")
	}
	all := domain.WebhookSubscription{}
	if !all.Wants(domain.EventJobSubmitted, nil) {
		t.Error("an empty filter and event list must want everything")
	}
	all.Disabled = true
	if all.Wants(domain.EventJobSubmitted, nil) {
		t.Error("a disabled subscription wants events")
	}
}

func TestWebhookEventIDs(t *testing.T) {
	id := domain.WebhookEventID("wh_0123456789abcdef", 42)
	if id != "msg_0123456789abcdef_000000000042" {
		t.Fatalf("id = %s", id)
	}
	if domain.WebhookEventID("wh_0123456789abcdef", 9) >= domain.WebhookEventID("wh_0123456789abcdef", 10) {
		t.Error("event ids do not sort in sequence order")
	}
	for in, want := range map[string]int64{id: 42, "7": 7, "0": 0} {
		if got, err := domain.WebhookEventSeq("wh_0123456789abcdef", in); err != nil || got != want {
			t.Errorf("seq of %q = %d, %v", in, got, err)
		}
	}
	for _, bad := range []string{"msg_other_000000000001", "x", "-1", "+3", ""} {
		if _, err := domain.WebhookEventSeq("wh_0123456789abcdef", bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	links := domain.JobLinks("https://nexus.example/", "j 1")
	if links["api"] != "https://nexus.example/v1/jobs/j%201" || links["web"] != "https://nexus.example/#/job/j%201" {
		t.Errorf("links = %v", links)
	}
	if rel := domain.JobLinks("", "j1"); rel["api"] != "/v1/jobs/j1" || rel["web"] != "/#/job/j1" {
		t.Errorf("relative links = %v", rel)
	}
}

// A build job keeps its labels and has them checked like any other job.
func TestParseBuildJobLabels(t *testing.T) {
	p := buildPolicy()
	doc := func(labels string) string {
		return `{"owner":"agent","labels":` + labels + `,"build":{"profile":"app","repo":"demo","ref":"main"}}`
	}
	spec, problems := parseBuild(t, p, doc(`{"flow/item":"wi_1","team":"nexus"}`))
	if problems != nil {
		t.Fatal(problems)
	}
	if spec.LaneName() != domain.LaneBuild || spec.Labels["flow/item"] != "wi_1" || spec.Labels["team"] != "nexus" || len(spec.Labels) != 2 {
		t.Errorf("build labels = %v (lane %s)", spec.Labels, spec.LaneName())
	}
	// lane "build" without a build block still reports both problems
	if _, problems := parseBuild(t, p, `{"owner":"agent","lane":"build","labels":{"a b":"v"}}`); !strings.Contains(strings.Join(problems, ";"), "labels") {
		t.Errorf("lane build: problems = %v", problems)
	}
	for name, bad := range map[string]string{"not an object": `["a"]`, "number value": `{"a":1}`, "space in key": `{"a b":"v"}`} {
		if _, problems := parseBuild(t, p, doc(bad)); !strings.Contains(strings.Join(problems, ";"), "labels") {
			t.Errorf("%s: problems = %v", name, problems)
		}
	}
}

// A job to place, and a build the head places (place_builds), keep their labels on the head and
// in the document the member gets; bad labels are refused at the head.
func TestParsePlacedLabels(t *testing.T) {
	p := buildPolicy()
	for name, tc := range map[string]struct {
		doc         string
		placeBuilds bool
	}{
		"placed":       {`{"owner":"o","place":{},"lane":"background","labels":{"flow/item":"wi_2"},"steps":[{"tool":"fake","args":["exp1"]}]}`, false},
		"placed build": {`{"owner":"o","place":{},"labels":{"flow/item":"wi_2"},"build":{"profile":"app","repo":"demo","ref":"main"}}`, false},
		"place_builds": {`{"owner":"o","labels":{"flow/item":"wi_2"},"build":{"profile":"app","repo":"demo","ref":"main"}}`, true},
	} {
		spec, err := domain.ParsePlaced([]byte(tc.doc), p, tc.placeBuilds)
		if err != nil || spec == nil {
			t.Fatalf("%s: %v %v", name, spec, err)
		}
		if spec.Labels["flow/item"] != "wi_2" || len(spec.Labels) != 1 {
			t.Errorf("%s: spec labels = %v", name, spec.Labels)
		}
		var doc struct {
			Labels map[string]string `json:"labels"`
		}
		if err := json.Unmarshal(spec.Place.Doc, &doc); err != nil || doc.Labels["flow/item"] != "wi_2" {
			t.Errorf("%s: place doc %s", name, spec.Place.Doc)
		}
		var member struct {
			Labels map[string]string `json:"labels"`
		}
		if err := json.Unmarshal(spec.Place.MemberDoc("x.p1"), &member); err != nil || member.Labels["flow/item"] != "wi_2" {
			t.Errorf("%s: member doc lost labels", name)
		}
	}
	for name, bad := range map[string]string{"not an object": `["a"]`, "space in key": `{"a b":"v"}`} {
		for _, placeBuilds := range []bool{false, true} {
			doc := `{"owner":"o","place":{},"labels":` + bad + `,"build":{"profile":"app","repo":"demo","ref":"main"}}`
			if placeBuilds {
				doc = `{"owner":"o","labels":` + bad + `,"build":{"profile":"app","repo":"demo","ref":"main"}}`
			}
			_, err := domain.ParsePlaced([]byte(doc), p, placeBuilds)
			var verr *domain.ValidationError
			if !errors.As(err, &verr) || !strings.Contains(strings.Join(verr.Problems, ";"), "labels") {
				t.Errorf("%s (place_builds %v): err = %v", name, placeBuilds, err)
			}
		}
	}
}
