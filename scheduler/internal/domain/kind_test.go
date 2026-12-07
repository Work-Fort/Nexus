package domain_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

func kindPolicy() *domain.Policy {
	p := testkit.Policy(8080)
	p.JobKinds = []string{"eval", "speed"}
	return p
}

func kindDoc(kind any) []byte {
	doc := map[string]any{"owner": "o", "steps": []any{map[string]any{"tool": "fake", "args": []string{"exp1"}}}}
	if kind != nil {
		doc["kind"] = kind
	}
	b, _ := json.Marshal(doc)
	return b
}

func TestJobKindIsValidatedAgainstTheConfiguredKinds(t *testing.T) {
	for _, k := range []string{"eval", "speed", "other", "verify"} {
		spec, err := domain.ParseJob(kindDoc(k), kindPolicy())
		if err != nil || spec.Kind != k {
			t.Errorf("kind %q: %+v %v", k, spec, err)
		}
	}
	spec, err := domain.ParseJob(kindDoc(nil), kindPolicy())
	if err != nil || spec.Kind != "" {
		t.Errorf("no kind: %+v %v", spec, err)
	}
	for _, bad := range []any{"build", "", "EVAL", 3, []string{"eval"}} {
		_, err := domain.ParseJob(kindDoc(bad), kindPolicy())
		if err == nil || !strings.Contains(err.Error(), "kind: one of eval, speed, other, verify") {
			t.Errorf("kind %v: %v", bad, err)
		}
	}
	// a daemon with no usage.kinds still takes other and verify
	if _, err := domain.ParseJob(kindDoc("other"), testkit.Policy(8080)); err != nil {
		t.Errorf("other without configured kinds: %v", err)
	}
	if _, err := domain.ParseJob(kindDoc("eval"), testkit.Policy(8080)); err == nil {
		t.Error("an unconfigured kind was accepted")
	}
}

func TestJobFormatListsTheKinds(t *testing.T) {
	f := domain.DescribeFormat(kindPolicy())
	if strings.Join(f.Kinds, ",") != "eval,speed,other,verify" || f.Fields["kind"] == "" {
		t.Errorf("kinds %v, field %q", f.Kinds, f.Fields["kind"])
	}
}
