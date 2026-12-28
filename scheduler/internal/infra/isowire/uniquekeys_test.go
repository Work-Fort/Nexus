package isowire

import (
	"strings"
	"testing"
)

func TestCheckUniqueKeys(t *testing.T) {
	for name, tc := range map[string]struct {
		doc  string
		want string // "" means accepted
	}{
		"plain":                  {`{"id":"a","steps":[{"env":{"A":"1"}}]}`, ""},
		"distinct env keys":      {`{"steps":[{"env":{"FOO_BAR":"1","FOOBAR":"2","fooBar":"3","foo_bar":"4"}}]}`, ""},
		"distinct label keys":    {`{"labels":{"a_b":"1","aB":"2"}}`, ""},
		"struct keys":            {`{"place":{"a_b":1,"aB":2},"server":{"x_y":{"p_q":1,"pQ":2}}}`, ""},
		"exact env duplicate":    {`{"steps":[{"env":{"FOO":"1","FOO":"2"}}]}`, "duplicate JSON key"},
		"exact label duplicate":  {`{"labels":{"a":"1","a":"2"}}`, "duplicate JSON key"},
		"exact struct duplicate": {`{"place":{"a":1,"a":2}}`, "duplicate JSON key"},
		"top alias":              {`{"output_sink":{},"outputSink":{}}`, "duplicate JSON key"},
		"step field alias":       {`{"steps":[{"timeout_s":1,"timeoutS":2}]}`, "duplicate JSON key"},
		"nested field alias":     {`{"guards":{"a_b":1,"aB":2}}`, "duplicate JSON key"},
		"env not at step":        {`{"env":{"a_b":1,"aB":2}}`, "duplicate JSON key"},
		"trailing":               {`{}{}`, "after the JSON value"},
		"too deep":               {strings.Repeat("[", MaxDepth+2) + strings.Repeat("]", MaxDepth+2), "nested too deeply"},
	} {
		err := CheckUniqueKeys([]byte(tc.doc))
		if (tc.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
}
