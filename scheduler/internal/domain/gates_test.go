package domain

import (
	"encoding/json"
	"testing"
)

func TestResultVarsAggregates(t *testing.T) {
	spans := []Span{
		{Data: json.RawMessage(`{"tokens":42,"ttft_s":1.5,"case":"w1","ok":true,"note":"free text with spaces"}`)},
		{Data: json.RawMessage(`{"tokens":44,"ttft_s":0.5,"case":"w2"}`)},
	}
	r := ResultVars(&StepProgress{Done: 2, Total: 2, Unit: "items", Current: "s01"}, spans)
	if r["spans"] != int64(2) || r["done"] != int64(2) || r["has_progress"] != true {
		t.Errorf("counts: %v", r)
	}
	if r["sum"].(map[string]any)["tokens"] != 86.0 || r["min"].(map[string]any)["ttft_s"] != 0.5 ||
		r["max"].(map[string]any)["tokens"] != 44.0 || r["mean"].(map[string]any)["tokens"] != 43.0 {
		t.Errorf("aggregates: %v", r)
	}
	last := r["last"].(map[string]any)
	if last["case"] != "w2" || last["tokens"] != 44.0 {
		t.Errorf("last: %v", last)
	}
	if _, has := last["note"]; has {
		t.Error("free text reached the variables")
	}
	none := ResultVars(nil, nil)
	if none["has_progress"] != false || none["spans"] != int64(0) {
		t.Errorf("empty: %v", none)
	}
}
