package httpapi_test

import (
	"encoding/csv"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/machine"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

func TestUsageIntervalsAsJSONAndCSV(t *testing.T) {
	store, err := sqlite.Open("")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	base, sha := testkit.Baseline(t)
	if err := os.WriteFile(filepath.Join(dir, "gufo.container"), []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}
	mach, err := machine.NewFake(dir)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc, _ := service.New(service.Config{Policy: testkit.Policy(1), BaselineSHA: sha, BaselineSlots: 4, BaselineNCtx: 204800,
		ResultsRoot: dir, IdlePoll: time.Second}, service.Deps{Store: store, Machine: mach, Log: log})
	mux := http.NewServeMux()
	httpapi.Register(mux, svc, store, "test")
	srv := httptest.NewServer(httpapi.WithMiddleware(mux, log))
	t.Cleanup(func() { srv.Close(); _ = store.Close() })

	day := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)
	end := day.Add(90 * time.Minute).UnixMilli()
	for _, iv := range []domain.UsageInterval{
		{Machine: "box", Lane: "main", Kind: domain.UsageStep, JobID: "j1", Owner: "alice", Step: "01-tool_a", Tool: "tool_a", JobKind: "eval", KindSource: "tool",
			ServerKind: "baseline", StartMS: day.UnixMilli(), EndMS: &end, Source: "live"},
		{Machine: "box", Lane: "background", Slot: 1, Kind: domain.UsageIdleUnknown, StartMS: day.UnixMilli(), EndMS: &end, Source: "backfill", Approx: true, ApproxReason: "rebuilt, with a comma, and \"quotes\""},
	} {
		iv := iv
		if err := store.UsageInsert(t.Context(), &iv); err != nil {
			t.Fatal(err)
		}
	}
	get := func(path string) (int, http.Header, string) {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, resp.Header, string(b)
	}

	code, hdr, body := get("/v1/usage/intervals?from=2026-03-01&to=2026-03-01")
	if code != 200 || !strings.HasPrefix(hdr.Get("Content-Type"), "application/json") {
		t.Fatalf("json: %d %s %s", code, hdr.Get("Content-Type"), body)
	}
	var ex struct {
		Timezone  string `json:"timezone"`
		Intervals []struct {
			Kind, Class, Owner, StartUTC, EndUTC, Source string
			Seconds                                      float64
			Approx                                       bool
		} `json:"intervals"`
	}
	if err := json.Unmarshal([]byte(body), &ex); err != nil || len(ex.Intervals) != 2 {
		t.Fatalf("json body: %v %s", err, body)
	}
	if r := ex.Intervals[0]; r.Class != "idle" && r.Class != "busy" {
		t.Errorf("class %q", r.Class)
	}
	code, hdr, body = get("/v1/usage/intervals?format=csv&lane=main")
	if code != 200 || !strings.HasPrefix(hdr.Get("Content-Type"), "text/csv") || !strings.Contains(hdr.Get("Content-Disposition"), "usage-intervals.csv") {
		t.Fatalf("csv: %d %v", code, hdr)
	}
	recs, err := csv.NewReader(strings.NewReader(body)).ReadAll()
	if err != nil || len(recs) != 2 {
		t.Fatalf("csv body: %v %q", err, body)
	}
	row := map[string]string{}
	for i, h := range recs[0] {
		row[h] = recs[1][i]
	}
	if row["owner"] != "alice" || row["class"] != "busy" || row["seconds"] != "5400.000" || row["start_utc"] != "2026-03-01T10:00:00.000Z" ||
		row["end_utc"] != "2026-03-01T11:30:00.000Z" || row["approx"] != "false" || row["job_kind"] != "eval" {
		t.Errorf("csv row: %v", row)
	}
	// the approximate row keeps its commas and quotes through the CSV
	_, _, body = get("/v1/usage/intervals?format=csv&lane=background&slot=1")
	if recs, err := csv.NewReader(strings.NewReader(body)).ReadAll(); err != nil || len(recs) != 2 || recs[1][len(recs[1])-1] != `rebuilt, with a comma, and "quotes"` || recs[1][len(recs[1])-2] != "true" {
		t.Errorf("approximate row: %v %v", err, recs)
	}
	if code, _, _ := get("/v1/usage/intervals?from=2026-03-02"); code != 200 {
		t.Errorf("from after the rows: %d", code)
	}
	if code, _, _ := get("/v1/usage/intervals?from=bad"); code != 422 {
		t.Errorf("bad from: %d", code)
	}
	if code, _, _ := get("/v1/usage/intervals?format=xml"); code != 422 && code != 400 {
		t.Errorf("bad format: %d", code)
	}
}
