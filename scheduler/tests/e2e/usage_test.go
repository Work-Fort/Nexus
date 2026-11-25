package e2e

import (
	"encoding/csv"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A job's own kind is set with the flag or in the document, checked against the daemon's
// kinds, stored with the job, and shown by list.
func TestJobKindOverTheCommandLineAndREST(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	file := filepath.Join(t.TempDir(), "job.json")
	if err := os.WriteFile(file, []byte(jobDoc("k1", ram16, 0, "--spans", "1")), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, code := d.CLI("add", "--kind", "verify", file); code != 0 || !strings.Contains(out, "queued k1") {
		t.Fatalf("add --kind verify: %d %s", code, out)
	}
	if job := d.WaitJob("k1", "done", "failed"); job["state"] != "done" {
		t.Fatalf("job: %v\n%s", job["state"], d.Log())
	}
	if _, job := d.API("GET", "/v1/jobs/k1", ""); job["spec"].(map[string]any)["kind"] != "verify" {
		t.Errorf("stored spec: %v", job["spec"])
	}
	out, _ := d.CLI("list")
	lines := strings.Split(out, "\n")
	if !strings.Contains(lines[0], "KIND") {
		t.Errorf("list has no KIND column: %q", lines[0])
	}
	found := false
	for _, line := range lines {
		found = found || (strings.Contains(line, " k1 ") && strings.Contains(line, "verify"))
	}
	if !found {
		t.Errorf("list does not show the kind of k1:\n%s", out)
	}
	// a kind the daemon does not define is refused, by the flag and in the document
	if out, code := d.CLI("add", "--kind", "nope", file); code == 0 || !strings.Contains(out, "kind: one of") {
		t.Errorf("add --kind nope: %d %s", code, out)
	}
	if out, code := d.CLI("validate", "--kind", "nope", file); code == 0 || !strings.Contains(out, "kind: one of") {
		t.Errorf("validate --kind nope: %d %s", code, out)
	}
	doc := strings.Replace(jobDoc("k2", ram16, 0), `{"id"`, `{"kind":"nope","id"`, 1)
	if code, body := d.API("POST", "/v1/jobs", doc); code != 422 && code != 400 {
		t.Errorf("a bad kind in the document: %d %v", code, body)
	}
	if _, f := d.API("GET", "/v1/job-format", ""); !strings.Contains(strings.Join(toStrings(f["kinds"]), ","), "other,verify") {
		t.Errorf("job format kinds: %v", f["kinds"])
	}
}

func toStrings(v any) []string {
	var out []string
	list, _ := v.([]any)
	for _, x := range list {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// usageByLane reads the ledger over REST and groups the rows by lane.
func usageByLane(t *testing.T, d *Daemon) map[string][]map[string]any {
	t.Helper()
	code, body := d.API("GET", "/v1/usage/intervals", "")
	if code != 200 {
		t.Fatalf("usage intervals: %d %v", code, body)
	}
	out := map[string][]map[string]any{}
	for _, r := range body["intervals"].([]any) {
		row := r.(map[string]any)
		lane := row["lane"].(string)
		if lane != "main" {
			lane += "/" + strings.TrimSuffix(strings.TrimSuffix(jsonNum(row["slot"]), ".0"), "")
		}
		out[lane] = append(out[lane], row)
	}
	return out
}

func jsonNum(v any) string {
	f, _ := v.(float64)
	return strings.TrimRight(strings.TrimRight(strconv.FormatFloat(f, 'f', 3, 64), "0"), ".")
}

func rowTime(t *testing.T, row map[string]any, key string) time.Time {
	t.Helper()
	ts, err := time.Parse(time.RFC3339, row[key].(string))
	if err != nil {
		t.Fatalf("%s of %v: %v", key, row, err)
	}
	return ts
}

// every lane's rows follow each other with no gap and no overlap; only the last is open
func assertRowsTile(t *testing.T, lanes map[string][]map[string]any) {
	t.Helper()
	for lane, rows := range lanes {
		for i, r := range rows {
			if i > 0 {
				prev := rows[i-1]
				if prev["open"] == true || !rowTime(t, prev, "end_utc").Equal(rowTime(t, r, "start_utc")) {
					t.Errorf("%s: %v starts at %v but %v ended at %v", lane, r["kind"], r["start_utc"], prev["kind"], prev["end_utc"])
				}
			}
			if r["open"] == true && i != len(rows)-1 {
				t.Errorf("%s: an open interval that is not the last: %v", lane, r)
			}
		}
	}
}

// The ledger over REST, CLI and MCP: a job's life, a clean stop, a kill and the recovery
// after it, all as rows that tile each lane; the CSV carries the same rows.
func TestUsageIntervalsOverRESTCLIAndMCP(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	if code, out := d.API("POST", "/v1/jobs", jobDoc("u1", ram16, 0, "--spans", "2")); code != 201 {
		t.Fatalf("submit: %d %v", code, out)
	}
	if job := d.WaitJob("u1", "done", "failed"); job["state"] != "done" {
		t.Fatalf("job: %v\n%s", job["state"], d.Log())
	}
	d.Stop()
	d.Start() // a clean stop and start: the time between is daemon_down, exactly
	if code, out := d.API("POST", "/v1/jobs", jobDoc("u2", ram16, 0, "--spans", "40", "--sleep", "0.1")); code != 201 {
		t.Fatalf("submit: %d %v", code, out)
	}
	runningStep(t, d, "u3", "--spans", "40", "--sleep", "0.1")
	d.Kill() // killed: nothing closes the open intervals
	d.Start()
	time.Sleep(300 * time.Millisecond)

	lanes := usageByLane(t, d)
	assertRowsTile(t, lanes)
	main := lanes["main"]
	kinds := map[string]int{}
	var exactDown, recoveredApprox, jobRows int
	for _, r := range main {
		kinds[r["kind"].(string)]++
		if r["machine"] == "" {
			t.Errorf("no machine on %v", r)
		}
		if r["kind"] == "daemon_down" && r["approx"] == false && r["source"] == "live" {
			exactDown++
		}
		if r["source"] == "recovered" && r["approx"] == true {
			recoveredApprox++
		}
		if r["job_id"] == "u1" {
			jobRows++
			if r["owner"] != "e2e" {
				t.Errorf("owner of a job row: %v", r)
			}
		}
	}
	for _, want := range []string{"install", "step", "daemon_down"} {
		if kinds[want] == 0 {
			t.Errorf("no %s interval in the main lane: %v", want, kinds)
		}
	}
	if exactDown == 0 {
		t.Errorf("no exact daemon_down after the clean stop: %v", kinds)
	}
	if recoveredApprox == 0 {
		t.Errorf("nothing recovered and marked approximate after the kill: %v", kinds)
	}
	if jobRows < 2 {
		t.Errorf("rows of u1: %d", jobRows)
	}
	if len(lanes["background/1"]) == 0 {
		t.Errorf("no background slot rows: %v", lanes)
	}

	// CLI: the CSV has the header, one line per row and the approximate flag
	out, code := d.CLI("usage", "intervals", "--csv")
	if code != 0 {
		t.Fatalf("usage intervals --csv: %d %s", code, out)
	}
	recs, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil {
		t.Fatalf("csv: %v\n%s", err, out)
	}
	total := 0
	for _, rows := range lanes {
		total += len(rows)
	}
	if len(recs) < total+1 { // the daemon went on writing since the REST read
		t.Errorf("csv has %d rows, REST had %d", len(recs)-1, total)
	}
	header := strings.Join(recs[0], ",")
	if !strings.HasPrefix(header, "id,machine,lane,slot,class,kind,job_id,owner,step,tool,job_kind,kind_source,server_kind,server_detail,start_utc,end_utc,start_local,end_local,seconds,energy_wh,energy_partial,source,approx") {
		t.Errorf("csv header: %s", header)
	}
	if out, code := d.CLI("usage", "intervals", "--csv", "--json"); code == 0 {
		t.Errorf("--csv with --json was accepted: %s", out)
	}
	if out, code := d.CLI("usage", "intervals", "--lane", "main", "--limit", "3"); code != 0 || !strings.Contains(out, "MACHINE") || !strings.Contains(out, "more rows") {
		t.Errorf("the table: %d %s", code, out)
	}
	if out, code := d.CLI("usage", "intervals", "--from", "yesterday"); code == 0 || !strings.Contains(out, "from:") {
		t.Errorf("a bad date: %d %s", code, out)
	}

	// REST: the range and the CSV format
	if code, body := d.API("GET", "/v1/usage/intervals?from=2001-01-01&to=2001-01-02", ""); code != 200 || len(body["intervals"].([]any)) != 0 {
		t.Errorf("another day: %d %v", code, body)
	}
	if code, _ := d.API("GET", "/v1/usage/intervals?from=nonsense", ""); code != 422 {
		t.Errorf("a bad date over REST: %d", code)
	}

	// MCP
	m := d.StartMCP()
	got, text, bad := m.Tool("usage_intervals", map[string]any{"lane": "main", "limit": 5})
	if bad {
		t.Fatalf("usage_intervals: %s", text)
	}
	if rows, _ := got["intervals"].([]any); len(rows) != 5 || got["next_offset"] == nil {
		t.Errorf("usage_intervals: %d rows, next %v", len(rows), got["next_offset"])
	}
	if _, text, bad := m.Tool("usage_intervals", map[string]any{"limit": 0}); !bad || !strings.Contains(text, "limit") {
		t.Errorf("a bad limit: %v %s", bad, text)
	}
}

// runCounter keeps the fake machine's energy counter running at a constant power, wrapping
// at rng, until the test ends: a program that reads it prints what the file holds.
func runCounter(t *testing.T, d *Daemon, watts float64, base, rng uint64) {
	t.Helper()
	path := filepath.Join(d.dir, "machine", "energy")
	start := time.Now()
	write := func() {
		uj := (base + uint64(watts*time.Since(start).Seconds()*1e6)) % rng
		tmp := path + ".tmp"
		if os.WriteFile(tmp, []byte(`{"energy_uj": `+strconv.FormatUint(uj, 10)+`, "energy_range_uj": `+strconv.FormatUint(rng, 10)+"}\n"), 0o600) == nil {
			_ = os.Rename(tmp, path)
		}
	}
	write()
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
				write()
			}
		}
	}()
	t.Cleanup(func() { close(stop); <-done })
}

// The usage block of the configuration at work: the kind of a tool, the zone of the local
// times, and the energy the probe's counter counted over a step (with a wrap of the counter).
func TestUsageKindsZoneAndEnergyOverREST(t *testing.T) {
	d := NewDaemonDir(t)
	cfgPath := filepath.Join(d.dir, "config", "nexus", "config.yaml")
	b, err := os.ReadFile(cfgPath)
	must(t, err)
	must(t, os.WriteFile(cfgPath, append(b, []byte(`usage:
  timezone: Pacific/Auckland
  kinds:
    speed: [fake]
  energy_probe: ["/usr/local/bin/energy-probe"]
  energy_sample_minutes: 1
`)...), 0o600))
	const watts = 40.0
	runCounter(t, d, watts, 95_000_000, 100_000_000) // wraps 5 J in
	d.Start()
	if code, out := d.API("POST", "/v1/jobs", jobDoc("e1", ram16, 0, "--spans", "3", "--sleep", "0.4")); code != 201 {
		t.Fatalf("submit: %d %v", code, out)
	}
	if job := d.WaitJob("e1", "done", "failed"); job["state"] != "done" {
		t.Fatalf("job: %v\n%s", job["state"], d.Log())
	}
	lanes := usageByLane(t, d)
	var step map[string]any
	for _, r := range lanes["main"] {
		if r["kind"] == "step" && r["job_id"] == "e1" {
			step = r
		}
	}
	if step == nil {
		t.Fatalf("no step row: %v", lanes["main"])
	}
	if step["job_kind"] != "speed" || step["kind_source"] != "tool" {
		t.Errorf("kind of the step: %v / %v", step["job_kind"], step["kind_source"])
	}
	// Auckland is ahead of UTC all year (+12:00 or +13:00)
	if local := step["start_local"].(string); !strings.HasSuffix(local, "+12:00") && !strings.HasSuffix(local, "+13:00") {
		t.Errorf("local time %s is not in the configured zone", local)
	}
	secs, _ := step["seconds"].(float64)
	wh, ok := step["energy_wh"].(float64)
	if !ok {
		t.Fatalf("no energy on the step: %v\n%s", step, d.Log())
	}
	want := watts * secs / 3600
	if wh < 0.8*want-0.001 || wh > 1.2*want+0.001 {
		t.Errorf("energy %.5f Wh over %.2f s at %.0f W, want about %.5f", wh, secs, watts, want)
	}
	// the CSV carries the same figure
	out, code := d.CLI("usage", "intervals", "--csv")
	if code != 0 {
		t.Fatalf("csv: %d %s", code, out)
	}
	recs, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	must(t, err)
	col := map[string]int{}
	for i, h := range recs[0] {
		col[h] = i
	}
	found := false
	for _, r := range recs[1:] {
		if r[col["kind"]] == "step" && r[col["job_id"]] == "e1" {
			found = r[col["energy_wh"]] != "" && r[col["job_kind"]] == "speed"
		}
	}
	if !found {
		t.Errorf("the csv row of the step has no energy_wh:\n%s", out)
	}
	if _, f := d.API("GET", "/v1/job-format", ""); !strings.Contains(strings.Join(toStrings(f["kinds"]), ","), "speed,other,verify") {
		t.Errorf("job format kinds: %v", f["kinds"])
	}

	// the report: REST, the command line, MCP and the metrics all say the same
	auckland, err := time.LoadLocation("Pacific/Auckland")
	must(t, err)
	today := time.Now().In(auckland).Format("2006-01-02")
	code, sum := d.API("GET", "/v1/usage?from="+today+"&to="+today, "")
	if code != 200 {
		t.Fatalf("GET /v1/usage: %d %v", code, sum)
	}
	if sum["timezone"] != "Pacific/Auckland" {
		t.Errorf("summary timezone %v", sum["timezone"])
	}
	var main map[string]any
	for _, l := range sum["total"].([]any) {
		if l.(map[string]any)["lane"] == "main" {
			main = l.(map[string]any)
		}
	}
	if main == nil || main["busy_s"].(float64) < secs {
		t.Fatalf("main lane total: %v", main)
	}
	if kinds := sum["by_kind"].([]any); len(kinds) == 0 || kinds[0].(map[string]any)["name"] != "speed" {
		t.Errorf("by_kind: %v", sum["by_kind"])
	}
	if out, code := d.CLI("usage", "--from", today, "--to", today); code != 0 || !strings.Contains(out, "Machine hours") || !strings.Contains(out, "TOTAL") || !strings.Contains(out, "Busy hours by job kind") {
		t.Errorf("usage report: %d %s", code, out)
	}
	if out, code := d.CLI("usage", "--csv"); code != 0 || !strings.HasPrefix(out, "table,start,end,machine,lane,slots,name,wall_s,busy_s") || !strings.Contains(out, "\nkind,,,,,,speed,") {
		t.Errorf("usage csv: %d %s", code, out)
	}
	if out, code := d.CLI("usage", "--json"); code != 0 || !strings.Contains(out, `"by_owner"`) {
		t.Errorf("usage json: %d %s", code, out)
	}
	m := d.StartMCP()
	got, text, bad := m.Tool("usage_summary", map[string]any{})
	if bad || len(got["days"].([]any)) != 7 {
		t.Errorf("usage_summary: %v %s", bad, text)
	}
	if _, text, bad := m.Tool("usage_summary", map[string]any{"from": "2026-01-01"}); !bad || !strings.Contains(text, "from and to") {
		t.Errorf("usage_summary with from alone: %v %s", bad, text)
	}
	// backfill: the job began after the live record did, so there is nothing to rebuild, and
	// running it changes none of the live rows
	before, _ := d.CLI("usage", "intervals", "--csv")
	if out, code := d.CLI("usage", "backfill"); code != 0 || !strings.Contains(out, "Rebuilt 0 approximate rows") {
		t.Errorf("usage backfill: %d %s", code, out)
	}
	if code, rep := d.API("POST", "/v1/usage/backfill", ""); code != 200 || rep["rows"].(float64) != 0 {
		t.Errorf("POST /v1/usage/backfill: %d %v", code, rep)
	}
	if after, _ := d.CLI("usage", "intervals", "--csv"); len(strings.Split(after, "\n")) < len(strings.Split(before, "\n")) {
		t.Errorf("rows were lost by a backfill")
	}
	_, scrape := d.scrape(t)
	if len(metricLines(scrape, `nexus_lane_seconds_total{class="busy",kind="step",lane="main"`)) != 1 {
		t.Errorf("no busy step seconds in the metrics:\n%s", strings.Join(metricLines(scrape, "nexus_lane_seconds_total"), "\n"))
	}
	if len(metricLines(scrape, "nexus_machine_energy_joules_total{")) != 1 {
		t.Errorf("no energy in the metrics")
	}
}
