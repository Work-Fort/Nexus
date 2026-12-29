package httpapi_test

import (
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/reflect/protoreflect"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

// specExtras are the keys Nexus writes in Job.spec that SubmitJobRequest
// leaves out; Proto's Job.spec comment tells readers to ignore them.
var specExtras = []string{"engine_state", "lease", "placed_by", "cluster_job", "cluster_machines"}

// protoNotYetServed are Proto fields a legacy job answer never carries: an ordinary submit with
// "isolation" stays refused (fail closed) while isolated runtime execution is held; isolated jobs
// are placed only through /v1/cluster/placements/v2/isolated, and GET /v1/jobs/{id} serves their
// spec.isolation and isolation_evidence (isolated_job_read_test.go).
var protoNotYetServed = map[string]bool{"isolation": true, "isolation_evidence": true}

// decodeProtoJob decodes a job answer into Proto Job, refusing unknown and
// mistyped fields (only huma's "$schema" link and spec's documented extras
// are taken out first).
func decodeProtoJob(t *testing.T, body []byte) *nexusv1.Job {
	t.Helper()
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatalf("answer is not a JSON object: %v\n%s", err, body)
	}
	// huma links every answer to its JSON schema; the key is not part of the
	// job and Proto readers skip it.
	delete(doc, "$schema")
	if raw, ok := doc["spec"]; ok {
		var spec map[string]json.RawMessage
		if err := json.Unmarshal(raw, &spec); err != nil {
			t.Fatalf("spec: %v", err)
		}
		for _, k := range specExtras {
			delete(spec, k)
		}
		doc["spec"], _ = json.Marshal(spec)
	}
	b, _ := json.Marshal(doc)
	var m nexusv1.Job
	if err := protojson.Unmarshal(b, &m); err != nil {
		t.Fatalf("today's job answer does not decode into workfort.nexus.v1.Job: %v\n%s", err, b)
	}
	return &m
}

func rawJob(t *testing.T, method, url, body string) (int, []byte) {
	t.Helper()
	req, _ := http.NewRequest(method, url, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

// The answers of submit, get and cancel decode into Proto Job.
func TestJobAnswersDecodeIntoProtoJob(t *testing.T) {
	srv := newTestAPI(t)
	doc := `{"id":"wire1","owner":"agent:flow-1","priority":-4,"lane":"main","notes":"n","labels":{"item":"wi_1"},` +
		`"server":{"flags":{"--cache-ram-bytes":"17179869184","--log-level":"debug"}},` +
		`"steps":[{"tool":"fake","args":["exp1"],"timeout_min":5,"skip_when":"false","pass_when":"true"}],` +
		`"guards":{"min_mem_available_gib":0,"step_timeout_min":30,"job_timeout_min":60},"notify":{"topic":"t1","spans":false},` +
		`"quiet":false,"principal":"agent-1","tolerations":["gpu:NoSchedule",{"key":"k","operator":"Equal","value":"v","effect":"NoExecute"}]}`
	code, body := rawJob(t, "POST", srv.URL+"/v1/jobs", doc)
	if code != 201 {
		t.Fatalf("submit: %d %s", code, body)
	}
	m := decodeProtoJob(t, body)
	if m.GetId() != "wire1" || m.GetPriority() != -4 || m.GetSpec().GetOwner() != "agent:flow-1" || m.GetSpec().GetLabels()["item"] != "wi_1" ||
		m.GetSpec().GetGuards().MinMemAvailableGib == nil || m.GetSpec().GetNotify().GetSpans() ||
		len(m.GetSpec().GetTolerations()) != 2 || m.GetSubmittedAt() == "" {
		t.Errorf("decoded job lost fields: %v", m)
	}
	if _, body = rawJob(t, "GET", srv.URL+"/v1/jobs/wire1", ""); decodeProtoJob(t, body).GetState() != "pending" {
		t.Errorf("get: %s", body)
	}
	code, body = rawJob(t, "POST", srv.URL+"/v1/jobs/wire1/cancel", "")
	if m := decodeProtoJob(t, body); code != 200 || m.GetState() != "cancelled" || m.GetFinishedAt() == "" {
		t.Errorf("cancel: %d %s", code, body)
	}
}

// Every field the job answer can carry, filled in, decodes into Proto Job
// (the live answers above can't reach runs, spans, builds or sinks).
func TestFullJobDetailDecodesIntoProtoJob(t *testing.T) {
	now := time.Date(2026, 12, 23, 19, 0, 0, 0, time.UTC)
	f := 0.5
	settle := 5
	j := &domain.Job{ID: "j", Owner: "o", HiveProjectID: "prj_1", Priority: 1, Position: 2, Attempt: 2, RetryOf: "j0", State: domain.JobDone,
		ServerKey: "baseline", Error: "e", CancelRequested: true, SubmittedAt: now, StartedAt: &now, FinishedAt: &now,
		WaitingFor: "memory", WaitingSince: &now, StartWait: &domain.StartWait{Since: now, Error: "x"}, Hold: "h",
		Dependencies: []domain.Dependency{{ID: "a", State: domain.JobDone, Latest: "a2"}}, DependencyWait: "w",
		Spec: domain.JobSpec{ID: "j", Owner: "o", Priority: 1, Lane: domain.LaneBuild, Kind: "build", Notes: "n",
			Labels: map[string]string{"k": "v"}, Server: domain.ServerSpec{Baseline: true},
			EngineState: &domain.EngineStateRef{Name: "s", Hash: "h"},
			Steps: []domain.Step{{Tool: "t", Args: []string{"a"}, TimeoutMin: 1, StallFailMin: 2,
				GPUClocks: &domain.GPUClockSetting{Clocks: map[string][]int{"sclk": {1200}}},
				Disk:      &domain.StepDisk{Volume: "v", ExpectGiB: 1.5}, SkipWhen: "false", PassWhen: "true"}},
			Guards: domain.Guards{MinMemAvailableGiB: 1, StepTimeoutMin: 2, JobTimeoutMin: 3}, Notify: domain.Notify{Topic: "t", Spans: true},
			GPUClocks: &domain.GPUClockSetting{Level: "auto"}, GPUSettleS: &settle,
			Lease: &domain.LeaseSpec{Holder: "m/j"}, StartWhen: "true", StartAfter: []string{"a"},
			Build:      &domain.BuildSpec{Profile: "p", Repo: "r", URL: "https://x/r", Ref: "main", Params: map[string]string{"a": "b"}, MemoryGiB: 4, TimeoutMin: 30},
			OutputSink: &domain.OutputSink{Type: "blob-store", Target: "t", OutputNames: []string{"out"}},
			Quiet:      true,
			Place:      &domain.PlaceSpec{Selector: "s", Lane: "main", Tolerations: []domain.Toleration{{Key: "k"}}, Doc: json.RawMessage(`{"owner":"o"}`)},
			PlacedBy:   &domain.PlacedBy{Head: "h", Job: "j"}, DeviceClasses: []rootdomain.DeviceClass{"gpu"}, Capabilities: []string{"vcan"},
			Tolerations: []domain.Toleration{{Key: "k", Operator: "Equal", Value: "v", Effect: "NoSchedule"}},
			ClusterJob:  true, ClusterMachines: 2, Principal: "agent-1", HiveProjectID: "prj_1",
			RemoteDevices: []rootdomain.RemoteDeviceSelector{{Kind: "adb", Owner: "o", Serial: "s"}}},
		Run: domain.RunRecord{Build: &domain.BuildRun{Workspace: "w", Commit: "c", ArtifactBytes: 12}, Restarted: true, Steps: []domain.StepResult{{}}},
	}
	d := service.JobDetail{Job: j, Warnings: []string{"w"}, Spans: []domain.Span{{Step: "s", Name: "n", Data: json.RawMessage(`{"tok_s":1.5}`)}},
		Progress: &domain.JobProgress{Step: 1, Steps: 2, Fraction: &f}, PausePending: &domain.PausePending{Mode: "graceful", PauseRequestedAt: now},
		LeaseFor: &service.LeaseFor{Machine: "m", Job: "j"}, SinkReceipt: &domain.OutputSinkReceipt{Type: "blob-store", Ref: "r", Digest: "d"},
		ResolvedSourceCommit: "c"}
	body, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	m := decodeProtoJob(t, body)
	// Every Job field is set: none of today's keys was missed by the decode.
	jf := m.ProtoReflect().Descriptor().Fields()
	for i := 0; i < jf.Len(); i++ {
		if fd := jf.Get(i); !m.ProtoReflect().Has(fd) && !protoNotYetServed[string(fd.Name())] {
			t.Errorf("Job.%s not set from today's answer", fd.Name())
		}
	}
	spec := m.GetSpec().ProtoReflect()
	sf := spec.Descriptor().Fields()
	for i := 0; i < sf.Len(); i++ {
		if fd := sf.Get(i); !spec.Has(fd) && !protoNotYetServed[string(fd.Name())] {
			t.Errorf("Job.spec.%s not set from today's answer", fd.Name())
		}
	}
	if m.GetHiveProjectId() != "prj_1" || m.GetSpec().GetHiveProjectId() != "prj_1" || m.GetResolvedSourceCommit() != "c" || m.GetSinkReceipt().GetDigest() != "d" || m.GetSpec().GetBuild().GetMemoryGib() != 4 || m.GetSpec().GetOutputSink().GetOutputNames()[0] != "out" {
		t.Errorf("decoded job: %v", m)
	}
}

// Today's hand-written bodies, Proto's wire form (numbers as strings, default
// values left out) and lowerCamelCase json_name keys all submit the same job.
func TestSubmitAcceptsSubmitJobRequestForms(t *testing.T) {
	srv := newTestAPI(t)
	forms := []string{
		`{"id":"f0","owner":"research","priority":3,"lane":"main","labels":{"a":"b"},"server":{"flags":{"--cache-ram-bytes":"17179869184"}},` +
			`"steps":[{"tool":"fake","args":["exp1"],"timeout_min":5,"skip_when":"false"}],"guards":{"min_mem_available_gib":0},"notify":{"spans":false},"start_when":"true","quiet":false}`,
		`{"id":"f1","owner":"research","priority":"3","lane":"main","labels":{"a":"b"},"server":{"flags":{"--cache-ram-bytes":"17179869184"}},` +
			`"steps":[{"tool":"fake","args":["exp1"],"timeout_min":"5","skip_when":"false"}],"guards":{"min_mem_available_gib":0},"notify":{"spans":false},"start_when":"true","quiet":false,"notes":"","start_after":[]}`,
		`{"id":"f2","owner":"research","priority":3,"lane":"main","labels":{"a":"b"},"server":{"flags":{"--cache-ram-bytes":"17179869184"}},` +
			`"steps":[{"tool":"fake","args":["exp1"],"timeoutMin":5,"skipWhen":"false"}],"guards":{"minMemAvailableGib":0},"notify":{"spans":false},"startWhen":"true","quiet":false}`,
	}
	var first map[string]any
	for i, f := range forms {
		code, out := call(t, srv, "POST", "/v1/jobs", f)
		if code != 201 {
			t.Fatalf("form %d: %d %v", i, code, out)
		}
		spec, _ := out["spec"].(map[string]any)
		delete(spec, "id")
		if i == 0 {
			first = spec
			continue
		}
		if !reflect.DeepEqual(first, spec) {
			t.Errorf("form %d submits another job:\n  %v\nwant\n  %v", i, spec, first)
		}
	}
	// A key neither Proto nor Nexus knows is still refused, as before.
	if code, out := call(t, srv, "POST", "/v1/jobs", `{"owner":"research","steps":[{"tool":"fake","args":["exp1"]}],"pirority":3}`); code != 422 ||
		!strings.Contains(strings.Join(problems(out), " "), "unknown fields: pirority") {
		t.Errorf("unknown key: %d %v", code, out)
	}
}

func problems(out map[string]any) []string {
	var s []string
	errs, _ := out["errors"].([]any)
	for _, e := range errs {
		if m, ok := e.(map[string]any); ok {
			s = append(s, m["message"].(string))
		} else {
			s = append(s, strings.TrimSpace(strings.ReplaceAll(jsonString(e), "\n", " ")))
		}
	}
	if d, ok := out["detail"].(string); ok {
		s = append(s, d)
	}
	return s
}

func jsonString(v any) string { b, _ := json.Marshal(v); return string(b) }

// Every SubmitJobRequest field is a key ParseJob reads, so no field a caller
// sends is refused as unknown.
func TestSubmitJobRequestFieldsAreRead(t *testing.T) {
	srv := newTestAPI(t)
	fields := (&nexusv1.SubmitJobRequest{}).ProtoReflect().Descriptor().Fields()
	for i := 0; i < fields.Len(); i++ {
		fd := fields.Get(i)
		name := string(fd.Name())
		if protoNotYetServed[name] {
			continue
		}
		val := `""`
		switch {
		case fd.IsList():
			val = `["x"]`
		case fd.IsMap(), fd.Kind() == protoreflect.MessageKind:
			val = `{"x":"y"}`
		case fd.Kind() == protoreflect.Int32Kind:
			val = `1`
		case fd.Kind() == protoreflect.BoolKind:
			val = `true`
		}
		_, out := call(t, srv, "POST", "/v1/jobs/validate", `{"owner":"research","steps":[{"tool":"fake","args":[]}],"`+name+`":`+val+`}`)
		if strings.Contains(strings.Join(problems(out), " "), "unknown fields") {
			t.Errorf("SubmitJobRequest.%s: refused as unknown: %v", name, out)
		}
	}
}
