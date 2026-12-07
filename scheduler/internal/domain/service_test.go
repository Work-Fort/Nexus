package domain_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

func serverOf(t *testing.T, p *domain.Policy, server string) (domain.ServerSpec, error) {
	t.Helper()
	job, err := domain.ParseJob([]byte(`{"owner":"o","server":`+server+`,"steps":[{"tool":"fake","args":["exp1"]}]}`), p)
	if err != nil {
		return domain.ServerSpec{}, err
	}
	return job.Server, nil
}

func TestServiceSettingsAndCompanions(t *testing.T) {
	p := testkit.Policy(8080)
	base, _ := testkit.Baseline(t)
	spec, err := serverOf(t, p, `{"service":{"MemorySwapMax":0,"TimeoutStartSec":"20min","MemoryHigh":"48G"},"companions":{"side-lock.service":"stop","side-other.service":"keep"}}`)
	if err != nil {
		t.Fatal(err)
	}
	if spec.Service["MemorySwapMax"] != "0" || strings.Join(spec.StoppedCompanions(), ",") != "side-lock.service" {
		t.Fatalf("%+v", spec)
	}
	unit, err := domain.RenderUnit(base, spec)
	if err != nil {
		t.Fatal(err)
	}
	// a setting the baseline has is replaced in place; new ones go to the end of [Service]
	if strings.Count(unit, "TimeoutStartSec=") != 1 || !strings.Contains(unit, "\nTimeoutStartSec=20min\n") || strings.Contains(unit, "TimeoutStartSec=45min") {
		t.Error("TimeoutStartSec was not replaced in place")
	}
	service := unit[strings.Index(unit, "\n[Service]\n"):]
	if next := strings.Index(service[10:], "\n["); next >= 0 {
		service = service[:next+10]
	}
	if !strings.Contains(service, "\nMemoryHigh=48G\nMemorySwapMax=0\n") {
		t.Errorf("the new settings are not at the end of [Service]:\n%s", service)
	}
	diff := domain.UnifiedDiff(base, unit)
	for _, want := range []string{"MemorySwapMax=0", "MemoryHigh=48G", "TimeoutStartSec=20min", "TimeoutStartSec=45min"} {
		if !strings.Contains(diff, want) {
			t.Errorf("the diff does not show %s", want)
		}
	}
	if sum, err := domain.SummarizeUnit(unit); err != nil || sum.Sessions != 4 {
		t.Errorf("the rendered unit no longer summarizes: %+v %v", sum, err)
	}
	// a unit without the section gets one
	bare, err := domain.RenderUnit(base[:strings.Index(base, "\n[Service]\n")]+"\n", spec)
	if err != nil || !strings.Contains(bare, "\n[Service]\nMemoryHigh=48G\nMemorySwapMax=0\nTimeoutStartSec=20min\n") {
		t.Errorf("no [Service] section was added: %v", err)
	}

	// the identity (restart grouping) follows the settings and the stopped companions, not "keep"
	key := func(server string) string {
		s, err := serverOf(t, p, server)
		if err != nil {
			t.Fatalf("%s: %v", server, err)
		}
		return s.Key()
	}
	plain := key(`{"flags":{"--sessions":"6"}}`)
	if key(`{"flags":{"--sessions":"6"},"service":{"MemorySwapMax":"0"}}`) == plain || key(`{"flags":{"--sessions":"6"},"companions":{"side-lock.service":"stop"}}`) == plain {
		t.Error("a service setting or a stopped companion does not change the configuration's identity")
	}
	if key(`{"flags":{"--sessions":"6"},"companions":{"side-lock.service":"keep"}}`) != plain {
		t.Error("keep, the default, changes the identity")
	}
	if key(`{"companions":{"side-lock.service":"keep"}}`) != key(`"baseline"`) {
		t.Error("a block that changes nothing is not the baseline")
	}
	// it survives being stored
	b, _ := json.Marshal(spec)
	var back domain.ServerSpec
	if err := json.Unmarshal(b, &back); err != nil || back.Key() != spec.Key() || back.Service["MemoryHigh"] != "48G" {
		t.Errorf("round trip: %s %v", b, err)
	}

	for what, server := range map[string]string{
		"a setting that is not allowed":    `{"service":{"ExecStartPre":"/bin/true"}}`,
		"a setting this program knows not": `{"service":{"CPUQuota":"50%"}}`,
		"a value with a space":             `{"service":{"MemoryMax":"1G ExecStart=/bin/true"}}`,
		"a line break":                     `{"service":{"MemoryMax":"1G\nExecStart=/bin/true"}}`,
		"a negative size":                  `{"service":{"MemorySwapMax":-1}}`,
		"a bad time":                       `{"service":{"TimeoutStartSec":"soon"}}`,
		"a list":                           `{"service":["MemoryMax=1G"]}`,
		"a unit that is not allowed":       `{"companions":{"sshd.service":"stop"}}`,
		"the model server itself":          `{"companions":{"gufo.service":"stop"}}`,
		"a bad action":                     `{"companions":{"side-lock.service":"restart"}}`,
		"a bad unit name":                  `{"companions":{"side-lock.service; reboot":"stop"}}`,
	} {
		if _, err := serverOf(t, p, server); !errors.Is(err, domain.ErrInvalidJob) {
			t.Errorf("%s was accepted (%v)", what, err)
		}
	}
	// the allowlist is the configuration's
	narrow := testkit.Policy(8080)
	narrow.ServiceSettings = []string{"MemorySwapMax"}
	if _, err := serverOf(t, narrow, `{"service":{"MemoryMax":"1G"}}`); !errors.Is(err, domain.ErrInvalidJob) {
		t.Error("a setting outside the configured allowlist was accepted")
	}
}

// The configuration of another model family: other model, slots and context, flags
// removed, a memory setting, a companion stopped. Protected flags stay protected.
func TestAnotherModelFamilyRenders(t *testing.T) {
	p := testkit.Policy(8080)
	base, _ := testkit.Baseline(t)
	spec, err := serverOf(t, p, `{"flags":{"--model":"/models/other/Other-Q4.gguf","--served-model-name":"other","--sessions":6,"--context":102400,
		"--temperature":null,"--top-p":null,"--top-k":null,"--cache-ram-bytes":null,"--speculative":null,"--dflash-model":null},
		"service":{"MemorySwapMax":"0"},"companions":{"side-lock.service":"stop"}}`)
	if err != nil {
		t.Fatal(err)
	}
	unit, err := domain.RenderUnit(base, spec)
	if err != nil {
		t.Fatal(err)
	}
	sum, err := domain.SummarizeUnit(unit)
	if err != nil || sum.Sessions != 6 || sum.Context != 102400 {
		t.Fatalf("slots and context for the check after the restart: %+v %v", sum, err)
	}
	exec := unit[strings.Index(unit, "\nExec=gufo serve"):]
	exec = exec[:strings.Index(exec, "\n\n")]
	for _, gone := range []string{"--temperature", "--top-p", "--top-k", "--cache-ram-bytes", "--speculative", "--dflash-model", "qwen"} {
		if strings.Contains(exec, gone) {
			t.Errorf("%s is still in the command:\n%s", gone, exec)
		}
	}
	for _, want := range []string{"--host 0.0.0.0 --port 8080", "--model /models/other/Other-Q4.gguf", "--served-model-name other", "--sessions 6 --context 102400 --max-pending 32"} {
		if !strings.Contains(exec, want) {
			t.Errorf("%s is missing from the command:\n%s", want, exec)
		}
	}
	if strings.HasSuffix(strings.TrimRight(exec, "\n"), `\`) {
		t.Errorf("the command ends in a continuation:\n%s", exec)
	}
	for _, server := range []string{`{"flags":{"--port":null}}`, `{"flags":{"--host":null}}`} {
		if _, err := serverOf(t, p, server); !errors.Is(err, domain.ErrInvalidJob) {
			t.Errorf("a protected flag could be removed: %s", server)
		}
	}
}
