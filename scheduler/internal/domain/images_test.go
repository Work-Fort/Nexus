package domain_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

const localTag = "main-0123456789ab"

func TestLocalImageTag(t *testing.T) {
	p := testkit.Policy(8080)
	base, _ := testkit.Baseline(t)
	spec, err := serverOf(t, p, `{"image_tag":"`+localTag+`"}`)
	if err != nil {
		t.Fatal(err)
	}
	if spec.ImageName != testkit.LocalImageName || spec.ImageTag != localTag {
		t.Fatalf("%+v", spec)
	}
	unit, err := domain.RenderUnit(base, spec)
	if err != nil {
		t.Fatal(err)
	}
	// its own repository, and never a registry lookup
	if !strings.Contains(unit, "\nImage=localhost/gufo-runtime:"+localTag+"\nPull=never\n") || strings.Contains(unit, "ghcr.io/gufo-org/toolboxes/gufo-runtime:") && strings.Contains(unit, "\nImage=ghcr") {
		t.Errorf("the unit does not name the local image with Pull=never:\n%s", unit[strings.Index(unit, "[Container]"):strings.Index(unit, "[Container]")+400])
	}
	if strings.Count(unit, "\nImage=") != 1 || strings.Count(unit, "\nPull=") != 1 {
		t.Error("more than one Image= or Pull= line")
	}
	sum, err := domain.SummarizeUnit(unit)
	if err != nil || sum.Image != "localhost/gufo-runtime:"+localTag || !domain.ValidImageRef(sum.Image) || !strings.HasPrefix(sum.ServerFlags, "image="+localTag+" ") {
		t.Errorf("summary: %+v %v", sum, err)
	}
	diff := domain.UnifiedDiff(base, unit)
	if !strings.Contains(diff, "Pull=never") || !strings.Contains(diff, "Image=localhost/gufo-runtime:"+localTag) {
		t.Errorf("the diff does not show the image and the pull policy:\n%s", diff)
	}
	// a baseline with a pull policy of its own: replaced, not doubled
	withPull := strings.Replace(base, "\nImage=", "\nPull=newer\nImage=", 1)
	unit2, err := domain.RenderUnit(withPull, spec)
	if err != nil || strings.Count(unit2, "\nPull=") != 1 || !strings.Contains(unit2, "\nImage=localhost/gufo-runtime:"+localTag+"\nPull=never\n") {
		t.Errorf("a baseline with Pull=: %v", err)
	}

	// a release tag keeps today's behaviour: the baseline's image name, no Pull line
	rel, err := serverOf(t, p, `{"image_tag":"0.35.0"}`)
	if err != nil || rel.ImageName != "" {
		t.Fatalf("%+v %v", rel, err)
	}
	relUnit, _ := domain.RenderUnit(base, rel)
	if !strings.Contains(relUnit, "\nImage=ghcr.io/gufo-org/toolboxes/gufo-runtime:0.35.0\n") || strings.Contains(relUnit, "Pull=") {
		t.Error("a release tag no longer renders as before")
	}
	if relKept, _ := domain.RenderUnit(withPull, rel); !strings.Contains(relKept, "\nPull=newer\n") {
		t.Error("a release tag changed the baseline's pull policy")
	}

	// identity: the tag and where it lives
	other, _ := serverOf(t, p, `{"image_tag":"pr-0123456789ab"}`)
	if spec.Key() == other.Key() || spec.Key() == rel.Key() {
		t.Error("different images, the same identity")
	}
	// stored and read back (without the policy), the block is the same
	b, _ := json.Marshal(spec)
	var back domain.ServerSpec
	if err := json.Unmarshal(b, &back); err != nil || back.ImageName != testkit.LocalImageName || back.Key() != spec.Key() {
		t.Errorf("round trip: %s %v", b, err)
	}
	if u, err := domain.RenderUnit(base, back); err != nil || u != unit {
		t.Errorf("the stored block renders differently: %v", err)
	}

	for what, server := range map[string]string{
		"a tag outside the patterns":     `{"image_tag":"latest"}`,
		"a pattern matched in part only": `{"image_tag":"main-0123456789abcdef"}`,
		"another branch":                 `{"image_tag":"evil-0123456789ab"}`,
		"shell text":                     `{"image_tag":"main-0123456789ab; reboot"}`,
		"a repository from the job":      `{"image_tag":"` + localTag + `","image_name":"docker.io/someone/else"}`,
		"a repository alone":             `{"image_name":"localhost/gufo-runtime"}`,
	} {
		_, err := serverOf(t, p, server)
		if !errors.Is(err, domain.ErrInvalidJob) {
			t.Errorf("%s was accepted (%v)", what, err)
		}
	}
	if _, err := serverOf(t, p, `{"image_tag":"latest"}`); err == nil || !strings.Contains(err.Error(), "must look like 0.35.0, or be the tag of a locally built image (^(main|pr)-[0-9a-f]{12}$)") {
		t.Errorf("the refusal does not name the patterns: %v", err)
	}
	// with no repository configured the feature is off
	off := testkit.Policy(8080)
	off.LocalImageName = ""
	if _, err := serverOf(t, off, `{"image_tag":"`+localTag+`"}`); !errors.Is(err, domain.ErrInvalidJob) || strings.Contains(err.Error(), "locally built") {
		t.Errorf("a local tag without a configured repository: %v", err)
	}
	// a state takes a local tag as a job does
	if _, st, err := domain.ParseStateDoc([]byte(`{"server":{"image_tag":"`+localTag+`"}}`), p); err != nil || st.ImageName != testkit.LocalImageName {
		t.Errorf("a state: %+v %v", st, err)
	}
	for pat, ok := range map[string]bool{`^(main|pr)-[0-9a-f]{12}$`: true, `main-.*`: false, `^main`: false, `main$`: false, `^(main$`: false, `^x\$`: false} {
		if domain.ValidLocalTagPattern(pat) != ok {
			t.Errorf("pattern %q: valid = %v", pat, !ok)
		}
	}
}

func TestServerStopped(t *testing.T) {
	p := testkit.Policy(8080)
	base, _ := testkit.Baseline(t)
	job, err := domain.ParseJob([]byte(`{"owner":"o","server":"stopped","steps":[{"tool":"build","args":["exp1"]}]}`), p)
	if err != nil {
		t.Fatal(err)
	}
	if !job.Server.Stopped || job.Server.Key() == (domain.ServerSpec{Baseline: true}).Key() {
		t.Fatalf("%+v", job.Server)
	}
	if unit, err := domain.RenderUnit(base, job.Server); err != nil || unit != base {
		t.Errorf("a stopped server keeps the baseline unit: %v", err)
	}
	b, _ := json.Marshal(job.Server)
	var back domain.ServerSpec
	if string(b) != `"stopped"` || json.Unmarshal(b, &back) != nil || !back.Stopped {
		t.Errorf("round trip: %s", b)
	}
	// only when no step needs the server
	_, err = domain.ParseJob([]byte(`{"owner":"o","server":"stopped","steps":[{"tool":"build","args":["exp1"]},{"tool":"fake","args":["exp1"]}]}`), p)
	if !errors.Is(err, domain.ErrInvalidJob) || !strings.Contains(err.Error(), "steps[1]: the tool fake needs the model server") {
		t.Errorf("a step that needs the server: %v", err)
	}
	// such a tool may also run with the server up
	if _, err := domain.ParseJob([]byte(`{"owner":"o","steps":[{"tool":"build","args":["exp1"]}]}`), p); err != nil {
		t.Error(err)
	}
	if _, _, err := domain.ParseStateDoc([]byte(`{"server":"stopped"}`), p); !errors.Is(err, domain.ErrInvalidJob) || !strings.Contains(err.Error(), "a state serves") {
		t.Errorf("a stopped state: %v", err)
	}
	if f := domain.DescribeFormat(p); !f.Tools["build"].NoServer || !f.Tools["build"].BuildsImages || f.LocalImageName != testkit.LocalImageName || len(f.LocalImageTags) != 1 {
		t.Errorf("the format does not say what the tools and the image policy are: %+v", f.Tools["build"])
	}
}
