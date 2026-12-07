package domain_test

import (
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

func diskPolicy() *domain.Policy {
	p := testkit.Policy(8080)
	p.Disk = domain.DiskSettings{
		Volumes: []domain.DiskVolume{{Name: "root", Path: "/", MinFreeGiB: 60}, {Name: "cold", Path: "/mnt/cold", MinFreeGiB: 100}},
		Roots:   []domain.DiskRoot{{Name: "models", Path: "/models"}},
	}
	return p
}

func stepDoc(disk string) []byte {
	d := ""
	if disk != "" {
		d = `,"disk":` + disk
	}
	return []byte(`{"owner":"o","steps":[{"tool":"fake","args":["exp1"]` + d + `}]}`)
}

// The step field "disk": a known volume and a number from 0.1 to 100000.
func TestStepDiskField(t *testing.T) {
	cases := []struct {
		name string
		disk string
		want string // "" for accepted; else a part of the problem text
	}{
		{"a step without disk", "", ""},
		{"a good declaration", `{"volume":"root","expect_gib":120}`, ""},
		{"the second volume", `{"volume":"cold","expect_gib":0.1}`, ""},
		{"the upper bound", `{"volume":"root","expect_gib":100000}`, ""},
		{"below the lower bound", `{"volume":"root","expect_gib":0.05}`, "expect_gib must be a number of GiB from 0.1 to 100000"},
		{"zero", `{"volume":"root","expect_gib":0}`, "expect_gib must be a number"},
		{"above the upper bound", `{"volume":"root","expect_gib":100001}`, "expect_gib must be a number"},
		{"a negative number", `{"volume":"root","expect_gib":-5}`, "expect_gib must be a number"},
		{"a string for the number", `{"volume":"root","expect_gib":"120"}`, "expect_gib must be a number"},
		{"no number", `{"volume":"root"}`, "expect_gib must be a number"},
		{"an unknown volume", `{"volume":"scratch","expect_gib":5}`, `volume "scratch" is not configured (the volumes are root, cold)`},
		{"no volume", `{"expect_gib":5}`, "volume must name a volume"},
		{"a volume that is not a name", `{"volume":"a b;c","expect_gib":5}`, "volume must name a volume"},
		{"an unknown field", `{"volume":"root","expect_gib":5,"why":1}`, "why is not a field"},
		{"not an object", `"root"`, "an object {volume, expect_gib}"},
		{"null", `null`, "an object {volume, expect_gib}"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			spec, err := domain.ParseJob(stepDoc(c.disk), diskPolicy())
			if c.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				if (c.disk == "") != (spec.Steps[0].Disk == nil) {
					t.Errorf("disk = %+v", spec.Steps[0].Disk)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "step 1 disk:") {
				t.Errorf("err = %v, want %q", err, c.want)
			}
		})
	}
	t.Run("the values are kept", func(t *testing.T) {
		spec, err := domain.ParseJob(stepDoc(`{"volume":"cold","expect_gib":12.5}`), diskPolicy())
		if err != nil || spec.Steps[0].Disk == nil || spec.Steps[0].Disk.Volume != "cold" || spec.Steps[0].Disk.ExpectGiB != 12.5 {
			t.Errorf("%+v %v", spec, err)
		}
	})
	t.Run("a daemon without volumes refuses the field", func(t *testing.T) {
		_, err := domain.ParseJob(stepDoc(`{"volume":"root","expect_gib":5}`), testkit.Policy(8080))
		if err == nil || !strings.Contains(err.Error(), "the feature is off on this daemon") {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("the format description names the field", func(t *testing.T) {
		f := domain.DescribeFormat(diskPolicy())
		if s := f.Fields["steps"]; !strings.Contains(s, "disk is {volume, expect_gib}") || !strings.Contains(s, "disk_low") {
			t.Errorf("steps: %s", s)
		}
	})
}

// The settings: names, paths, minimums and the scan interval.
func TestDiskSettingsValidate(t *testing.T) {
	good := func() domain.DiskSettings {
		return domain.DiskSettings{
			Volumes:     []domain.DiskVolume{{Name: "root", Path: "/", MinFreeGiB: 60}},
			Roots:       []domain.DiskRoot{{Name: "models", Path: "/models"}},
			ScanMinutes: 15,
		}
	}
	cases := []struct {
		name string
		edit func(*domain.DiskSettings)
		want string
	}{
		{"good", func(*domain.DiskSettings) {}, ""},
		{"empty is off", func(d *domain.DiskSettings) { *d = domain.DiskSettings{} }, ""},
		{"a minimum of zero", func(d *domain.DiskSettings) { d.Volumes[0].MinFreeGiB = 0 }, ""},
		{"a path with a space", func(d *domain.DiskSettings) { d.Roots[0].Path = "/mnt/my models" }, ""},
		{"a quote in a path", func(d *domain.DiskSettings) { d.Roots[0].Path = "/mnt/it's" }, ""},
		{"scan 1", func(d *domain.DiskSettings) { d.ScanMinutes = 1 }, ""},
		{"scan 1440", func(d *domain.DiskSettings) { d.ScanMinutes = 1440 }, ""},
		{"scan 1441", func(d *domain.DiskSettings) { d.ScanMinutes = 1441 }, "disk.scan_minutes"},
		{"scan negative", func(d *domain.DiskSettings) { d.ScanMinutes = -1 }, "disk.scan_minutes"},
		{"a bad volume name", func(d *domain.DiskSettings) { d.Volumes[0].Name = "my vol" }, "disk.volumes[0].name"},
		{"an empty volume name", func(d *domain.DiskSettings) { d.Volumes[0].Name = "" }, "disk.volumes[0].name"},
		{"a relative volume path", func(d *domain.DiskSettings) { d.Volumes[0].Path = "mnt/cold" }, "disk.volumes[0].path"},
		{"an unclean path", func(d *domain.DiskSettings) { d.Volumes[0].Path = "/mnt/../etc" }, "disk.volumes[0].path"},
		{"a trailing slash", func(d *domain.DiskSettings) { d.Volumes[0].Path = "/mnt/" }, "disk.volumes[0].path"},
		{"a newline in a path", func(d *domain.DiskSettings) { d.Roots[0].Path = "/mnt/a\nb" }, "disk.model_roots[0].path"},
		{"a negative minimum", func(d *domain.DiskSettings) { d.Volumes[0].MinFreeGiB = -1 }, "disk.volumes[0].min_free_gib"},
		{"a root on a volume", func(d *domain.DiskSettings) { d.Roots[0].Volume = "root" }, ""},
		{"a root on an unknown volume", func(d *domain.DiskSettings) { d.Roots[0].Volume = "cold" }, `disk.model_roots[0].volume: "cold" is not one of disk.volumes`},
		{"a duplicate volume", func(d *domain.DiskSettings) { d.Volumes = append(d.Volumes, d.Volumes[0]) }, `disk.volumes[1].name: "root" is used twice`},
		{"a duplicate root", func(d *domain.DiskSettings) { d.Roots = append(d.Roots, d.Roots[0]) }, `disk.model_roots[1].name: "models" is used twice`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := good()
			c.edit(&d)
			err := d.Validate()
			if c.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("err = %v, want %q", err, c.want)
			}
		})
	}
}

// The guard: a step may start when free minus expected is not below the minimum.
func TestDiskGuard(t *testing.T) {
	gib := func(f float64) int64 { return int64(f * float64(domain.GiB)) }
	cases := []struct {
		name   string
		free   int64
		min    float64
		expect float64
		ok     bool
		detail string
	}{
		{"room to spare", gib(500), 60, 120, true, ""},
		{"exactly the minimum is allowed", gib(180), 60, 120, true, ""},
		{"a byte under the minimum", gib(180) - 1, 60, 120, false, "root: 180 GiB free, the step expects 120 GiB, which would leave 60 GiB, below the 60 GiB minimum"},
		{"the example of the spec", gib(180), 100, 120, false, "root: 180 GiB free, the step expects 120 GiB, which would leave 60 GiB, below the 100 GiB minimum"},
		{"already below the minimum", gib(44), 60, 0.1, false, "root: 44 GiB free, the step expects 0.1 GiB, which would leave 43.9 GiB, below the 60 GiB minimum"},
		{"the step is larger than the free space", gib(50), 0, 120, false, "root: 50 GiB free, the step expects 120 GiB, which would leave -70 GiB, below the 0 GiB minimum"},
		{"no minimum, room", gib(10), 0, 5, true, ""},
		{"fractions", gib(61.5), 60, 1.5, true, ""},
		{"fractions refused", gib(61.4), 60, 1.5, false, "root: 61.4 GiB free, the step expects 1.5 GiB, which would leave 59.9 GiB, below the 60 GiB minimum"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ok, detail := domain.DiskGuard("root", c.free, c.min, c.expect)
			if ok != c.ok || detail != c.detail {
				t.Errorf("DiskGuard = %t %q, want %t %q", ok, detail, c.ok, c.detail)
			}
		})
	}
}

func TestFmtGiB(t *testing.T) {
	for in, want := range map[float64]string{0: "0", 60: "60", 43.94: "43.9", 43.96: "44", 0.1: "0.1", 100000: "100000", -70: "-70", 1.25: "1.3"} {
		if got := domain.FmtGiB(in); got != want {
			t.Errorf("FmtGiB(%v) = %q, want %q", in, got, want)
		}
	}
}
