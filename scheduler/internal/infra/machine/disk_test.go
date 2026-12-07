package machine

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func TestQuote(t *testing.T) {
	for in, want := range map[string]string{
		"/models":           `'/models'`,
		"/mnt/my models":    `'/mnt/my models'`,
		"/mnt/it's":         `'/mnt/it'\''s'`,
		"/a/$(rm -rf x)":    `'/a/$(rm -rf x)'`,
		"/a/`id`;b":         "'/a/`id`;b'",
		`/a/"q"\n`:          `'/a/"q"\n'`,
		"/a/-rf":            `'/a/-rf'`,
		"/a/''":             `'/a/'\'''\'''`,
		"/mnt/ü ❤":          `'/mnt/ü ❤'`,
		"/mnt/a\tb":         "'/mnt/a\tb'",
		"/mnt/$HOME/*":      `'/mnt/$HOME/*'`,
		"/mnt/a;touch /pwn": `'/mnt/a;touch /pwn'`,
	} {
		if got := quote(in); got != want {
			t.Errorf("quote(%q) = %s, want %s", in, got, want)
		}
	}
}

// The scripts are built from fixed text and quoted paths only.
func TestDiskScriptsBuildTheExpectedCommands(t *testing.T) {
	free := freeScript([]string{"/", "/mnt/my disk", "/mnt/it's"})
	for _, want := range []string{
		`for p in '/' '/mnt/my disk' '/mnt/it'\''s'; do `,
		`df -B1 --output=size,used,avail -- "$p"`,
		`findmnt -n -o TARGET --mountpoint "$1"`,
		`mountpoint -q "$1"`,
		`if [ "$p" != / ] && ! m "$p"; then printf '@@%d nomount\n' "$i"`,
		`printf '@@%d err\n' "$i"`,
	} {
		if !strings.Contains(free, want) {
			t.Errorf("free script lacks %q:\n%s", want, free)
		}
	}
	scan := scanScript([]string{"/models", "/mnt/cold/my models"}, 10*time.Minute)
	for _, want := range []string{
		"nice -n 19 ionice -c3 timeout -k 10 600 bash -s <<'NEXUS_SCAN_END'\n",
		"for r in '/models' '/mnt/cold/my models'; do",
		`du -b -0 --max-depth=2 -- "$r"`,
		`find "$r" -mindepth 1 -maxdepth 2 -type d -printf '%T@\t%P\0'`,
		`find "$r" -type f -name '*.incomplete' -printf '%s\t%T@\t%P\0'`,
		`find "$r" -type d -name .cache -prune -exec du -b -s -0 -- {} +`,
		"\nNEXUS_SCAN_END\n",
	} {
		if !strings.Contains(scan, want) {
			t.Errorf("scan script lacks %q:\n%s", want, scan)
		}
	}
	// the paths appear only inside the quoted list, never in a command position
	if strings.Count(scan, "/mnt/cold/my models") != 1 {
		t.Errorf("a path is used outside the quoted list:\n%s", scan)
	}
}

func TestParseFree(t *testing.T) {
	paths := []string{"/", "/mnt/cold", "/gone", "/mnt/usb"}
	out := "@@0 ok\n1968351641600 1921051770880 47299870720\n@@1 ok\n 8001563222016  7500000000000  501563222016 \n@@2 err\n@@3 nomount\n"
	got, err := parseFree(out, paths)
	if err != nil {
		t.Fatal(err)
	}
	want := []domain.VolumeFree{
		{Path: "/", SizeBytes: 1968351641600, UsedBytes: 1921051770880, FreeBytes: 47299870720},
		{Path: "/mnt/cold", SizeBytes: 8001563222016, UsedBytes: 7500000000000, FreeBytes: 501563222016},
		{Path: "/gone", Error: "unreadable"},
		{Path: "/mnt/usb", NotMounted: true},
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
	if _, err := parseFree("@@0 ok\nnot numbers here\n", []string{"/"}); err == nil {
		t.Error("garbage was accepted")
	}
	if _, err := parseFree("@@0 ok\n1 2\n", []string{"/"}); err == nil {
		t.Error("two numbers were accepted")
	}
	// nothing printed for a path: it is "not read", not zero bytes free
	if got, _ := parseFree("", []string{"/"}); got[0].Error == "" {
		t.Errorf("an empty output reads as %+v", got[0])
	}
}

// rec builds one NUL-ended record.
func rec(parts ...string) string { return strings.Join(parts, "\t") + "\x00" }

func TestParseScan(t *testing.T) {
	root := "/mnt/my models"
	out := "@@root 0\x00@@du\x00" +
		rec("12000", root+"/Qwen 3.5/q4") + rec("5000", root+"/Qwen 3.5/q8") + rec("17100", root+"/Qwen 3.5") +
		rec("900", root+"/odd\nname 'x'/v\t1") + rec("950", root+"/odd\nname 'x'") +
		rec("2000", root+"/Qwen 3.5/q4/deeper") + // deeper than depth 2 is ignored
		rec("4096", root+"/empty") +
		rec("19000", root) +
		"@@dirs\x00" + rec("1700000000.5", "Qwen 3.5") + rec("1700000100", "Qwen 3.5/q4") + rec("junk", "x") +
		"@@partials\x00" +
		rec("300", "1700000200.25", "Qwen 3.5/.cache/huggingface/download/a b.safetensors.incomplete") +
		rec("100", "1700000300", "odd\nname 'x'/.cache/huggingface/download/c.incomplete") +
		rec("200", "1700000400", "z.incomplete") +
		"@@cache\x00" + rec("450", root+"/Qwen 3.5/.cache") + rec("120", root+"/odd\nname 'x'/.cache") +
		"@@root 1\x00@@missing\x00" +
		"@@root 2\x00@@du\x00" + rec("4096", "/empty-root") + "@@dirs\x00@@partials\x00@@cache\x00"
	res, err := parseScan([]byte(out), []string{root, "/gone", "/empty-root"})
	if err != nil {
		t.Fatal(err)
	}
	r := res[0]
	if r.Error != "" || r.TotalBytes != 19000 || len(r.Models) != 3 {
		t.Fatalf("root 0: %+v", r)
	}
	// largest first
	if r.Models[0].Name != "Qwen 3.5" || r.Models[0].Bytes != 17100 || r.Models[1].Name != "empty" || r.Models[2].Name != "odd\nname 'x'" {
		t.Errorf("models: %+v", r.Models)
	}
	q := r.Models[0]
	if len(q.Variants) != 2 || q.Variants[0].Name != "q4" || q.Variants[0].Bytes != 12000 || q.Variants[1].Name != "q8" {
		t.Errorf("variants: %+v", q.Variants)
	}
	if q.Newest == nil || q.Newest.Unix() != 1700000000 || q.Variants[0].Newest == nil || q.Variants[0].Newest.Unix() != 1700000100 || q.Variants[1].Newest != nil {
		t.Errorf("times: %v %v %v", q.Newest, q.Variants[0].Newest, q.Variants[1].Newest)
	}
	if v := r.Models[2].Variants; len(v) != 1 || v[0].Name != "v\t1" {
		t.Errorf("odd variants: %+v", v)
	}
	if r.Models[1].Variants == nil || len(r.Models[1].Variants) != 0 {
		t.Errorf("a model without variants must be an empty list: %#v", r.Models[1].Variants)
	}
	p := r.Partials
	if p.Count != 3 || p.Bytes != 600 || p.CacheBytes != 570 || len(p.Largest) != 3 {
		t.Fatalf("partials: %+v", p)
	}
	if p.Largest[0].Path != "Qwen 3.5/.cache/huggingface/download/a b.safetensors.incomplete" || p.Largest[0].Bytes != 300 || p.Largest[0].Mtime.Unix() != 1700000200 || p.Largest[2].Path != "odd\nname 'x'/.cache/huggingface/download/c.incomplete" {
		t.Errorf("largest: %+v", p.Largest)
	}
	if res[1].Error != "not a directory" || res[1].Path != "/gone" {
		t.Errorf("missing root: %+v", res[1])
	}
	e := res[2]
	if e.Error != "" || e.TotalBytes != 4096 || e.Models == nil || len(e.Models) != 0 || e.Partials.Count != 0 || e.Partials.Largest == nil {
		t.Errorf("empty root: %+v", e)
	}
	// only the ten largest partials are listed; the count and the total cover all
	var many strings.Builder
	many.WriteString("@@root 0\x00@@du\x00" + rec("10", "/m") + "@@partials\x00")
	total := int64(0)
	for i := 1; i <= 25; i++ {
		many.WriteString(rec(fmt.Sprint(i*10), "1700000000", fmt.Sprintf("m%02d/x.incomplete", i)))
		total += int64(i * 10)
	}
	res, err = parseScan([]byte(many.String()), []string{"/m"})
	if err != nil {
		t.Fatal(err)
	}
	if p := res[0].Partials; p.Count != 25 || p.Bytes != total || len(p.Largest) != 10 || p.Largest[0].Bytes != 250 || p.Largest[9].Bytes != 160 {
		t.Errorf("many partials: count %d bytes %d listed %d", p.Count, p.Bytes, len(p.Largest))
	}
	// a scan with no output at all is an error per root, not a zero-size root
	res, err = parseScan(nil, []string{"/m"})
	if err != nil || res[0].Error == "" {
		t.Errorf("no output: %+v %v", res, err)
	}
	if _, err := parseScan([]byte("@@root 7\x00"), []string{"/m"}); err == nil {
		t.Error("a root index out of range was accepted")
	}
}

// local runs the real scripts with the real GNU tools on a directory of this machine.
func localDisk(t *testing.T) *Shell {
	t.Helper()
	m, err := NewLocal(ShellConfig{Unit: "unit.service", Backup: "backup.service", Service: "nexus-model.service", Timeout: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func writeSized(t *testing.T, path string, n int) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, make([]byte, n), 0o600); err != nil {
		t.Fatal(err)
	}
}

// The scan over real files, with names that would break an unquoted command, and a root
// whose name would run a command if it reached the shell unquoted.
func TestShellScanOverRealFilesWithOddNames(t *testing.T) {
	base := t.TempDir()
	marker := filepath.Join(base, "PWNED")
	root := filepath.Join(base, "mo dels'; touch "+marker+"; echo '$(touch "+marker+")`touch "+marker+"`")
	writeSized(t, filepath.Join(root, "Qwen3.5-27B-Instruct", "Q4_K_M", "model.gguf"), 5000)
	writeSized(t, filepath.Join(root, "Qwen3.5-27B-Instruct", "BF16", "model.gguf"), 9000)
	writeSized(t, filepath.Join(root, "odd name\nwith newline", "v 1", "a b.gguf"), 700)
	writeSized(t, filepath.Join(root, "Big-Model", ".cache", "huggingface", "download", "shard-0001.safetensors.incomplete"), 4000)
	writeSized(t, filepath.Join(root, "Big-Model", ".cache", "huggingface", "download", "shard-0002.safetensors.incomplete"), 1500)
	writeSized(t, filepath.Join(root, "Big-Model", ".cache", "huggingface", ".gitignore"), 10)
	writeSized(t, filepath.Join(root, "Big-Model", "main", "config.json"), 300)
	emptyRoot := filepath.Join(base, "empty root")
	if err := os.Mkdir(emptyRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	m := localDisk(t)
	res, err := m.Scan(context.Background(), []string{root, filepath.Join(base, "missing"), emptyRoot})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a path reached the shell as a command")
	}
	r := res[0]
	if r.Error != "" || len(r.Models) != 3 {
		t.Fatalf("root: %+v", r)
	}
	byName := map[string]domain.ModelScan{}
	for _, mdl := range r.Models {
		byName[mdl.Name] = mdl
	}
	q := byName["Qwen3.5-27B-Instruct"]
	if len(q.Variants) != 2 || q.Variants[0].Name != "BF16" || q.Variants[0].Bytes < 9000 || q.Variants[0].Bytes > 9000+8192 || q.Variants[1].Name != "Q4_K_M" {
		t.Errorf("Qwen: %+v", q)
	}
	if q.Bytes < 14000 {
		t.Errorf("Qwen total %d", q.Bytes)
	}
	odd := byName["odd name\nwith newline"]
	if len(odd.Variants) != 1 || odd.Variants[0].Name != "v 1" || odd.Newest == nil {
		t.Errorf("odd: %+v", odd)
	}
	p := r.Partials
	if p.Count != 2 || p.Bytes != 5500 || len(p.Largest) != 2 || p.Largest[0].Bytes != 4000 ||
		p.Largest[0].Path != "Big-Model/.cache/huggingface/download/shard-0001.safetensors.incomplete" || time.Since(p.Largest[0].Mtime) > time.Hour {
		t.Errorf("partials: %+v", p)
	}
	if p.CacheBytes < 5510 {
		t.Errorf("the .cache directory holds the partials: %d", p.CacheBytes)
	}
	// the hidden bytes also show as the .cache variant of the model
	hidden := false
	for _, v := range byName["Big-Model"].Variants {
		hidden = hidden || (v.Name == ".cache" && v.Bytes >= 5510)
	}
	if !hidden {
		t.Errorf("Big-Model: %+v", byName["Big-Model"])
	}
	if res[1].Error != "not a directory" {
		t.Errorf("missing root: %+v", res[1])
	}
	if e := res[2]; e.Error != "" || len(e.Models) != 0 || e.Partials.Count != 0 || e.Partials.CacheBytes != 0 {
		t.Errorf("empty root: %+v", e)
	}
	// the same scan twice gives the same answer
	again, err := m.Scan(context.Background(), []string{root})
	if err != nil || again[0].Partials.Bytes != 5500 {
		t.Errorf("second scan: %v %+v", err, again)
	}
}

func TestShellFreeOverRealPaths(t *testing.T) {
	base := t.TempDir()
	odd := filepath.Join(base, "my disk's 'x'; true")
	if err := os.Mkdir(odd, 0o700); err != nil {
		t.Fatal(err)
	}
	m := localDisk(t)
	got, err := m.Free(context.Background(), []string{"/", "/dev", base, odd, filepath.Join(base, "nope")})
	if err != nil {
		t.Fatal(err)
	}
	// "/" always is a mount point, and so is /dev; a directory that merely exists is not
	// (it would otherwise report the free space of the filesystem above it)
	for i := 0; i < 2; i++ {
		v := got[i]
		if v.Error != "" || v.NotMounted || v.SizeBytes <= 0 || v.FreeBytes <= 0 || v.FreeBytes > v.SizeBytes {
			t.Errorf("[%d] %+v", i, v)
		}
	}
	for i := 2; i < 5; i++ {
		if !got[i].NotMounted || got[i].Error != "" || got[i].FreeBytes != 0 || got[i].SizeBytes != 0 {
			t.Errorf("[%d] a directory that is not a mount point: %+v", i, got[i])
		}
	}
	if _, err := m.Free(context.Background(), []string{"relative"}); err == nil {
		t.Error("a relative path was accepted")
	}
	if got, err := m.Free(context.Background(), nil); err != nil || got != nil {
		t.Errorf("no paths: %v %v", got, err)
	}
}

// The fake machine answers from files, and a scan waits while hold.scan exists.
func TestFakeDisk(t *testing.T) {
	dir := t.TempDir()
	f, err := NewFake(dir)
	if err != nil {
		t.Fatal(err)
	}
	put := func(name, text string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := f.Free(context.Background(), []string{"/"})
	if err != nil || got[0].Error == "" {
		t.Fatalf("no file: %+v %v", got, err)
	}
	put("disk_free.json", `{"/": {"size_bytes": 1000, "used_bytes": 400, "free_bytes": 600}}`)
	got, err = f.Free(context.Background(), []string{"/", "/other"})
	if err != nil || got[0].FreeBytes != 600 || got[0].Path != "/" || got[1].Error == "" {
		t.Fatalf("free: %+v %v", got, err)
	}
	put("disk_free.json", `{"/": {"size_bytes": 1000, "used_bytes": 400, "free_bytes": 600}, "/mnt/usb": {"not_mounted": true}}`)
	got, err = f.Free(context.Background(), []string{"/", "/mnt/usb"})
	if err != nil || got[0].NotMounted || !got[1].NotMounted || got[1].Error != "" || got[1].Path != "/mnt/usb" {
		t.Fatalf("free with a volume not mounted: %+v %v", got, err)
	}
	put("disk_scan.json", `{"/models": {"total_bytes": 50, "models": [{"name": "m", "bytes": 50, "variants": []}], "partials": {"count": 1, "bytes": 5}}}`)
	put("hold.scan", "")
	done := make(chan []domain.ModelRootScan, 1)
	go func() { r, _ := f.Scan(context.Background(), []string{"/models", "/nothing"}); done <- r }()
	select {
	case <-done:
		t.Fatal("the scan did not wait for hold.scan")
	case <-time.After(150 * time.Millisecond):
	}
	if err := os.Remove(filepath.Join(dir, "hold.scan")); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-done:
		if r[0].TotalBytes != 50 || r[0].Path != "/models" || r[0].Partials.Largest == nil || r[1].Error == "" {
			t.Errorf("scan: %+v", r)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the scan did not end")
	}
	// a cancelled context ends a held scan
	put("hold.scan", "")
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(50 * time.Millisecond); cancel() }()
	if _, err := f.Scan(ctx, []string{"/models"}); err == nil {
		t.Error("a cancelled scan returned no error")
	}
}

// The scan script also works as the SSH form sends it: base64, decoded and evaluated by bash.
func TestScanScriptThroughTheRemoteWrapper(t *testing.T) {
	base := t.TempDir()
	writeSized(t, filepath.Join(base, "m1", "v1", "f.gguf"), 2000)
	m := localDisk(t)
	script := m.pre + scanScript([]string{base}, time.Minute)
	m.argv = func(s string) []string { return []string{"bash", "-c", RemoteCommand(s)} }
	out, err := m.try(context.Background(), script[len(m.pre):], time.Minute, 1)
	if err != nil {
		t.Fatal(err)
	}
	res, err := parseScan([]byte(out), []string{base})
	if err != nil || res[0].Error != "" || len(res[0].Models) != 1 || res[0].Models[0].Name != "m1" {
		t.Errorf("%+v %v", res, err)
	}
}
