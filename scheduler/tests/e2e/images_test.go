package e2e

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Images built on the machine, end to end: a build job runs with the model server
// stopped and leaves an image in the store; the job behind it runs from that image.
func TestLocalImagesEndToEnd(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	const tag = "main-0123456789ab"
	const ref = "localhost/gufo-runtime:" + tag
	id := strings.Repeat("5e", 32)
	write := func(name, doc string) string {
		file := filepath.Join(d.dir, name)
		must(t, os.WriteFile(file, []byte(doc), 0o600))
		return file
	}
	uses := write("uses.json", `{"id":"uses","owner":"e2e","server":{"image_tag":"`+tag+`","flags":{"--sessions":6}},"steps":[{"tool":"fake","args":["exp1","--spans","3","--sleep","0.3"]}]}`)

	// not built yet: said at validation, rendered with Pull=never, and refused at run time
	out, code := d.CLI("validate", uses)
	if code != 0 || !strings.Contains(out, "ok\n") || !strings.Contains(out, "warning: the image "+ref+" is not on the test machine now") {
		t.Fatalf("validate: %d %s", code, out)
	}
	out, code = d.CLI("render", uses)
	if code != 0 || !strings.Contains(out, "\nImage="+ref+"\nPull=never\n") {
		t.Fatalf("render: %d\n%s", code, out)
	}
	for want, doc := range map[string]string{
		"or be the tag of a locally built image":                         `{"owner":"e","server":{"image_tag":"latest"},"steps":[{"tool":"fake","args":["exp1"]}]}`,
		"image_tag, flags, volumes, service, companions and environment": `{"owner":"e","server":{"image_tag":"` + tag + `","image_name":"docker.io/x/y"},"steps":[{"tool":"fake","args":["exp1"]}]}`,
		"the tool fake needs the model server":                           `{"owner":"e","server":"stopped","steps":[{"tool":"fake","args":["exp1"]}]}`,
	} {
		if out, code := d.CLI("validate", write("bad.json", doc)); code == 0 || !strings.Contains(out, want) {
			t.Errorf("validate: want %q, got (%d) %s", want, code, out)
		}
	}
	if out, code := d.CLI("add", write("early.json", strings.Replace(mustRead(t, uses), `"id":"uses"`, `"id":"early"`, 1))); code != 0 || !strings.Contains(out, "warning: the image") {
		t.Fatalf("add: %d %s", code, out)
	}
	early := d.WaitJob("early", "done", "failed")
	if early["state"] != "failed" || early["error"] != "image_absent" {
		t.Fatalf("a job whose image is absent: %v %v", early["state"], early["error"])
	}
	if restarts := strings.Fields(d.Machine("restarts")); len(restarts) != 0 {
		t.Errorf("the server was restarted for an image that is not there: %v", restarts)
	}

	// the build, with the server stopped, then the job that uses what it built
	build := write("build.json", fmt.Sprintf(`{"id":"build","owner":"e2e","priority":5,"server":"stopped","steps":[{"tool":"build","args":["exp1","--no-server","--spans","4","--sleep","0.4","--image-store",%q,"--image",%q]}]}`,
		filepath.Join(d.dir, "machine", "images"), ref+" "+id))
	if out, code := d.CLI("add", build); code != 0 {
		t.Fatalf("add: %d %s", code, out)
	}
	if out, code := d.CLI("add", uses); code != 0 || !strings.Contains(out, "warning: the image") {
		t.Fatalf("add behind the build: %d %s", code, out)
	}
	q := d.WaitQueue("the server is stopped for the build", func(q map[string]any) bool { return q["current_job"] == "build" && q["server_stopped"] == true })
	if q["installed"] != "baseline" {
		t.Errorf("installed during the build: %v", q["installed"])
	}
	if st := strings.TrimSpace(d.Machine("state")); st != "inactive" {
		t.Errorf("the service during the build: %q", st)
	}
	if got := strings.TrimSpace(d.Machine("companion-side-lock.service")); got != "inactive" {
		t.Errorf("the companion during the build: %q", got)
	}
	b := d.WaitJob("build", "done", "failed")
	run, _ := b["run"].(map[string]any)
	if b["state"] != "done" || run["server_stopped"] != true || run["restarted"] != false {
		t.Fatalf("the build: %v %v %v", b["state"], b["error"], run)
	}
	u := d.WaitJob("uses", "done", "failed")
	run, _ = u["run"].(map[string]any)
	if u["state"] != "done" || run["image_id"] != id {
		t.Fatalf("the job that uses the image: %v %v image %v", u["state"], u["error"], run["image_id"])
	}
	props, _ := run["props"].(map[string]any)
	if props["total_slots"] != float64(6) {
		t.Errorf("props: %v", props)
	}
	d.WaitQueue("the baseline is back, the server and the companion run", func(q map[string]any) bool {
		return q["current_job"] == nil && q["installed"] == "baseline" && q["server_stopped"] == nil && q["stopped_companions"] == nil
	})
	if n := d.slots(t); n != 4 {
		t.Errorf("%d slots at the end", n)
	}
	if got := strings.TrimSpace(d.Machine("companion-side-lock.service")); got != "active" {
		t.Errorf("the companion at the end: %q", got)
	}
	if out, code := d.CLI("status", "uses"); code != 0 || !strings.Contains(out, `"image_id": "`+id+`"`) {
		t.Errorf("status does not show the image id: %d", code)
	}
	if out, code := d.CLI("format", "--tools"); code != 0 || !strings.Contains(out, "locally built images: localhost/gufo-runtime:TAG") ||
		!strings.Contains(out, "needs the model server no") || !strings.Contains(out, "builds images") {
		t.Errorf("format --tools: %d\n%s", code, out)
	}

	// the tag built again: the same job document is another configuration now
	must(t, os.WriteFile(filepath.Join(d.dir, "machine", "images"), []byte(ref+" "+strings.Repeat("6f", 32)+"\n"), 0o600))
	for _, name := range []string{"again1", "again2"} {
		if out, code := d.CLI("add", write(name+".json", strings.Replace(mustRead(t, uses), `"id":"uses"`, `"id":"`+name+`"`, 1))); code != 0 || strings.Contains(out, "warning") {
			t.Fatalf("add: %d %s", code, out)
		}
	}
	a1, a2 := d.WaitJob("again1", "done", "failed"), d.WaitJob("again2", "done", "failed")
	r1, _ := a1["run"].(map[string]any)
	r2, _ := a2["run"].(map[string]any)
	if r1["image_id"] != strings.Repeat("6f", 32) || r2["image_id"] != r1["image_id"] || r2["restarted"] != false {
		t.Errorf("after the rebuild: %v then %v", r1, r2)
	}
	// the metric carries the image as a short label while a job runs: read from the text
	d.WaitQueue("idle again", func(q map[string]any) bool { return q["current_job"] == nil && q["installed"] == "baseline" })
}

func mustRead(t *testing.T, file string) string {
	t.Helper()
	b, err := os.ReadFile(file)
	must(t, err)
	return string(b)
}
