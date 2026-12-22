package client

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	api "github.com/Work-Fort/Nexus/scheduler/internal/client"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// buildCommands are the verbs of build jobs: build writes and queues one, artifacts lists or
// downloads what one kept (the daemon must have builds.serve_artifacts on).
func buildCommands(base func() string, fleet func() ([]api.Machine, bool)) []*cobra.Command {
	c := func() *api.Client { return api.New(base()) }
	var b struct {
		repo, url, id, owner, notes, topic string
		params                             []string
		priority, timeout                  int
		after                              []string
		place                              bool
	}
	build := &cobra.Command{Use: "build PROFILE REF (--repo NAME | --url URL)", Short: "Queue a build job: a profile of the daemon's builds, a commit or ref, the repository, and the profile's parameters (nexus format lists the profiles)",
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if (b.repo == "") == (b.url == "") {
				return errors.New("give --repo (a repository the profile names) or --url (one its repo_patterns allow)")
			}
			blk := map[string]any{"profile": args[0], "ref": args[1]}
			if b.repo != "" {
				blk["repo"] = b.repo
			} else {
				blk["url"] = b.url
			}
			if len(b.params) > 0 {
				p := map[string]string{}
				for _, kv := range b.params {
					k, v, ok := strings.Cut(kv, "=")
					if !ok || k == "" {
						return fmt.Errorf("--param %q: NAME=VALUE", kv)
					}
					p[k] = v
				}
				blk["params"] = p
			}
			if b.timeout > 0 {
				blk["timeout_min"] = b.timeout
			}
			owner := b.owner
			if owner == "" {
				owner = os.Getenv("USER")
			}
			doc := map[string]any{"owner": owner, "build": blk}
			if b.id != "" {
				doc["id"] = b.id
			}
			if b.priority != 0 {
				doc["priority"] = b.priority
			}
			if b.notes != "" {
				doc["notes"] = b.notes
			}
			if b.topic != "" {
				doc["notify"] = map[string]any{"topic": b.topic}
			}
			if len(b.after) > 0 {
				doc["start_after"] = b.after
			}
			raw, _ := json.Marshal(doc)
			cl := c()
			if b.place {
				pc, err := placed(cmd, fleet, raw)
				if err != nil {
					return err
				}
				cl = pc
			}
			var j jobView
			if err := cl.JSON(cmd.Context(), http.MethodPost, "/v1/jobs", raw, &j); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "queued build %s (priority %d)\n", j.ID, j.Priority)
			return nil
		}}
	build.Flags().StringVar(&b.repo, "repo", "", "a repository the profile names")
	build.Flags().StringVar(&b.url, "url", "", "an https:// or ssh:// URL the profile's repo_patterns allow")
	build.Flags().StringArrayVar(&b.params, "param", nil, "NAME=VALUE: a parameter of the profile (repeat for more)")
	build.Flags().StringVar(&b.id, "id", "", "the job's id (assigned when left out)")
	build.Flags().StringVar(&b.owner, "owner", "", "the job's owner (default: $USER)")
	build.Flags().StringVar(&b.notes, "notes", "", "free text for people")
	build.Flags().StringVar(&b.topic, "topic", "", "the ntfy topic of the job's notices")
	build.Flags().IntVar(&b.priority, "priority", 0, "the job's priority, -100 to 100")
	build.Flags().IntVar(&b.timeout, "timeout", 0, "minutes, at most the profile's timeout_min")
	build.Flags().StringSliceVar(&b.after, "after", nil, "job ids the build waits for (start_after)")
	build.Flags().BoolVar(&b.place, "place", false, "choose the machine with the most room in its builds pool among the machines of machines.yaml (-l limits them by label), queue the build there and say why")

	var outDir, only string
	var asJSON bool
	artifacts := &cobra.Command{Use: "artifacts JOB", Short: "List a build job's artifacts, or download them with -o DIR (each checked against its sha256). Needs builds.serve_artifacts on the daemon",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var l struct {
				Job       string            `json:"job"`
				State     string            `json:"state"`
				Commit    string            `json:"commit"`
				Artifacts []domain.Artifact `json:"artifacts"`
				Bytes     int64             `json:"bytes"`
				Removed   bool              `json:"removed"`
			}
			if err := c().JSON(cmd.Context(), http.MethodGet, "/v1/jobs/"+url.PathEscape(args[0])+"/artifacts", nil, &l); err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if outDir == "" {
				if asJSON {
					enc := json.NewEncoder(out)
					enc.SetIndent("", "  ")
					return enc.Encode(l)
				}
				_, _ = fmt.Fprintf(out, "%s %s commit %s: %d artifacts, %d bytes", l.Job, l.State, l.Commit, len(l.Artifacts), l.Bytes)
				if l.Removed {
					_, _ = fmt.Fprint(out, " (removed by the retention)")
				}
				_, _ = fmt.Fprintln(out)
				tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
				for _, a := range l.Artifacts {
					_, _ = fmt.Fprintf(tw, "%s\t%d\t%s\n", a.Name, a.Bytes, a.SHA256)
				}
				return tw.Flush()
			}
			if l.Removed {
				return errors.New("the retention removed this job's artifacts")
			}
			n := 0
			for _, a := range l.Artifacts {
				if only != "" && a.Name != only {
					continue
				}
				if err := fetchArtifact(cmd, c(), args[0], a, outDir); err != nil {
					return err
				}
				n++
				_, _ = fmt.Fprintf(out, "%s\t%d bytes\tsha256 ok\n", a.Name, a.Bytes)
			}
			if only != "" && n == 0 {
				return fmt.Errorf("the job has no artifact %q", only)
			}
			return nil
		}}
	artifacts.Flags().StringVarP(&outDir, "out", "o", "", "download the artifacts into this directory (their paths kept)")
	artifacts.Flags().StringVar(&only, "name", "", "with -o: only this artifact")
	artifacts.Flags().BoolVar(&asJSON, "json", false, "print the list as JSON")
	return []*cobra.Command{build, artifacts}
}

// fetchArtifact downloads one artifact into dir under its name, through a temporary file, and
// checks its size and sha256 before it takes the name.
func fetchArtifact(cmd *cobra.Command, c *api.Client, job string, a domain.Artifact, dir string) error {
	rel := filepath.FromSlash(a.Name)
	if !filepath.IsLocal(rel) {
		return fmt.Errorf("artifact %q: not a relative path", a.Name)
	}
	to := filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(to), ".artifact-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	h := sha256.New()
	cw := &countWriter{w: io.MultiWriter(tmp, h)}
	_, err = c.Stream(cmd.Context(), "/v1/jobs/"+url.PathEscape(job)+"/artifacts/content?name="+url.QueryEscape(a.Name), cw)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if cw.n != a.Bytes || hex.EncodeToString(h.Sum(nil)) != a.SHA256 {
		return fmt.Errorf("artifact %q: the download does not match its size and sha256", a.Name)
	}
	return os.Rename(tmp.Name(), to)
}

type countWriter struct {
	w io.Writer
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// BuildQueueLines are the lines "status" adds on standard error for the queue's builds and
// memory claims: none on a daemon without them.
func BuildQueueLines(b []byte) []string {
	var q struct {
		Builds        []domain.BackgroundRun `json:"builds"`
		BuildsPending int                    `json:"builds_pending"`
		BuildSlots    int                    `json:"build_slots"`
		BuildsHeld    string                 `json:"builds_held"`
		Memory        *domain.MemoryClaims   `json:"memory"`
		HeldFor       string                 `json:"held_for"`
		Cluster       *domain.ClusterState   `json:"cluster"`
	}
	if json.Unmarshal(b, &q) != nil {
		return nil
	}
	var out []string
	if q.HeldFor != "" {
		out = append(out, "Held: "+q.HeldFor+" (this machine starts nothing of its own meanwhile)")
	}
	if c := q.Cluster; c != nil && c.Job != nil {
		out = append(out, ClusterJobLine(c.Job.ID, c.Job.State, c.Job.Hold))
	}
	if c := q.Cluster; c != nil {
		out = append(out, ClusterLinkLines(c.Links)...)
	}
	if q.BuildSlots > 0 {
		l := fmt.Sprintf("Builds: %d of %d slots running, %d waiting", len(q.Builds), q.BuildSlots, q.BuildsPending)
		if q.BuildsHeld != "" {
			l += "; held: " + q.BuildsHeld
		}
		out = append(out, l)
	}
	if m := q.Memory; m != nil {
		out = append(out, MemoryLine(m))
	}
	return out
}

// CloudAttemptsLine says which attempt a retried cloud build is on and how each earlier
// attempt ended.
func CloudAttemptsLine(r *domain.BuildRun) string {
	parts := make([]string, 0, len(r.CloudAttempts))
	for i, a := range r.CloudAttempts {
		parts = append(parts, fmt.Sprintf("%d %s", i+1, a.Code))
	}
	return fmt.Sprintf("Cloud attempts: %d (earlier: %s), task %s", len(r.CloudAttempts)+1, strings.Join(parts, ", "), r.CloudTask)
}

// MemoryLine says what is claimed of the machine's memory.
func MemoryLine(m *domain.MemoryClaims) string {
	l := fmt.Sprintf("Memory: %.0f of %.0f GiB claimed (main %s %.0f, builds %.0f, kept workspaces %.1f), %.1f free",
		m.MainGiB+m.BuildsGiB+m.KeptGiB, m.UsableGiB, m.Main, m.MainGiB, m.BuildsGiB, m.KeptGiB, m.FreeGiB)
	if m.ReservedGiB > 0 {
		l += fmt.Sprintf("; %.0f reserved", m.ReservedGiB)
	}
	return l
}

// BuildJobLines are the lines "status ID" adds for a build job, and for any job that waits for
// memory, a quiet job or the builds.
func BuildJobLines(b []byte) []string {
	var j struct {
		Hold string `json:"hold"`
		Spec struct {
			Quiet      bool              `json:"quiet"`
			Build      *domain.BuildSpec `json:"build"`
			Place      *domain.PlaceSpec `json:"place"`
			PlacedBy   *domain.PlacedBy  `json:"placed_by"`
			ClusterJob bool              `json:"cluster_job"`
		} `json:"spec"`
		Run struct {
			Build   *domain.BuildRun    `json:"build"`
			Cluster *domain.ClusterRun  `json:"cluster"`
			Hold    *domain.ClusterHold `json:"hold"`
		} `json:"run"`
		ID    string `json:"id"`
		State string `json:"state"`
	}
	if json.Unmarshal(b, &j) != nil {
		return nil
	}
	var out []string
	if bs := j.Spec.Build; bs != nil {
		repo := bs.Repo
		if repo == "" {
			repo = bs.URL
		}
		l := fmt.Sprintf("Build: %s of %s at %s, claims %d GiB", bs.Profile, repo, bs.Ref, bs.MemoryGiB)
		if r := j.Run.Build; r != nil {
			if r.Commit != "" {
				l += ", commit " + r.Commit
			}
			if r.Workspace != "" {
				l += ", workspace " + r.Workspace
				if r.Reused {
					l += " (reused)"
				}
			}
			if len(r.Artifacts) > 0 {
				l += fmt.Sprintf("; %d artifacts, %d bytes", len(r.Artifacts), r.ArtifactBytes)
			}
			if r.ArtifactsRemoved {
				l += " (removed by the retention)"
			}
		}
		out = append(out, l)
		if r := j.Run.Build; r != nil && len(r.CloudAttempts) > 0 {
			out = append(out, CloudAttemptsLine(r))
		}
	}
	if j.Spec.Quiet {
		out = append(out, "Quiet: no build runs beside this job")
	}
	if pb := j.Spec.PlacedBy; pb != nil {
		out = append(out, "Placed by: "+pb.Head+"/"+pb.Job)
	}
	if p := j.Spec.Place; p != nil {
		out = append(out, ClusterLine(p, j.Run.Cluster))
	}
	if j.Spec.ClusterJob {
		out = append(out, ClusterJobLine(j.ID, j.State, j.Run.Hold))
	}
	if j.Hold != "" {
		out = append(out, "Hold: "+j.Hold)
	}
	return out
}

// ClusterLine says where a head's placed job is: its member and the member job's state, or
// that it waits to be placed.
func ClusterLine(p *domain.PlaceSpec, c *domain.ClusterRun) string {
	l := "Cluster: " + p.Lane + " job"
	if p.Selector != "" {
		l += " for " + p.Selector
	}
	switch {
	case c == nil || c.MemberJob == "":
		l += ", not placed yet"
		if c != nil && c.Waiting != "" {
			l += " (" + c.Waiting + ")"
		}
	default:
		state := c.MemberState
		if c.Unknown {
			state = "unknown (the member does not answer)"
		}
		l += fmt.Sprintf(", on %s as %s, %s", c.Member, c.MemberJob, state)
		if c.MemberError != "" {
			l += " (" + c.MemberError + ")"
		}
		if c.Steps > 0 {
			l += fmt.Sprintf(", %d of %d steps", c.StepsDone, c.Steps)
		}
	}
	if c != nil && c.Placements > 1 {
		l += fmt.Sprintf("; placement %d", c.Placements)
	}
	return l
}

// ClusterJobLine says where a cluster job's holds on the members stand: each member's hold,
// and what a member that drains still runs.
func ClusterJobLine(id, state string, h *domain.ClusterHold) string {
	l := "Cluster job " + id + ": "
	if h == nil {
		return l + "the drain begins at the head's next look"
	}
	l += h.Phase
	if h.Error != "" {
		l += " (" + h.Error + ")"
	}
	if h.Phase == domain.HoldWaiting {
		return l + ": " + h.Waiting
	}
	var parts []string
	for _, m := range h.Members {
		p := m.Member + " " + m.State
		switch {
		case m.State == domain.WorkerWaiting && m.Waiting != "":
			p += " (" + m.Waiting + ")"
		case m.Error != "":
			p += " (" + m.Error + ")"
		case m.Evicted != "":
			p += " (" + m.Evicted + ")"
		}
		if m.Link != "" {
			p += " at " + m.Address + " on " + m.Link
		}
		parts = append(parts, p)
	}
	if len(parts) > 0 {
		l += ": " + strings.Join(parts, "; ")
	}
	if h.Reason != "" {
		l += " [" + h.Reason + "]"
	}
	return l
}

// ClusterLinkLines say a head's link graph (cluster.links), a line per pair:
// "  head - m2 = 40 Gb/s rdma: link back 10.0.2.1 - 10.0.2.2, 2 rails, 40 Gb/s rdma, 31 Gb/s ip
// (measured 2026-12-05)", the pair's total (the sum of its measured links) first.
func ClusterLinkLines(pairs []domain.ClusterPair) []string {
	if len(pairs) == 0 {
		return nil
	}
	out := []string{"Cluster links (cluster.links):"}
	for _, p := range pairs {
		var links []string
		for _, l := range p.Links {
			s := "link"
			if l.Name != "" {
				s += " " + l.Name
			}
			s += " " + l.Addresses[0] + " - " + l.Addresses[1]
			if l.Rails > 1 {
				s += fmt.Sprintf(", %d rails", l.Rails)
			}
			measured := false
			if l.RDMAGbps != nil {
				s += ", " + domain.FmtGbps(*l.RDMAGbps) + " Gb/s rdma"
				measured = true
			}
			if l.IPGbps != nil {
				s += ", " + domain.FmtGbps(*l.IPGbps) + " Gb/s ip"
				measured = true
			}
			if !measured {
				s += ", not measured"
			}
			if l.MeasuredAt != "" {
				s += " (measured " + l.MeasuredAt + ")"
			}
			links = append(links, s)
		}
		total := domain.PairRateOf(p)
		if p.Total != nil {
			total = *p.Total
		}
		out = append(out, "  "+p.Machines[0]+" - "+p.Machines[1]+" = "+total.Words()+": "+strings.Join(links, "; "))
	}
	return out
}
