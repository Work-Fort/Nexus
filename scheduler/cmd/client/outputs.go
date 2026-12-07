package client

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"text/tabwriter"

	"github.com/spf13/cobra"

	api "github.com/Work-Fort/Nexus/scheduler/internal/client"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// outputCommands are the verbs that read a job's output (the daemon must have outputs.serve
// on; otherwise each says the feature is disabled by config).
func outputCommands(base func() string) []*cobra.Command {
	c := func() *api.Client { return api.New(base()) }

	// stream copies a GET's body to w, and says on stderr when the daemon cut the answer.
	stream := func(cmd *cobra.Command, path string, w io.Writer, hint bool) error {
		h, err := c().Stream(cmd.Context(), path, w)
		if err != nil {
			return err
		}
		if h.Get("X-Output-Truncated") == "true" {
			if hint {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "(cut at the daemon's cap; read on with --offset %s)\n", h.Get("X-Output-Next"))
			} else {
				_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "(cut at the daemon's cap)")
			}
		}
		return nil
	}
	query := func(kv ...string) string {
		v := url.Values{}
		for i := 0; i+1 < len(kv); i += 2 {
			if kv[i+1] != "" {
				v.Set(kv[i], kv[i+1])
			}
		}
		if len(v) == 0 {
			return ""
		}
		return "?" + v.Encode()
	}
	num := func(n int64) string {
		if n <= 0 {
			return ""
		}
		return strconv.FormatInt(n, 10)
	}

	var logTail int
	var logFollow, logRaw bool
	logs := &cobra.Command{Use: "logs JOB [STEP]", Short: "Print a step's log (STEP: a name or a number from 1; default the running or latest step). Needs outputs.serve on the daemon", Args: cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			step := "last"
			if len(args) == 2 {
				step = args[1]
			}
			follow := ""
			if logFollow {
				follow = "1"
			}
			raw := ""
			if logRaw {
				raw = "1"
			}
			tail := num(int64(logTail))
			if tail == "" && logFollow {
				tail = "50" // a follow starts with the last lines, like tail -f
			}
			path := "/v1/jobs/" + url.PathEscape(args[0]) + "/steps/" + url.PathEscape(step) + "/log" + query("tail", tail, "follow", follow, "raw", raw)
			err := stream(cmd, path, cmd.OutOrStdout(), true)
			if err != nil {
				// a lease runs no step: say whose it is and where the worker's journal is kept
				if b, gerr := c().Do(cmd.Context(), http.MethodGet, "/v1/jobs/"+url.PathEscape(args[0]), nil); gerr == nil {
					if l := LeaseLine(b); l != "" {
						return fmt.Errorf("%w\n%s\nA lease has no step log: the worker's journal is saved in the head job's results as worker-journal.log (nexus files JOB worker-journal.log, on the head)", err, l)
					}
				}
			}
			return err
		}}
	logs.Flags().IntVar(&logTail, "tail", 0, "print only the last N lines (the daemon caps it)")
	logs.Flags().BoolVarP(&logFollow, "follow", "f", false, "keep printing what the log gets, until the step ends (starts with the last 50 lines unless --tail says otherwise)")
	logs.Flags().BoolVar(&logRaw, "raw", false, "print the bytes even when they are not text")

	var fTail int
	var fOffset, fBytes int64
	var fRaw, fDecompress, fJSON bool
	var fOut string
	files := &cobra.Command{Use: "files JOB [PATH]", Short: "List a directory of a job's results, or print one file (PATH is inside the job's results directory). Needs outputs.serve on the daemon", Args: cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			p := ""
			if len(args) == 2 {
				p = args[1]
			}
			job := url.PathEscape(args[0])
			b, err := c().Do(cmd.Context(), http.MethodGet, "/v1/jobs/"+job+"/files"+query("path", p), nil)
			if err != nil {
				return err
			}
			var l struct {
				Kind    string               `json:"kind"`
				Entries []domain.OutputEntry `json:"entries"`
				Trunc   bool                 `json:"truncated"`
			}
			if err := json.Unmarshal(b, &l); err != nil {
				return fmt.Errorf("the daemon's answer is not JSON")
			}
			if l.Kind == domain.OutputDir {
				if fJSON {
					printJSON(cmd.OutOrStdout(), b)
					return nil
				}
				tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
				for _, e := range l.Entries {
					name := e.Name
					size := "-"
					switch e.Kind {
					case domain.OutputDir:
						name += "/"
					case domain.OutputFile:
						size = humanBytes(e.Size)
					case domain.OutputLink:
						name += " (link)"
					}
					_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\n", name, size, e.Modified.Local().Format("2006-01-02 15:04:05"))
				}
				_ = tw.Flush()
				if l.Trunc {
					_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "(the list is cut at the daemon's cap)")
				}
				return nil
			}
			flag := func(b bool) string {
				if b {
					return "1"
				}
				return ""
			}
			path := "/v1/jobs/" + job + "/files/content" + query("path", p, "tail", num(int64(fTail)), "offset", num(fOffset), "bytes", num(fBytes), "raw", flag(fRaw), "decompress", flag(fDecompress))
			var w io.Writer = cmd.OutOrStdout()
			if fOut != "" {
				f, err := os.OpenFile(fOut, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
				if err != nil {
					return fmt.Errorf("cannot create %s (it must not exist yet)", fOut)
				}
				defer func() { _ = f.Close() }()
				w = f
			}
			return stream(cmd, path, w, true)
		}}
	files.Flags().IntVar(&fTail, "tail", 0, "print only the last N lines of a file (the daemon caps it)")
	files.Flags().Int64Var(&fOffset, "offset", 0, "start at this byte")
	files.Flags().Int64Var(&fBytes, "bytes", 0, "at most this many bytes (the daemon caps it)")
	files.Flags().BoolVar(&fRaw, "raw", false, "print the bytes even when the file is not text")
	files.Flags().BoolVar(&fDecompress, "decompress", false, "read a .zst file decompressed")
	files.Flags().StringVarP(&fOut, "output", "o", "", "write the file to this new file instead of standard output")
	files.Flags().BoolVar(&fJSON, "json", false, "print a directory's listing as JSON")

	var engTail int
	engineLogs := &cobra.Command{Use: "engine-logs JOB", Short: "Print the last lines of the engine's journal while the job's engine runs. Needs outputs.serve on the daemon", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return stream(cmd, "/v1/jobs/"+url.PathEscape(args[0])+"/engine-log"+query("tail", num(int64(engTail))), cmd.OutOrStdout(), false)
		}}
	engineLogs.Flags().IntVar(&engTail, "tail", 0, "the last N lines (default 200; the daemon caps it)")

	return []*cobra.Command{logs, files, engineLogs}
}
