// Package machine holds the adapters for the test machine: a shell adapter in a local form
// (the normal one) and an SSH form, and a fake
// that uses a local directory and a mock server.
package machine

import (
	"bufio"
	"io"
	"regexp"
	"strconv"
	"strings"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

var (
	journalEventRE = regexp.MustCompile(`.*(capture_refused|snapshot[a-z_]*).*reason=([a-z_]+)`)
	kvRE           = regexp.MustCompile(`^[a-z_]+=[A-Za-z0-9_./:-]+$`)
	countLineRE    = regexp.MustCompile(`^(\d+) ((?:capture_refused|snapshot[a-z_]*) [a-z_]+)$`)
)

// kvTokens keeps the key=value tokens of a log line and drops everything else.
func kvTokens(line string) string {
	var keep []string
	for _, t := range strings.Fields(line) {
		if kvRE.MatchString(t) {
			keep = append(keep, t)
		}
	}
	return strings.Join(keep, " ")
}

// parseJournal reads the three marked sections the remote journal query prints. It streams
// the input; anything unexpected is dropped.
func parseJournal(r io.Reader) domain.JournalCounts {
	out := domain.JournalCounts{Counts: map[string]int{}}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), 64*1024)
	section := ""
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "@@") {
			section = line[2:]
			continue
		}
		switch section {
		case "configured":
			if out.Configured == "" {
				out.Configured = kvTokens(line)
			}
		case "counts":
			if m := countLineRE.FindStringSubmatch(line); m != nil {
				n, _ := strconv.Atoi(m[1])
				out.Counts[strings.Replace(m[2], " ", ":", 1)] = n
			}
		case "byte_capacity":
			if n, err := strconv.Atoi(line); err == nil {
				out.ByteCapacity = n
			}
		}
	}
	return out
}
