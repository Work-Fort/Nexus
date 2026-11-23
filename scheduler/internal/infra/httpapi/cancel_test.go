package httpapi

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/danielgtaylor/huma/v2"
)

// A request whose context ended (the client went away, or the daemon is stopping) is not an
// unhandled domain error: it maps to a status of its own and is not logged at error level.
func TestCancelledRequestIsNotLoggedAsAnError(t *testing.T) {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(old)

	cases := []struct {
		name string
		err  error
		want int
	}{
		{"cancelled", fmt.Errorf("list spans of j: %w", context.Canceled), 503},
		{"deadline", fmt.Errorf("list spans of j: %w", context.DeadlineExceeded), 504},
		{"other", errors.New("disk on fire"), 500},
	}
	for _, c := range cases {
		buf.Reset()
		var se huma.StatusError
		if !errors.As(mapDomainErr(c.err), &se) || se.GetStatus() != c.want {
			t.Errorf("%s: status %v, want %d", c.name, se, c.want)
		}
		logged := buf.String()
		if c.want == 500 {
			if !strings.Contains(logged, "level=ERROR") {
				t.Errorf("%s: an unexpected error was not logged at error level: %q", c.name, logged)
			}
		} else if strings.Contains(logged, "level=ERROR") {
			t.Errorf("%s: logged at error level: %q", c.name, logged)
		}
	}
}
