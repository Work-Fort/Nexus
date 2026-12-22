// SPDX-License-Identifier: Apache-2.0
package cloudstage

import (
	"fmt"
	"strconv"
	"strings"
)

// Marker kinds.
const (
	MarkerStart = "start"
	MarkerEnd   = "end"
)

const markerPrefix = "::nexus-step::"

// Marker is a parsed step marker line. Exit is set only for MarkerEnd.
type Marker struct {
	Kind  string
	Index int
	Exit  int
}

// MarkerLine returns the marker line (without newline) the stager prints
// before (MarkerStart) or after (MarkerEnd) step index. Job output cannot
// forge one without the per-task nonce.
func MarkerLine(nonce, kind string, index, exit int) string {
	if kind == MarkerEnd {
		return fmt.Sprintf("%s%s::%s::%d::%d", markerPrefix, nonce, kind, index, exit)
	}
	return fmt.Sprintf("%s%s::%s::%d", markerPrefix, nonce, kind, index)
}

// ParseMarker reports whether line (trailing CR/LF ignored) is a marker
// carrying exactly nonce, and returns it.
func ParseMarker(line, nonce string) (Marker, bool) {
	line = strings.TrimRight(line, "\r\n")
	rest, ok := strings.CutPrefix(line, markerPrefix)
	if !ok || nonce == "" {
		return Marker{}, false
	}
	parts := strings.Split(rest, "::")
	if len(parts) < 3 || parts[0] != nonce {
		return Marker{}, false
	}
	idx, err := strconv.Atoi(parts[2])
	if err != nil || idx < 0 {
		return Marker{}, false
	}
	switch {
	case parts[1] == MarkerStart && len(parts) == 3:
		return Marker{Kind: MarkerStart, Index: idx}, true
	case parts[1] == MarkerEnd && len(parts) == 4:
		code, err := strconv.Atoi(parts[3])
		if err != nil {
			return Marker{}, false
		}
		return Marker{Kind: MarkerEnd, Index: idx, Exit: code}, true
	}
	return Marker{}, false
}
