// SPDX-License-Identifier: Apache-2.0
package cloudstage

import (
	"fmt"
	"strconv"
	"strings"
)

// OwnerEnv names the init container's variable holding the main container's
// numeric user, "<uid>" or "<uid>:<gid>". When it is set, the init container
// hands the shared volume to that user; when it is not, it leaves the volume
// usable by any user (see the stager's Init).
const OwnerEnv = "NEXUS_STAGE_OWNER"

// Owner is a numeric user and group. GID -1 leaves the group unchanged.
type Owner struct {
	UID, GID int
}

// ParseOwner reads "<uid>" or "<uid>:<gid>", both numeric. A named user or
// group is refused: the init container's image does not carry the main
// image's /etc/passwd, so it cannot resolve names.
func ParseOwner(s string) (Owner, error) {
	u, g, hasGroup := strings.Cut(s, ":")
	uid, err := parseID(u)
	if err != nil {
		return Owner{}, fmt.Errorf("owner %q: user: %w", s, err)
	}
	o := Owner{UID: uid, GID: -1}
	if hasGroup {
		if o.GID, err = parseID(g); err != nil {
			return Owner{}, fmt.Errorf("owner %q: group: %w", s, err)
		}
	}
	return o, nil
}

func parseID(s string) (int, error) {
	if s == "" {
		return 0, fmt.Errorf("empty")
	}
	n, err := strconv.ParseUint(s, 10, 31)
	if err != nil {
		return 0, fmt.Errorf("%q is not a numeric id", s)
	}
	return int(n), nil
}

// NumericOwner returns user as an OwnerEnv value when it is a numeric
// "<uid>" or "<uid>:<gid>", the form a container runtime's user field takes.
// A named user, or none, returns false: the init container then falls back
// to a volume any user can use.
func NumericOwner(user string) (string, bool) {
	if user == "" {
		return "", false
	}
	if _, err := ParseOwner(user); err != nil {
		return "", false
	}
	return user, true
}
