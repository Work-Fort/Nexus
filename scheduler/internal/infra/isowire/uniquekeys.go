package isowire

import "github.com/Work-Fort/Nexus/scheduler/internal/domain"

// MaxDepth bounds the nesting of a v2 document.
const MaxDepth = domain.MaxJSONDepth

// CheckUniqueKeys: see domain.CheckUniqueJSONKeys (one implementation shared by every path).
func CheckUniqueKeys(raw []byte) error { return domain.CheckUniqueJSONKeys(raw) }

// LowerCamel: see domain.LowerCamel.
func LowerCamel(s string) string { return domain.LowerCamel(s) }
