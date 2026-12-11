// SPDX-License-Identifier: Apache-2.0

package vpn

import (
	"fmt"
	"strings"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// New creates a domain.VPNProvider matching cfg.Provider.
// Empty or "none" returns NoopProvider; any other provider name resolves `nexus-vpn-<provider>`.
func New(cfg Config) (domain.VPNProvider, error) {
	name := strings.ToLower(strings.TrimSpace(cfg.Provider))
	if name == "" || name == "none" {
		return NoopProvider{}, nil
	}
	for _, c := range name {
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return nil, fmt.Errorf("invalid vpn provider name %q", cfg.Provider)
		}
	}
	cfg.Provider = name
	return NewExecProvider(cfg)
}
