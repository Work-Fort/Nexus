// SPDX-License-Identifier: Apache-2.0
package config

import (
	"context"
	"os"
)

// ResolveDaemonAddr picks the daemon URL a client command talks to when nothing names one
// for that command alone. The order is the VM commands': addr (an --addr flag), NEXUS_ADDR,
// the discovered daemons list (the first healthy one, see SelectHealthyDaemon), "listen" in
// the configuration file cfgPath, then def.
func ResolveDaemonAddr(ctx context.Context, addr string, daemons []string, cfgPath, def string) string {
	if addr != "" {
		return addr
	}
	if env := os.Getenv("NEXUS_ADDR"); env != "" {
		return env
	}
	if len(daemons) > 0 {
		return SelectHealthyDaemon(ctx, daemons, DefaultDaemonProbeTimeout)
	}
	_ = LoadConfig(cfgPath)
	if listen := GetString("listen"); listen != "" {
		return "http://" + listen
	}
	return def
}
