// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"fmt"
	"strconv"
)

// LauncherClientEnv is the trusted job launcher's handoff contract for a KATA_INFERENCE step
// (documented in docs/kata.md). It validates the generic channel variables Nexus injected
// (host CID 2, port >= MinInferencePort), returns the client environment the launcher sets
// (an OpenAI-compatible vsock base URL and a positive output-token cap no larger than the
// grant's), and removes both NEXUS_VSOCK_* variables so nothing Nexus-named reaches the exec'd
// guest workload. clientPrefix names the client's variables (for example "ADJUTANT"), so the
// contract stays generic: Nexus itself never injects client-named variables.
func LauncherClientEnv(env map[string]string, clientPrefix string, grantMaxTokens, wantMaxOutput int) (map[string]string, error) {
	cid, ok := env[EnvVsockHostCID]
	if !ok || cid != strconv.FormatUint(uint64(VsockHostCID), 10) {
		return nil, fmt.Errorf("%w: %s must be %d", ErrChannelRefused, EnvVsockHostCID, VsockHostCID)
	}
	p, err := strconv.ParseUint(env[EnvVsockInferencePort], 10, 32)
	if err != nil {
		return nil, fmt.Errorf("%w: %s is not a port", ErrChannelRefused, EnvVsockInferencePort)
	}
	if err := ValidateInferencePort(uint32(p)); err != nil {
		return nil, err
	}
	if clientPrefix == "" || grantMaxTokens <= 0 || wantMaxOutput <= 0 {
		return nil, fmt.Errorf("%w: client prefix and positive token caps are required", ErrChannelRefused)
	}
	out := make(map[string]string, len(env)+2)
	for k, v := range env {
		if k == EnvVsockHostCID || k == EnvVsockInferencePort {
			continue
		}
		out[k] = v
	}
	out[clientPrefix+"_OPENAI_BASE_URL"] = fmt.Sprintf("vsock://%d:%d/v1", VsockHostCID, p)
	out[clientPrefix+"_MAX_OUTPUT_TOKENS"] = strconv.Itoa(min(wantMaxOutput, grantMaxTokens))
	return out, nil
}
