// SPDX-License-Identifier: Apache-2.0
package httpapi

import "time"

// Stream timings are shortened for every test in the package, once, before
// any handler runs.
func init() {
	logFollowPoll = 5 * time.Millisecond
	sseKeepalive = 20 * time.Millisecond
	peerEventRetryFirst = 5 * time.Millisecond
	peerEventRetryMax = 20 * time.Millisecond
}
