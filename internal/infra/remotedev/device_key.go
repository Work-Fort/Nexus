// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
)

// maxDeviceIdentityField bounds kind and serial in a "register" frame.
const maxDeviceIdentityField = 256

// ErrBadDevice is the "bad_device" refusal of one device in a "register" frame: missing or
// oversized kind or serial, or a (kind, serial) duplicated in the frame.
var ErrBadDevice = errors.New("bad_device")

// DeviceKey is the stable cluster ownership key of a device: canonical(owner, kind, serial). It
// does not depend on the tunnel, the node or the session, so the same physical device always maps
// to the same ownership row. The fields are length-prefixed before hashing, so no two distinct
// triples share a key.
func DeviceKey(owner, kind, serial string) string {
	h := sha256.New()
	for _, f := range []string{owner, strings.ToLower(strings.TrimSpace(kind)), strings.TrimSpace(serial)} {
		var n [8]byte
		l := uint64(len(f))
		for i := range n {
			n[i] = byte(l >> (8 * (7 - i)))
		}
		h.Write(n[:])
		h.Write([]byte(f))
	}
	return "rdk_" + hex.EncodeToString(h.Sum(nil))[:40]
}

// RegisterDevice is one device of a "register" frame for validation.
type RegisterDevice struct {
	Kind   string
	Serial string
}

// ValidateRegisterSet checks each device of a "register" frame and returns, per index, nil or
// ErrBadDevice. Refusals are per device: the valid devices of the frame are still registered
// (full-set partial failure semantics).
func ValidateRegisterSet(devs []RegisterDevice) []error {
	out := make([]error, len(devs))
	seen := map[[2]string]int{}
	for i, d := range devs {
		kind, serial := strings.ToLower(strings.TrimSpace(d.Kind)), strings.TrimSpace(d.Serial)
		if kind == "" || serial == "" || len(d.Kind) > maxDeviceIdentityField || len(d.Serial) > maxDeviceIdentityField {
			out[i] = ErrBadDevice
			continue
		}
		k := [2]string{kind, serial}
		if j, dup := seen[k]; dup {
			out[i] = ErrBadDevice
			out[j] = ErrBadDevice
			continue
		}
		seen[k] = i
	}
	return out
}
