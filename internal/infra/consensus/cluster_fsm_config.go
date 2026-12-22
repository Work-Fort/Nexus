// SPDX-License-Identifier: Apache-2.0
package consensus

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
)

// ConfigAbsent is the OpSetConfig precondition for a section that does not exist yet.
const ConfigAbsent = "absent"

// ErrConfigConflict reports an OpSetConfig whose precondition no longer held.
var ErrConfigConflict = errors.New("config section changed since it was read")

// ConfigBodyHash returns the precondition value for a stored section body.
func ConfigBodyHash(body json.RawMessage) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// ConfigObserver is told about a replicated config section after OpSetConfig applies it.
// It runs after the FSM lock is released, so it may read the FSM.
type ConfigObserver func(section string, body json.RawMessage)

// SetConfigObserver registers fn as the config observer (nil removes it).
func (f *ClusterFSM) SetConfigObserver(fn ConfigObserver) {
	f.observerMu.Lock()
	f.configObserver = fn
	f.observerMu.Unlock()
}

func (f *ClusterFSM) notifyConfig(section string, body json.RawMessage) {
	f.observerMu.RLock()
	fn := f.configObserver
	f.observerMu.RUnlock()
	if fn != nil {
		fn(section, body)
	}
}

// applySetConfig writes one config section, honouring the command's precondition. It
// reports whether the section was written. It runs inside the entry's transaction.
func (f *ClusterFSM) applySetConfigLocked(cmd CoordinationCommand) (bool, error) {
	if cmd.Precondition != "" {
		var body string
		err := f.x().QueryRow(`SELECT body_json FROM cluster_config WHERE section = ?`, cmd.Key).Scan(&body)
		cur := ConfigAbsent
		switch {
		case errors.Is(err, sql.ErrNoRows):
		case err != nil:
			return false, err
		default:
			cur = ConfigBodyHash(json.RawMessage(body))
		}
		if cur != cmd.Precondition {
			// Not an error: an error here would stop log replay at start. The proposer
			// reads the section back and reports ErrConfigConflict itself.
			return false, nil
		}
	}
	_, err := f.x().Exec(
		`INSERT INTO cluster_config(section, body_json, updated_at)
		 VALUES (?, ?, ?)
		 ON CONFLICT(section) DO UPDATE SET body_json=excluded.body_json, updated_at=excluded.updated_at`,
		cmd.Key, rawOrDefault(cmd.Payload, "{}"), entryMillis(cmd),
	)
	return err == nil, err
}
