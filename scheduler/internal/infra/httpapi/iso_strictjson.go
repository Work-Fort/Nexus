package httpapi

import (
	"encoding/json"
	"errors"
	"strings"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"

	"github.com/Work-Fort/Nexus/scheduler/internal/infra/isowire"
)

// Strict JSON checks of the v2 isolated routes, run before anything is normalized or written:
// protojson and encoding/json disagree on repeated keys, so a document that names a field twice
// (also once as snake_case and once as lowerCamel) is refused outright.

// maxIsoBody bounds a v2 request body; a larger one is refused, never truncated.
const maxIsoBody = 1 << 20

// checkUniqueKeys: see isowire.CheckUniqueKeys.
func checkUniqueKeys(raw []byte) error { return isowire.CheckUniqueKeys(raw) }

// checkIsolatedRawJob decodes raw_job strictly as a complete workfort.nexus.v1.SubmitJobRequest:
// no repeated or aliased keys, no unknown field at any depth, no undefined enum number. The
// isolated-job invariants are domain.ValidateIsolatedBinding's, which the service runs before
// the ledger.
func checkIsolatedRawJob(raw []byte) error {
	if err := checkUniqueKeys(raw); err != nil {
		return err
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil || doc == nil {
		return errors.New("not a single JSON object")
	}
	// "network" is not a SubmitJobRequest field; an isolated job may only spell out "none".
	if v, ok := doc["network"]; ok {
		var network string
		// a JSON string only: null decodes to "" without error and is refused
		if !strings.HasPrefix(strings.TrimSpace(string(v)), `"`) ||
			json.Unmarshal(v, &network) != nil || (network != "" && network != "none") {
			return errors.New("network: an isolated job has network none")
		}
		delete(doc, "network")
	}
	rest, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	var job nexusv1.SubmitJobRequest
	if err := isoUnmarshal.Unmarshal(rest, &job); err != nil {
		return err
	}
	return checkKnownEnums(job.ProtoReflect())
}
