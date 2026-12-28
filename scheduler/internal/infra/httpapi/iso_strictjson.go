package httpapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
)

// Strict JSON checks of the v2 isolated routes, run before anything is normalized or written:
// protojson and encoding/json disagree on repeated keys, so a document that names a field twice
// (also once as snake_case and once as lowerCamel) is refused outright.

// maxIsoBody bounds a v2 request body; a larger one is refused, never truncated.
const maxIsoBody = 1 << 20

// maxIsoDepth bounds the nesting of a v2 document.
const maxIsoDepth = 64

// checkUniqueKeys requires raw to be one JSON value with no object, at any depth, holding two
// keys that are equal or are ProtoJSON aliases of each other. The keys of the top-level
// "labels" object are map keys, not field names, so only exact repeats are refused there.
func checkUniqueKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := walkUniqueKeys(dec, 0, true, false); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("data after the JSON value")
	}
	return nil
}

func walkUniqueKeys(dec *json.Decoder, depth int, top, mapKeys bool) error {
	if depth > maxIsoDepth {
		return errors.New("nested too deeply")
	}
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("not valid JSON: %w", err)
	}
	switch tok {
	case json.Delim('{'):
		seen := map[string]string{}
		for dec.More() {
			k, err := dec.Token()
			if err != nil {
				return fmt.Errorf("not valid JSON: %w", err)
			}
			key, ok := k.(string)
			if !ok {
				return errors.New("not valid JSON: object key is not a string")
			}
			norm := key
			if !mapKeys {
				norm = lowerCamel(key)
			}
			if prev, dup := seen[norm]; dup {
				return fmt.Errorf("duplicate JSON key %q (also written %q)", key, prev)
			}
			seen[norm] = key
			if err := walkUniqueKeys(dec, depth+1, false, top && key == "labels"); err != nil {
				return err
			}
		}
	case json.Delim('['):
		for dec.More() {
			if err := walkUniqueKeys(dec, depth+1, false, false); err != nil {
				return err
			}
		}
	default:
		return nil
	}
	if _, err := dec.Token(); err != nil { // the closing delimiter
		return fmt.Errorf("not valid JSON: %w", err)
	}
	return nil
}

// lowerCamel is protobuf's JSON name of a snake_case field name.
func lowerCamel(s string) string {
	var b strings.Builder
	up := false
	for _, c := range s {
		switch {
		case c == '_':
			up = true
		case up && c >= 'a' && c <= 'z':
			b.WriteRune(c - 'a' + 'A')
			up = false
		default:
			b.WriteRune(c)
			up = false
		}
	}
	return b.String()
}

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
		if json.Unmarshal(v, &network) != nil || (network != "" && network != "none") {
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
