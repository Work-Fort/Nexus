package domain

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// MaxJSONDepth bounds the nesting of a v2 document.
const MaxJSONDepth = 64

// keyScope says how the keys of an object are compared.
type keyScope int

const (
	scopeFields keyScope = iota // message fields: equal or ProtoJSON-aliased keys are repeats
	scopeMap                    // a proto map: only exact repeats; values are plain values
	scopeFree                   // a google.protobuf.Struct/Value subtree: only exact repeats, all the way down
)

// mapFields: top-level SubmitJobRequest fields whose object keys are map keys; structFields:
// fields holding google.protobuf.Struct/Value.
var (
	mapFields    = map[string]bool{"labels": true}
	stepMaps     = map[string]bool{"env": true}
	structFields = map[string]bool{"server": true, "gpuClocks": true, "place": true, "tolerations": true}
)

// CheckUniqueJSONKeys requires raw to be one JSON value with no object, at any depth, holding two
// keys that are equal or are ProtoJSON aliases of each other (protojson and encoding/json
// disagree on repeated keys). The keys of proto maps (labels, a step's env) and of Struct/Value
// subtrees are not field names, so only exact repeats are refused there.
func CheckUniqueJSONKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := walkUniqueKeys(dec, 0, "top", scopeFields); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("data after the JSON value")
	}
	return nil
}

// walkUniqueKeys walks one value; where is "top" (the document), "steps" (an element of the
// top-level steps list), "step" (a step object), or "" (anywhere else).
func walkUniqueKeys(dec *json.Decoder, depth int, where string, scope keyScope) error {
	if depth > MaxJSONDepth {
		return errors.New("nested too deeply")
	}
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("not valid JSON: %w", err)
	}
	switch tok {
	case json.Delim('{'):
		if where == "steps" {
			where = "step"
		}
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
			if scope == scopeFields {
				norm = LowerCamel(key)
			}
			if prev, dup := seen[norm]; dup {
				return fmt.Errorf("duplicate JSON key %q (also written %q)", key, prev)
			}
			seen[norm] = key
			child, childWhere := scopeFields, ""
			switch {
			case scope == scopeFree:
				child = scopeFree
			case scope == scopeMap:
				child = scopeFree // a map value is a plain value; nothing under it is a field
			case where == "top" && mapFields[norm]:
				child = scopeMap
			case where == "top" && structFields[norm]:
				child = scopeFree
			case where == "top" && norm == "steps":
				childWhere = "steps"
			case where == "step" && stepMaps[norm]:
				child = scopeMap
			}
			if err := walkUniqueKeys(dec, depth+1, childWhere, child); err != nil {
				return err
			}
		}
	case json.Delim('['):
		for dec.More() {
			if err := walkUniqueKeys(dec, depth+1, where, scope); err != nil {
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

// LowerCamel is protobuf's JSON name of a snake_case field name.
func LowerCamel(s string) string {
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
