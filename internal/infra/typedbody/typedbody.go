// SPDX-License-Identifier: Apache-2.0

// Package typedbody decodes the request bodies of the routes other WorkFort
// services call with their generated Proto types (internal/servicecalls). The
// VM API and the scheduler API both use it.
package typedbody

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"math"
	"strconv"
	"strings"

	"github.com/Work-Fort/Proto/wire"
	"github.com/danielgtaylor/huma/v2"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	// The request types servicecalls names.
	_ "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"

	"github.com/Work-Fort/Nexus/internal/servicecalls"
)

// defaultMaxBodyBytes is huma's limit for an operation that sets none.
const defaultMaxBodyBytes = 1 << 20

// Middleware decodes the request body of every route another service calls
// (servicecalls.Typed) with its generated Proto type, as Proto's adoption rule
// asks of the reading side: int64 as a JSON string or number, fields with
// their default value left out, and each field's json_name as well as its
// snake_case name. The decoded message is handed on to the operation's
// handler as the snake_case JSON it has always read, so its validation and
// error answers stay as they are.
//
// A body the generated type can't decode is handed on unchanged, so the
// handler answers it as before.
func Middleware(api huma.API) func(huma.Context, func(huma.Context)) {
	return func(ctx huma.Context, next func(huma.Context)) {
		op := ctx.Operation()
		route, ok := servicecalls.Lookup(op.Method, op.Path)
		if !ok || route.Request == "" {
			next(ctx)
			return
		}
		mt, err := protoregistry.GlobalTypes.FindMessageByName(protoreflect.FullName(route.Request))
		if err != nil {
			next(ctx)
			return
		}
		limit := op.MaxBodyBytes
		if limit == 0 {
			limit = defaultMaxBodyBytes
		}
		src := ctx.BodyReader()
		var raw []byte
		if limit > 0 {
			raw, err = io.ReadAll(io.LimitReader(src, limit+1))
			if int64(len(raw)) > limit {
				// Too large: the handler refuses it as before.
				next(withBody(ctx, io.MultiReader(bytes.NewReader(raw), src)))
				return
			}
		} else {
			raw, err = io.ReadAll(src)
		}
		if err != nil {
			next(withBody(ctx, io.MultiReader(bytes.NewReader(raw), src)))
			return
		}
		reg := api.OpenAPI().Components.Schemas
		schema := ResolveSchema(RequestSchema(op), reg)
		if schema != nil && len(schema.Properties) == 0 {
			// A raw body (the handler reads the JSON itself): it has no
			// keys to check against, so every key is kept and the handler
			// refuses the ones it doesn't know, as before.
			schema = nil
		}
		next(withBody(ctx, bytes.NewReader(normalizeBody(raw, mt, schema, reg))))
	}
}

// RequestSchema returns the JSON schema huma built for an operation's body.
func RequestSchema(op *huma.Operation) *huma.Schema {
	if op.RequestBody == nil {
		return nil
	}
	if mt := op.RequestBody.Content["application/json"]; mt != nil {
		return mt.Schema
	}
	return nil
}

// wrappedContext names the embedded context, so its Context method isn't
// shadowed by the field's name.
type wrappedContext = huma.Context

// bodyContext replaces a huma context's request body.
type bodyContext struct {
	wrappedContext
	body io.Reader
}

func withBody(ctx huma.Context, body io.Reader) huma.Context {
	return &bodyContext{wrappedContext: ctx, body: body}
}

func (c *bodyContext) BodyReader() io.Reader { return c.body }

// Unwrap lets humago.Unwrap reach the adapter's request.
func (c *bodyContext) Unwrap() huma.Context { return c.wrappedContext }

// normalizeBody decodes raw as mt with Proto's wire helpers and re-encodes it
// with snake_case keys and numbers as numbers. Keys the handler's schema
// declares but the message doesn't are kept as sent; keys neither knows are
// dropped, as a generated reader ignores them (with no schema, every key is
// kept). A key the schema requires is
// written with the field's default value when the sender left it out. raw is
// returned unchanged when it is empty, null, not a JSON object or doesn't
// decode as mt.
func normalizeBody(raw []byte, mt protoreflect.MessageType, schema *huma.Schema, reg huma.Registry) []byte {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || trimmed[0] != '{' {
		return raw
	}
	m := mt.New()
	if err := wire.Unmarshal(trimmed, m.Interface()); err != nil {
		return raw
	}
	var orig map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &orig); err != nil {
		return raw
	}
	out, err := json.Marshal(normalizeObject(orig, m, schema, reg))
	if err != nil {
		return raw
	}
	return out
}

// ResolveSchema follows a schema's $ref chain in reg.
func ResolveSchema(s *huma.Schema, reg huma.Registry) *huma.Schema {
	for s != nil && s.Ref != "" && reg != nil {
		next := reg.SchemaFromRef(s.Ref)
		if next == nil || next == s {
			break
		}
		s = next
	}
	return s
}

func normalizeObject(orig map[string]json.RawMessage, m protoreflect.Message, schema *huma.Schema, reg huma.Registry) map[string]any {
	schema = ResolveSchema(schema, reg)
	fields := m.Descriptor().Fields()
	out := make(map[string]any, len(orig))
	for k, v := range orig {
		if fields.ByName(protoreflect.Name(k)) != nil || fields.ByJSONName(k) != nil {
			continue // written from the decoded message below
		}
		if schema == nil || schema.Properties[k] != nil {
			out[k] = v
		}
	}
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		name := string(fd.Name())
		sub, ok := orig[name]
		if !ok {
			sub = orig[fd.JSONName()]
		}
		out[name] = encodeField(fd, v, sub, schemaProperty(schema, name), reg)
		return true
	})
	if schema != nil {
		for _, req := range schema.Required {
			if _, ok := out[req]; ok {
				continue
			}
			if fd := fields.ByName(protoreflect.Name(req)); fd != nil && !fd.HasPresence() {
				out[req] = zeroValue(fd)
			}
		}
	}
	return out
}

func schemaProperty(s *huma.Schema, name string) *huma.Schema {
	if s == nil {
		return nil
	}
	return s.Properties[name]
}

func encodeField(fd protoreflect.FieldDescriptor, v protoreflect.Value, orig json.RawMessage, s *huma.Schema, reg huma.Registry) any {
	switch {
	case fd.IsList():
		var origs []json.RawMessage
		_ = json.Unmarshal(orig, &origs)
		var items *huma.Schema
		if rs := ResolveSchema(s, reg); rs != nil {
			items = rs.Items
		}
		list := v.List()
		out := make([]any, list.Len())
		for i := range out {
			var o json.RawMessage
			if i < len(origs) {
				o = origs[i]
			}
			out[i] = encodeSingle(fd, list.Get(i), o, items, reg)
		}
		return out
	case fd.IsMap():
		var origs map[string]json.RawMessage
		_ = json.Unmarshal(orig, &origs)
		out := map[string]any{}
		v.Map().Range(func(k protoreflect.MapKey, val protoreflect.Value) bool {
			key := k.String()
			out[key] = encodeSingle(fd.MapValue(), val, origs[key], nil, reg)
			return true
		})
		return out
	default:
		return encodeSingle(fd, v, orig, s, reg)
	}
}

func encodeSingle(fd protoreflect.FieldDescriptor, v protoreflect.Value, orig json.RawMessage, s *huma.Schema, reg huma.Registry) any {
	switch fd.Kind() {
	case protoreflect.MessageKind, protoreflect.GroupKind:
		msg := v.Message()
		if strings.HasPrefix(string(msg.Descriptor().FullName()), "google.protobuf.") {
			b, err := protojson.Marshal(msg.Interface())
			if err != nil {
				return orig
			}
			return json.RawMessage(b)
		}
		var origs map[string]json.RawMessage
		_ = json.Unmarshal(orig, &origs)
		return normalizeObject(origs, msg, s, reg)
	case protoreflect.BoolKind:
		return v.Bool()
	case protoreflect.StringKind:
		return v.String()
	case protoreflect.BytesKind:
		return base64.StdEncoding.EncodeToString(v.Bytes())
	case protoreflect.EnumKind:
		if ev := fd.Enum().Values().ByNumber(v.Enum()); ev != nil {
			return string(ev.Name())
		}
		return int32(v.Enum())
	case protoreflect.Int32Kind, protoreflect.Sint32Kind, protoreflect.Sfixed32Kind,
		protoreflect.Int64Kind, protoreflect.Sint64Kind, protoreflect.Sfixed64Kind:
		// A number, also for int64: the handlers read numbers.
		return json.Number(strconv.FormatInt(v.Int(), 10))
	case protoreflect.Uint32Kind, protoreflect.Fixed32Kind, protoreflect.Uint64Kind, protoreflect.Fixed64Kind:
		return json.Number(strconv.FormatUint(v.Uint(), 10))
	case protoreflect.FloatKind, protoreflect.DoubleKind:
		f := v.Float()
		switch {
		case math.IsNaN(f):
			return "NaN"
		case math.IsInf(f, 1):
			return "Infinity"
		case math.IsInf(f, -1):
			return "-Infinity"
		}
		return f
	}
	return nil
}

// zeroValue is a field's default value as the handlers' JSON.
func zeroValue(fd protoreflect.FieldDescriptor) any {
	switch {
	case fd.IsList():
		return []any{}
	case fd.IsMap():
		return map[string]any{}
	}
	switch fd.Kind() {
	case protoreflect.BoolKind:
		return false
	case protoreflect.StringKind, protoreflect.BytesKind:
		return ""
	case protoreflect.EnumKind:
		return string(fd.Enum().Values().Get(0).Name())
	case protoreflect.MessageKind, protoreflect.GroupKind:
		return map[string]any{}
	}
	return 0
}
