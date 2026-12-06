// Package redact applies field privacy and size limits to monitoring records.
package redact

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Marker replaces sensitive values.
const Marker = "[REDACTED]"

// Scrubber handles value-shaped sensitive data. Field redaction always runs independently.
type Scrubber interface{ Scrub(string) string }

// Options controls additional field names and opt-in capture.
type Options struct {
	// Fields lists additional sensitive field names.
	Fields []string
	// Headers lists additional sensitive header names.
	Headers []string
	// ReplaceFields replaces the default sensitive fields with Fields.
	ReplaceFields bool
	// ReplaceHeaders replaces the default sensitive headers with Headers.
	ReplaceHeaders bool
	// CapturePayloads permits request payload capture.
	CapturePayloads bool
	// CaptureBindings permits query binding capture.
	CaptureBindings bool
	// CaptureSource permits source capture.
	CaptureSource bool
	// CaptureUserDetails permits user name and email capture.
	CaptureUserDetails bool
	// CaptureSecurity permits security field capture.
	CaptureSecurity bool
	// Scrubber applies value-shaped redaction.
	Scrubber Scrubber
	// ScrubValues enables value-shaped redaction.
	ScrubValues bool
}

// Redactor is safe for concurrent use when its Scrubber is safe for concurrent use.
type Redactor struct {
	names   map[string]bool
	options Options
}

// New constructs a redactor with the default sensitive names and any additional names.
func New(options Options) *Redactor {
	if options.ScrubValues && options.Scrubber == nil {
		options.Scrubber = Scrub{Fields: options.Fields}
	}
	names := make(map[string]bool)
	fields := []string{"password", "password_confirmation", "_token", "token", "secret", "api_key"}
	headers := []string{"authorization", "cookie", "set-cookie", "x-csrf-token", "x-xsrf-token"}
	if options.ReplaceFields {
		fields = nil
	}
	if options.ReplaceHeaders {
		headers = nil
	}
	for _, name := range append(append(append(fields, headers...), options.Fields...), options.Headers...) {
		names[strings.ToLower(name)] = true
	}
	return &Redactor{names: names, options: options}
}

// Value returns an independent JSON-compatible redacted value, or false on failure.
func (r *Redactor) Value(v any) (out any, ok bool) {
	defer func() {
		if recover() != nil {
			out = nil
			ok = false
		}
	}()
	n := normalizer{r: r}
	out, ok = n.value(reflect.ValueOf(v), 0, "", false, false, false)
	return
}

// Record redacts and encodes a record, enforcing the encoded record limit.
func (r *Redactor) Record(record map[string]any) ([]byte, bool) {
	v, ok := r.Value(record)
	if !ok {
		return nil, false
	}
	b, err := json.Marshal(v)
	if err != nil || len(b) > 65536 {
		return nil, false
	}
	return b, true
}

type normalizer struct {
	r     *Redactor
	bytes int
}

func (n *normalizer) value(v reflect.Value, depth int, name string, log, scrub, input bool) (any, bool) {
	for derefs := 0; v.IsValid() && (v.Kind() == reflect.Interface || v.Kind() == reflect.Pointer); derefs++ {
		if derefs > 100 {
			return nil, false
		}
		if v.IsNil() {
			return nil, true
		}
		v = v.Elem()
	}
	if !v.IsValid() {
		return nil, true
	}
	if v.Type() == reflect.TypeOf(json.Number("")) {
		s := v.Interface().(json.Number)
		if _, err := json.Marshal(s); err != nil {
			return nil, false
		}
		return s, true
	}
	switch v.Kind() {
	case reflect.Map:
		if v.IsNil() {
			return nil, true
		}
		if depth > 10 || v.Type().Key().Kind() != reflect.String {
			return nil, false
		}
		out := make(map[string]any)
		isLog := log
		if depth == 0 {
			if t := v.MapIndex(reflect.ValueOf("t").Convert(v.Type().Key())); t.IsValid() && t.CanInterface() {
				kind, _ := t.Interface().(string)
				isLog = kind == "log"
			}
		}
		var ip string
		var preserveUA bool
		if depth == 0 && n.r.options.CaptureSecurity {
			typ := v.MapIndex(reflect.ValueOf("t").Convert(v.Type().Key()))
			raw := v.MapIndex(reflect.ValueOf("ip").Convert(v.Type().Key()))
			if typ.IsValid() && typ.CanInterface() {
				t, _ := typ.Interface().(string)
				preserveUA = t == "request" || t == "security"
			}
			if typ.IsValid() && raw.IsValid() && typ.CanInterface() && raw.CanInterface() {
				t, _ := typ.Interface().(string)
				ip, _ = raw.Interface().(string)
				if (t != "request" && t != "security") || !validIP(ip) {
					ip = ""
				}
			}
		}
		iter := v.MapRange()
		for iter.Next() {
			key := iter.Key().String()
			lower := strings.ToLower(key)
			if n.omit(lower) {
				continue
			}
			var item any
			var ok bool
			// Unlike PHP, client identity fields are masked for all event types,
			// including nested fields. Only captured request/security IP and UA
			// retain their existing top-level behavior.
			identity := lower == "ip" || lower == "ua" || lower == "user_agent" || lower == "client_ip" || lower == "remote_addr"
			if depth == 0 && lower == "ip" && preserveUA && iter.Value().Kind() == reflect.Interface && iter.Value().IsNil() {
				identity = false
			}
			if n.r.names[lower] || (identity && !(depth == 0 && lower == "ua" && preserveUA)) || (input && sensitiveField(lower)) {
				item = Marker
				ok = true
			} else {
				item, ok = n.value(iter.Value(), depth+1, lower, isLog, scrub || lower == "context" || lower == "source" || (depth == 0 && (lower == "body" || lower == "payload")), input || (depth == 0 && (lower == "body" || lower == "payload")))
			}
			if !ok {
				return nil, false
			}
			if lower == "user" && !n.r.options.CaptureUserDetails {
				if user, yes := item.(map[string]any); yes {
					filtered := map[string]any{}
					if id, exists := user["id"]; exists {
						filtered["id"] = id
					}
					item = filtered
				}
			}
			if lower == "context" {
				b, err := json.Marshal(item)
				if err != nil {
					return nil, false
				}
				if len(b) > 32768 {
					item = map[string]any{"truncated": true}
				}
			}
			n.bytes += len(key) + 1
			if s, yes := item.(string); yes {
				n.bytes += len(s) - 1
			}
			if n.bytes > 131072 {
				return nil, false
			}
			out[key] = item
		}
		if ip != "" {
			out["ip"] = ip
		}
		return out, true
	case reflect.Slice, reflect.Array:
		if v.Kind() == reflect.Slice && v.IsNil() {
			return nil, true
		}
		if depth > 10 {
			return nil, false
		}
		// Byte slices have JSON's base64 representation.
		if v.Type().Elem().Kind() == reflect.Uint8 {
			b, err := json.Marshal(v.Interface())
			if err != nil {
				return nil, false
			}
			var s string
			if json.Unmarshal(b, &s) != nil {
				return nil, false
			}
			return n.value(reflect.ValueOf(s), depth, name, log, scrub, input)
		}
		out := make([]any, v.Len())
		for i := 0; i < v.Len(); i++ {
			item, ok := n.value(v.Index(i), depth+1, "", false, scrub, input)
			if !ok {
				return nil, false
			}
			n.bytes += len(strconv.Itoa(i)) + 1
			if s, yes := item.(string); yes {
				n.bytes += len(s) - 1
			}
			if n.bytes > 131072 {
				return nil, false
			}
			out[i] = item
		}
		return out, true
	case reflect.Struct:
		b, err := json.Marshal(v.Interface())
		if err != nil {
			return nil, false
		}
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.UseNumber()
		var obj any
		if dec.Decode(&obj) != nil {
			return nil, false
		}
		return n.value(reflect.ValueOf(obj), depth, name, log, scrub, input)
	case reflect.String:
		s := v.String()
		if !utf8.ValidString(s) {
			return nil, false
		}
		if n.r.options.Scrubber != nil && (name == "message" || scrub) {
			s = n.r.options.Scrubber.Scrub(s)
			if !utf8.ValidString(s) {
				return nil, false
			}
		}
		limit := 8192
		if log && depth == 1 && name == "message" {
			limit = 16384
		}
		if len(s) > limit {
			s = s[:limit]
			for !utf8.ValidString(s) {
				s = s[:len(s)-1]
			}
		}
		return s, true
	case reflect.Bool:
		return v.Bool(), true
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return v.Int(), true
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return v.Uint(), true
	case reflect.Float32, reflect.Float64:
		f := v.Float()
		if _, err := json.Marshal(f); err != nil {
			return nil, false
		}
		return f, true
	default:
		return nil, false
	}
}
func (n *normalizer) omit(s string) bool {
	o := n.r.options
	return (!o.CapturePayloads && (s == "body" || s == "payload")) || (!o.CaptureBindings && s == "bindings") || (!o.CaptureSource && s == "source") || (!o.CaptureUserDetails && (s == "user_name" || s == "user_email"))
}
func validIP(s string) bool { _, err := netip.ParseAddr(s); return err == nil }

var inputSensitiveRE = regexp.MustCompile(`pass|pwd|secret|token|key|credential|auth|signature|session|cookie|jwt|card|cvv|cvc|iban|pin|otp|ssn|^cc|_cc|pan$|account|routing|recovery|code`)
var identityFieldRE = regexp.MustCompile(`nationalid|passport|idnumber|idno|idcard|identitynumber|nic|tin|taxid|drivinglicence|drivinglicense|licencenumber|licensenumber`)
var nonAlphanumericRE = regexp.MustCompile(`[^a-z0-9]`)

func sensitiveField(name string) bool {
	return inputSensitiveRE.MatchString(name) || identityFieldRE.MatchString(nonAlphanumericRE.ReplaceAllString(name, ""))
}
