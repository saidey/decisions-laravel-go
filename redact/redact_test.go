package redact

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestFieldsAndCapture(t *testing.T) {
	input := map[string]any{"PaSsWoRd": "hidden", "nested": []any{map[string]any{"X-Custom": "hidden", "body": "hidden", "source": "hidden", "bindings": "hidden", "user_email": "hidden"}}, "user": map[string]any{"id": 1, "name": "private"}}
	before, _ := json.Marshal(input)
	r := New(Options{Headers: []string{"x-custom"}})
	got, ok := r.Value(input)
	if !ok {
		t.Fatal("dropped")
	}
	m := got.(map[string]any)
	nested := m["nested"].([]any)[0].(map[string]any)
	if m["PaSsWoRd"] != Marker || nested["X-Custom"] != Marker || len(nested) != 1 || len(m["user"].(map[string]any)) != 1 {
		t.Fatalf("unexpected: %#v", got)
	}
	after, _ := json.Marshal(input)
	if string(before) != string(after) {
		t.Fatal("input mutated")
	}
	all := New(Options{CapturePayloads: true, CaptureBindings: true, CaptureSource: true, CaptureUserDetails: true})
	v, ok := all.Value(map[string]any{"body": 1, "payload": 2, "bindings": 3, "source": 4, "user_name": 5, "user_email": 6})
	if !ok || len(v.(map[string]any)) != 6 {
		t.Fatal(v, ok)
	}
}
func TestDepthAndInvalid(t *testing.T) {
	for _, depth := range []int{10, 11} {
		var v any = map[string]any{"x": 1}
		for i := 0; i < depth; i++ {
			v = map[string]any{"x": v}
		}
		_, ok := New(Options{}).Value(v)
		if ok != (depth == 10) {
			t.Fatalf("depth %d: %v", depth, ok)
		}
	}
	cycle := map[string]any{}
	cycle["self"] = cycle
	for _, v := range []any{cycle, make(chan int), map[string]any{"x": func() {}}, "\xff"} {
		if _, ok := New(Options{}).Value(v); ok {
			t.Fatalf("accepted %T", v)
		}
	}
}
func TestStringLimits(t *testing.T) {
	r := New(Options{})
	for _, tc := range []struct {
		value string
		want  int
	}{{strings.Repeat("a", 8192), 8192}, {strings.Repeat("a", 8193), 8192}, {strings.Repeat("a", 8191) + "é", 8191}} {
		v, ok := r.Value(tc.value)
		if !ok || len(v.(string)) != tc.want || !utf8.ValidString(v.(string)) {
			t.Fatal(tc.want, v, ok)
		}
	}
	v, ok := r.Value(map[string]any{"t": "log", "message": strings.Repeat("x", 17000)})
	if !ok || len(v.(map[string]any)["message"].(string)) != 16384 {
		t.Fatal("log limit")
	}
}
func TestSizeBoundaries(t *testing.T) {
	r := New(Options{})
	for _, size := range []int{65536, 65537} {
		parts := make([]any, 8)
		for i := range parts {
			parts[i] = strings.Repeat("x", 8192)
		}
		rec := map[string]any{"x": parts}
		b, _ := json.Marshal(rec)
		parts[7] = strings.Repeat("x", 8192-(len(b)-size))
		b, ok := r.Record(rec)
		if ok != (size == 65536) || (ok && len(b) != size) {
			t.Fatalf("record %d %d %v", size, len(b), ok)
		}
	}
	for _, size := range []int{131072, 131073} { // Each element contributes its index length and string length; root key contributes two bytes.
		parts := make([]any, 16)
		total := 2
		for i := range parts {
			parts[i] = strings.Repeat("x", 8192)
			if i < 10 {
				total += 1 + 8192
			} else {
				total += 2 + 8192
			}
		}
		parts[15] = strings.Repeat("x", 8192-(total-size))
		_, ok := r.Value(map[string]any{"x": parts})
		if ok != (size == 131072) {
			t.Fatalf("normalization %d: %v", size, ok)
		}
	}
	for _, size := range []int{32768, 32769} {
		parts := make([]any, 4)
		for i := range parts {
			parts[i] = strings.Repeat("x", 8192)
		}
		b, _ := json.Marshal(parts)
		parts[3] = strings.Repeat("x", 8192-(len(b)-size))
		v, ok := r.Value(map[string]any{"t": "log", "context": parts})
		if !ok {
			t.Fatal("context dropped")
		}
		_, truncated := v.(map[string]any)["context"].(map[string]any)
		if truncated != (size > 32768) {
			t.Fatal(size, truncated)
		}
	}
}
func TestIPAndStruct(t *testing.T) {
	type sample struct {
		Password string `json:"password"`
		Safe     string `json:"safe"`
	}
	r := New(Options{Fields: []string{"ip"}, CaptureSecurity: true})
	for _, tc := range []struct{ kind, ip, want string }{{"request", "192.0.2.1", "192.0.2.1"}, {"security", "invalid", Marker}, {"log", "192.0.2.1", Marker}} {
		v, ok := r.Value(map[string]any{"t": tc.kind, "ip": tc.ip, "data": sample{"x", "ok"}})
		if !ok || v.(map[string]any)["ip"] != tc.want || !reflect.DeepEqual(v.(map[string]any)["data"], map[string]any{"password": Marker, "safe": "ok"}) {
			t.Fatal(v, ok)
		}
	}
}
func FuzzValue(f *testing.F) {
	f.Add([]byte(`{"password":"x","safe":[1,true]}`))
	f.Add([]byte("null"))
	f.Fuzz(func(t *testing.T, b []byte) {
		var v any
		if json.Unmarshal(b, &v) != nil {
			return
		}
		out, ok := New(Options{}).Value(v)
		if ok {
			if _, err := json.Marshal(out); err != nil {
				t.Fatal(err)
			}
		}
	})
}

type testScrubber struct{}

func (testScrubber) Scrub(s string) string { return strings.ReplaceAll(s, "sensitive", Marker) }
func TestOptionsAndScrubber(t *testing.T) {
	r := New(Options{Fields: []string{"private"}, ReplaceFields: true, Scrubber: testScrubber{}})
	v, ok := r.Value(map[string]any{"password": "visible", "private": "sensitive", "message": "sensitive", "context": map[string]any{"safe": "sensitive"}, "other": "sensitive", "authorization": "sensitive"})
	if !ok {
		t.Fatal("dropped")
	}
	m := v.(map[string]any)
	if m["password"] != "visible" || m["private"] != Marker || m["message"] != Marker || m["context"].(map[string]any)["safe"] != Marker || m["other"] != "sensitive" || m["authorization"] != Marker {
		t.Fatal(m)
	}
}
