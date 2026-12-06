package wire

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestFixtures(t *testing.T) {
	types := map[string]func() any{
		TypeException: func() any { return &Exception{} }, TypeRequest: func() any { return &Request{} }, TypeJob: func() any { return &Job{} }, TypeCommand: func() any { return &CommandEvent{} }, TypeTask: func() any { return &Task{} }, TypeQuery: func() any { return &Query{} }, TypeCache: func() any { return &Cache{} }, TypeMail: func() any { return &Mail{} }, TypeNotification: func() any { return &Notification{} }, TypeHTTP: func() any { return &HTTP{} }, TypeLog: func() any { return &Log{} }, TypeSchedule: func() any { return &Schedule{} }, TypeSecurity: func() any { return &Security{} },
	}
	kinds := map[string]bool{SecurityLogin: false, SecurityLoginFailed: false, SecurityLockout: false, SecurityLogout: false, SecurityPasswordReset: false, SecurityVerified: false, SecurityTwoFactorEnabled: false, SecurityTwoFactorDisabled: false, SecurityForbidden: false, SecurityCsrf: false, SecurityRateLimited: false, SecurityUnauthenticated: false, SecurityProbe: false, SecurityTokenCreated: false, SecurityTokenDeleted: false, SecurityPrivileged: false, SecurityPosture: false}
	paths, err := filepath.Glob("testdata/*.json")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, path := range paths {
		t.Run(filepath.Base(path), func(t *testing.T) {
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var header struct {
				T    string `json:"t"`
				Kind string `json:"kind"`
			}
			if err = json.Unmarshal(raw, &header); err != nil {
				t.Fatal(err)
			}
			makeValue, ok := types[header.T]
			if !ok {
				t.Fatalf("unknown type %q", header.T)
			}
			seen[header.T] = true
			if header.T == "security" {
				if _, ok := kinds[header.Kind]; !ok {
					t.Fatalf("unknown kind %q", header.Kind)
				}
				kinds[header.Kind] = true
			}
			value := makeValue()
			if err = json.Unmarshal(raw, value); err != nil {
				t.Fatal(err)
			}
			encoded, err := json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			var before, after any
			if err = json.Unmarshal(raw, &before); err != nil {
				t.Fatal(err)
			}
			if err = json.Unmarshal(encoded, &after); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(before, after) {
				t.Fatalf("round trip changed fields: %s", encoded)
			}
		})
	}
	for typ := range types {
		if !seen[typ] {
			t.Errorf("missing %s fixture", typ)
		}
	}
	for kind, ok := range kinds {
		if !ok {
			t.Errorf("missing %s fixture", kind)
		}
	}
}

func TestAckValidate(t *testing.T) {
	for _, tc := range []struct {
		ack   Ack
		valid bool
	}{{Ack{"done", "ok"}, true}, {Ack{"failed", strings.Repeat("é", 255)}, true}, {Ack{"done", strings.Repeat("é", 256)}, false}, {Ack{"done", ""}, false}, {Ack{"pending", "ok"}, false}, {Ack{"done", string([]byte{255})}, false}} {
		if got := tc.ack.Validate() == nil; got != tc.valid {
			t.Errorf("Validate(%+v) = %v", tc.ack, got)
		}
	}
}

func TestTraceID(t *testing.T) {
	// A held millisecond clock guarantees the sequence tests the same-millisecond path.
	traceState.Lock()
	traceState.ms = time.Now().UnixMilli() + 10000
	traceState.random = [10]byte{}
	traceState.Unlock()
	last := ""
	for i := 0; i < 1000; i++ {
		id, err := NewTraceID()
		if err != nil {
			t.Fatal(err)
		}
		if len(id) != 36 || id[14] != '7' || !strings.ContainsRune("89ab", rune(id[19])) || (last != "" && id <= last) {
			t.Fatalf("invalid or unordered ID: %q after %q", id, last)
		}
		var compact bytes.Buffer
		for _, c := range id {
			if c != '-' {
				compact.WriteRune(c)
			}
		}
		if compact.Len() != 32 || strings.ToLower(id) != id {
			t.Fatalf("invalid UUID: %q", id)
		}
		last = id
	}
}

func TestTraceEntropyFailurePreservesState(t *testing.T) {
	traceState.Lock()
	oldMS, oldRandom, oldReader := traceState.ms, traceState.random, traceRandom
	traceState.ms = 0
	traceRandom = errorReader{}
	traceState.Unlock()
	defer func() {
		traceState.Lock()
		traceState.ms, traceState.random, traceRandom = oldMS, oldRandom, oldReader
		traceState.Unlock()
	}()
	if id, err := NewTraceID(); err == nil || id != "" {
		t.Fatalf("id %q error %v", id, err)
	}
	traceState.Lock()
	defer traceState.Unlock()
	if traceState.ms != 0 || traceState.random != oldRandom {
		t.Fatal("state changed")
	}
}

type errorReader struct{}

func (errorReader) Read([]byte) (int, error) { return 0, errors.New("entropy failure") }
