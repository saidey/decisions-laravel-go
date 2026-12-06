package redact

import (
	"strings"
	"testing"
)

func TestScrubValues(t *testing.T) {
	secret := "short" + "value"
	cases := []struct{ in, want string }{
		{"'password' => '" + secret + "',", "'password' => '[REDACTED]',"},
		{`$clientSecret = "` + secret + `";`, `$clientSecret = "[REDACTED]";`},
		{"ordinary text", "ordinary text"},
		{"Call +960 777-1234.", "Call [REDACTED]."},
		{"on 2026-11-10 at 19:44", "on 2026-11-10 at 19:44"},
		{"person@" + "example.test", Marker},
		{"password=" + secret, Marker},
	}
	for _, c := range cases {
		if got := (Scrub{}).Scrub(c.in); got != c.want {
			t.Errorf("Scrub(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
func TestURLAndCache(t *testing.T) {
	secret := "short" + "value"
	cases := []struct {
		in       string
		outgoing bool
		want     string
	}{
		{"https://user:" + secret + "@example.test/orders/9?token=" + secret + "&page=2#fragment", false, "https://example.test/orders/9?token=[redacted]&page=2"},
		{"https://[::1]/search?q=shoes&flag", true, "https://[::1]/search?q=[redacted]&[redacted]"},
		{"/reset/" + strings.Repeat("a", 24), false, "/reset/{redacted}"},
		{"http://[invalid", false, Marker},
	}
	for _, c := range cases {
		if got := URL(c.in, c.outgoing); got != c.want {
			t.Errorf("URL(%q) = %q want %q", c.in, got, c.want)
		}
	}
	key := []byte("synthetic" + "salt")
	a := CacheKey("orders:42", key, false)
	if len(a) != len("orders:")+12 || a != CacheKey("orders:42", key, false) || a == CacheKey("orders:43", key, false) {
		t.Errorf("bad cache digest %q", a)
	}
	if CacheKey("orders:42", nil, false) != Marker {
		t.Error("empty key")
	}
	if CacheKey("orders:42", key, true) != "orders:42" {
		t.Error("capture")
	}
	if CacheKey(strings.Repeat("a", 40), key, true) == strings.Repeat("a", 40) {
		t.Error("session exposed")
	}
}
func TestOutgoingSecretParameterName(t *testing.T) {
	secret := strings.Repeat("z", 40)
	if got := URL("/path?q="+secret+"&"+secret+"=0", true); strings.Contains(got, secret) {
		t.Fatal("secret leaked")
	}
}
func TestSQLModes(t *testing.T) {
	input := []any{"ordinary", 42, true, nil}
	sql := "select ?, ?, ?, ?"
	if s, b := SQL(sql, input, ""); s != sql || b != nil {
		t.Fatal(s, b)
	}
	if s, b := SQL(sql, input, "mask"); s != "select '?', 42, 1, null" || b[0] != "?" {
		t.Fatal(s, b)
	}
	if s, b := SQL("select * from people where password = ? and name = ?", []any{"short" + "value", "visible"}, "scrub"); s != "select * from people where password = '[redacted]' and name = 'visible'" || b[0] != "[redacted]" {
		t.Fatal(s, b)
	}
}
func TestScrubOption(t *testing.T) {
	r := New(Options{ScrubValues: true})
	v, ok := r.Value(map[string]any{"message": "password=" + "short" + "value"})
	if !ok || v.(map[string]any)["message"] != Marker {
		t.Fatal(v, ok)
	}
}
func FuzzScrub(f *testing.F) {
	f.Add("prefix ")
	f.Fuzz(func(t *testing.T, s string) {
		secret := strings.Repeat("z", 40)
		got := (Scrub{}).Scrub(s + " password=" + secret)
		if strings.Contains(got, secret) {
			t.Fatal("secret leaked")
		}
	})
}
func FuzzURL(f *testing.F) {
	f.Add("x")
	f.Fuzz(func(t *testing.T, s string) {
		secret := strings.Repeat("z", 40)
		got := URL("/path?q="+secret+"&other="+s, true)
		if strings.Contains(got, secret) {
			t.Fatal("secret leaked")
		}
	})
}

func TestSQLSensitiveColumns(t *testing.T) {
	tests := []struct {
		sql      string
		bindings []any
		want     string
	}{
		{"select * from people where tax_id in (?, ?) and id = ?", []any{"first", "second", 7}, "select * from people where tax_id in ('[redacted]', '[redacted]') and id = 7"},
		{"insert into people (name, passport) values (?, ?), (?, ?)", []any{"one", "first", "two", "second"}, "insert into people (name, passport) values ('one', '[redacted]'), ('two', '[redacted]')"},
		{"select '?' /* ? */ where passport = ?", []any{"short"}, "select '?' /* ? */ where passport = '[redacted]'"},
	}
	for _, tt := range tests {
		got, _ := SQL(tt.sql, tt.bindings, "scrub")
		if got != tt.want {
			t.Errorf("got %q want %q", got, tt.want)
		}
	}
}
func TestQueryError(t *testing.T) {
	msg := "failure (Connection: local, SQL: select " + "short" + "value)"
	if got := Error(msg); got != "Database query failed "+Marker {
		t.Fatal(got)
	}
}

func TestAssignmentsReference(t *testing.T) {
	secret := "short" + "value"
	cases := []struct{ input, want string }{
		{`"PASSWORD" => "` + secret + `",`, `"PASSWORD" => "[REDACTED]",`},
		{`$apiKey = "` + secret + `";`, `$apiKey = "[REDACTED]";`},
		{`'client-credentials' => '` + secret + `',`, `'client-credentials' => '[REDACTED]',`},
		{`'accessToken' => '` + secret + `',`, `'accessToken' => '[REDACTED]',`},
		{`'PIN' => '1234',`, `'PIN' => '[REDACTED]',`},
		{`$pin = "1234";`, `$pin = "[REDACTED]";`},
		{`'label' => 'visible',`, `'label' => 'visible',`},
		{`$label = "visible";`, `$label = "visible";`},
		{`'password' => 'short\'value',`, `'password' => '[REDACTED]',`},
		{`$apiKey = "short\"value";`, `$apiKey = "[REDACTED]";`},
	}
	scrubber := Scrub{Fields: []string{"pin"}}
	for _, tt := range cases {
		if got := scrubber.Scrub(tt.input); got != tt.want {
			t.Errorf("got %q want %q", got, tt.want)
		}
		if got := scrubber.Scrub(tt.want); got != tt.want {
			t.Errorf("not idempotent %q", got)
		}
	}
}
