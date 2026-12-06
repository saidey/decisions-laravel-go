package redact

import (
	"fmt"
	"reflect"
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
	a := CacheKey("orders:42", key)
	if len(a) != len("orders:")+12 || a != CacheKey("orders:42", key) || a == CacheKey("orders:43", key) {
		t.Errorf("bad cache digest %q", a)
	}
	if CacheKey("orders:42", nil) != Marker {
		t.Error("empty key")
	}
	if CacheKey("orders:42", key) == "orders:42" {
		t.Error("plaintext key")
	}
	if CacheKey(strings.Repeat("a", 40), key) == strings.Repeat("a", 40) {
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

func TestSQLReferenceAndPlaceholderWalking(t *testing.T) {
	secret := "short" + "value"
	tests := []struct {
		name, sql    string
		values, want []any
	}{
		{"comparison", `select * from people where national_id = ? and user_id = ?`, []any{secret, 42}, []any{"[redacted]", 42}},
		{"qualified columns", "select * from people where \"people\".\"passport_no\" = ? and `team_id` = ?", []any{secret, "team"}, []any{"[redacted]", "team"}},
		{"list", `select * from people where tax_id in (?, ?) and id = ?`, []any{secret, secret, 7}, []any{"[redacted]", "[redacted]", 7}},
		{"insert", `insert into people (national_id, name) values (?, ?)`, []any{secret, "ordinary"}, []any{"[redacted]", "ordinary"}},
		{"rows and literal", `insert into people (name, passport) values ('literal ?', ?), (?, ?)`, []any{secret, "ordinary", secret}, []any{"[redacted]", "ordinary", "[redacted]"}},
		{"insert expressions", `insert into people (name, passport) values (coalesce(?, ?), ?)`, []any{"first", "second", secret}, []any{"first", "second", "[redacted]"}},
		{"update", `update people set name = ?, passport_number = ? where team_id = ?`, []any{"ordinary", secret, 7}, []any{"ordinary", "[redacted]", 7}},
		{"custom", `update people set client_secret = ?, private_value = ?`, []any{secret, secret}, []any{"[redacted]", "[redacted]"}},
		{"comments", "select '?' from people /* ? */ where passport = ? -- ?\n and name = ?", []any{secret, "ordinary"}, []any{"[redacted]", "ordinary"}},
		{"unknown fails safe", `select ?, ?, ?, ?, ?`, []any{"ordinary", "A123456", "P1234567", "alice" + "@example.test", "INV-123456"}, []any{"[redacted]", "[redacted]", "[redacted]", "[redacted]", "[redacted]"}},
		{"qualified insert and walker", "insert into `schema`.\"people\" (name, passport) values (?, ?) returning $$?$$, $tag$?$tag$, \"?\", `?`, ?? -- ?\n", []any{"visible", secret}, []any{"visible", "[redacted]"}},
		{"quoted dotted identifier", `select * from people where "password.label" = ?`, []any{secret}, []any{"[redacted]"}},
		{"unknown expression", `select coalesce(?, ?)`, []any{secret, secret}, []any{"[redacted]", "[redacted]"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotSQL, got := SQL(tt.sql, tt.values, "scrub", SQLOptions{Fields: []string{"private_value"}})
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("bindings = %#v, want %#v", got, tt.want)
			}
			if strings.Contains(gotSQL, secret) {
				t.Fatal("binding leaked")
			}
		})
	}
}

func TestCacheSessionConfiguration(t *testing.T) {
	key := []byte("synthetic" + "salt")
	for _, tc := range []struct {
		name    string
		option  CacheOptions
		input   string
		session bool
	}{
		{"cookie", CacheOptions{SessionPrefixes: []string{"custom-cookie:"}}, "custom-cookie:short", true},
		{"prefix", CacheOptions{SessionPrefixes: []string{"custom-prefix:"}}, "custom-prefix:short", true},
		{"case sensitive", CacheOptions{SessionPrefixes: []string{"custom:"}}, "CUSTOM:short", false},
		{"store", CacheOptions{Store: "array", SessionStore: "array", SessionDriver: "redis"}, "custom:short", true},
		{"driver fallback", CacheOptions{Store: "redis", SessionDriver: "redis"}, "short-session", true},
		{"database driver", CacheOptions{Store: "database", SessionDriver: "database"}, "short-session", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := CacheKey(tc.input, key, tc.option)
			if got == tc.input || (strings.Contains(got, ":") == tc.session && strings.Contains(tc.input, ":")) {
				t.Fatalf("got %q", got)
			}
		})
	}
}

func FuzzSQL(f *testing.F) {
	f.Add("plain")
	f.Fuzz(func(t *testing.T, input string) {
		secret := "synthetic" + "secret"
		// Untrusted text stays inside a SQL literal, including after quote escaping.
		literal := strings.ReplaceAll(strings.ReplaceAll(input, `\`, `\\`), `'`, `''`)
		query := "insert into schema.people (note, password) values ('" + literal + "', ?)"
		got, bindings := SQL(query, []any{secret}, "scrub")
		if strings.Contains(got, secret) || strings.Contains(fmt.Sprint(bindings), secret) {
			t.Fatal("secret leaked")
		}
	})
}

func TestURLQueryFieldParity(t *testing.T) {
	got := URL("/path?postcode=123&sign=ok&code[x]=abc&new_password=abc", false)
	if got != "/path?postcode=123&sign=ok&code[x]=[redacted]&new_password=[redacted]" {
		t.Fatal(got)
	}
}
