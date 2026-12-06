package redact

import (
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// Scrub applies value-shaped privacy heuristics.
type Scrub struct {
	// Fields lists additional sensitive names.
	Fields []string
}

var (
	assignmentRE     = regexp.MustCompile(`(?i)(?:['"][^'"\r\n]*['"]\s*=>|\$[a-z0-9_]+\s*=)\s*(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')`)
	pairRE           = regexp.MustCompile(`(?i)['"]?\b[a-z0-9_]*(?:password|secret|token|key|credential)[a-z0-9_]*\b[\s'"]*[:=]\s*(?:"[^"]*"|'[^']*'|[^\s,;&)]+)`)
	bearerRE         = regexp.MustCompile(`(?i)\bBearer\s+[a-z0-9._~+/-]+=*|\beyJ[a-z0-9_-]*\.[a-z0-9_-]+\.[a-z0-9_-]+\b`)
	emailRE          = regexp.MustCompile("(?i)[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9.-]+\\.[a-z]{2,}")
	uuidRE           = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	shapeRE          = regexp.MustCompile(`(?i)[a-z0-9+/_-]{32,}={0,2}|\b(?:a[0-9]{6}|[a-z][0-9]{7})\b|\+?[0-9](?:[ -]?[0-9]){6,}`)
	pathRiskRE       = regexp.MustCompile(`(?i)[a-z0-9_-]{24,}|bot[0-9]+:[^/]+`)
	sensitiveRE      = regexp.MustCompile(`(?i)password|passwd|secret|token|key|credential|auth|signature|session|cookie|jwt|expires|sig|code|state|otp|pin|nonce`)
	querySensitiveRE = regexp.MustCompile(`password|passwd|secret|token|key|credential|auth|signature|session|cookie|jwt`)
	sessionRE        = regexp.MustCompile(`(?i)^[a-z0-9]{40}$`)
	dateRE           = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)
)

// Scrub masks sensitive values in s.
func (scrubber Scrub) Scrub(s string) string {
	if u, err := url.Parse(s); err == nil && u.Scheme != "" && u.Host != "" {
		s = URL(s, false)
	}
	s = assignmentRE.ReplaceAllStringFunc(s, func(m string) string {
		i := strings.IndexAny(m, "=:")
		if i >= 0 {
			name := strings.Trim(strings.TrimSpace(m[:i]), "\"'$")
			sensitive := sensitiveRE.MatchString(name)
			for _, field := range scrubber.Fields {
				if strings.EqualFold(field, name) {
					sensitive = true
				}
			}
			if !sensitive {
				return m
			}
		}
		if i < 0 {
			return Marker
		}
		j := strings.IndexAny(m[i+1:], "\"'")
		if j < 0 {
			return Marker
		}
		j += i + 1
		return m[:j+1] + Marker + m[len(m)-1:]
	})
	s = pairRE.ReplaceAllStringFunc(s, func(m string) string {
		i := strings.IndexAny(m, ":=")
		if i >= 0 {
			v := strings.TrimSpace(m[i+1:])
			if v == "?" || strings.HasPrefix(v, ":") || strings.HasPrefix(v, ">") || strings.Contains(v, Marker) {
				return m
			}
		}
		return Marker
	})
	s = bearerRE.ReplaceAllString(s, Marker)
	s = emailRE.ReplaceAllString(s, Marker)
	// Preserve UUIDs and identifier/date boundaries while replacing token and phone shapes.
	matches := shapeRE.FindAllStringIndex(s, -1)
	var b strings.Builder
	last := 0
	for _, p := range matches {
		start, end := p[0], p[1]
		m := s[start:end]
		before := start > 0 && (isWord(s[start-1]) || s[start-1] == '.' || s[start-1] == '-')
		after := end < len(s) && (isWord(s[end]) || s[end] == '-' || (s[end] == '.' && end+1 < len(s) && s[end+1] >= '0' && s[end+1] <= '9'))
		if before || after || dateRE.MatchString(m) || uuidRE.MatchString(m) {
			continue
		}
		b.WriteString(s[last:start])
		b.WriteString(Marker)
		last = end
	}
	b.WriteString(s[last:])
	return b.String()
}
func isWord(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_'
}
func decode(s string, query bool) string {
	for {
		var next string
		var err error
		if query {
			next, err = url.QueryUnescape(s)
		} else {
			next, err = url.PathUnescape(s)
		}
		if err != nil || next == s {
			return s
		}
		s = next
	}
}

// URL removes credentials and fragments and masks risky path and query values.
func URL(raw string, outgoing bool) string {
	u, err := url.Parse(raw)
	if err != nil {
		return Marker
	}
	u.User = nil
	u.Fragment = ""
	u.RawFragment = ""
	path := u.EscapedPath()
	parts := strings.Split(path, "/")
	for i, p := range parts {
		d := decode(p, false)
		if pathRiskRE.MatchString(d) || (Scrub{}).Scrub(d) != d {
			parts[i] = "{redacted}"
		}
	}
	path = strings.Join(parts, "/")
	authority := ""
	if u.Host != "" {
		if u.Scheme != "" {
			authority = u.Scheme + ":"
		}
		authority += "//" + u.Host
	} else if u.Scheme != "" {
		authority = u.Scheme + ":"
	}
	result := authority + path
	if u.ForceQuery || u.RawQuery != "" {
		params := strings.Split(u.RawQuery, "&")
		for i, p := range params {
			kv := strings.SplitN(p, "=", 2)
			if outgoing && (Scrub{}).Scrub(decode(kv[0], true)) != decode(kv[0], true) {
				params[i] = "[redacted]"
				continue
			}
			if len(kv) < 2 || kv[1] == "" {
				if outgoing && kv[0] != "" {
					params[i] = "[redacted]"
				}
				continue
			}
			name := decode(kv[0], true)
			value := decode(kv[1], true)
			baseName, _, _ := strings.Cut(strings.ToLower(name), "[")
			queryFields := map[string]bool{"password": true, "password_confirmation": true, "_token": true, "token": true, "secret": true, "api_key": true, "expires": true, "sig": true, "code": true, "state": true, "otp": true, "pin": true, "nonce": true}
			if outgoing || queryFields[baseName] || querySensitiveRE.MatchString(strings.ToLower(name)) || (!uuidRE.MatchString(value) && (pathRiskRE.MatchString(value) || (Scrub{}).Scrub(value) != value)) {
				params[i] = kv[0] + "=[redacted]"
			}
		}
		result += "?" + strings.Join(params, "&")
	}
	return result
}

// CacheOptions describes session stores and prefixes.
type CacheOptions struct {
	// SessionPrefixes identifies additional session key prefixes.
	SessionPrefixes []string
	// Store is the cache store being inspected.
	Store string
	// SessionStore is the configured session cache store.
	SessionStore string
	// SessionDriver is the configured session driver.
	SessionDriver string
}

// CacheKey protects session keys and defaults to a keyed, truncated digest.
func CacheKey(key string, appKey []byte, capture bool, options ...CacheOptions) string {
	session := sessionRE.MatchString(key) || strings.HasPrefix(strings.ToLower(key), "session:")
	for _, option := range options {
		store := option.SessionStore
		if store == "" {
			switch option.SessionDriver {
			case "apc", "memcached", "redis", "dynamodb":
				store = option.SessionDriver
			}
		}
		session = session || (store != "" && option.Store == store)
		for _, prefix := range option.SessionPrefixes {
			session = session || (prefix != "" && strings.HasPrefix(key, prefix))
		}
	}
	if capture && !session {
		return (Scrub{}).Scrub(key)
	}
	if len(appKey) == 0 {
		return Marker
	}
	prefix := ""
	if !session {
		if i := strings.IndexByte(key, ':'); i >= 0 {
			prefix = key[:i]
			if (Scrub{}).Scrub(prefix) != prefix {
				prefix = ""
			}
		}
	}
	h := hmac.New(sha256.New, appKey)
	_, _ = h.Write([]byte(key))
	digest := fmt.Sprintf("%x", h.Sum(nil))[:12]
	if prefix != "" {
		return prefix + ":" + digest
	}
	return digest
}

// Error removes sensitive exception text, including stringified query exceptions.
func Error(msg string) string {
	if strings.Contains(strings.ToLower(msg), "sqlstate[") || (strings.Contains(msg, "(Connection: ") && strings.Contains(msg, "SQL: ")) {
		return "Database query failed " + Marker
	}
	return (Scrub{}).Scrub(msg)
}

const sqlIdentifier = `(?:[a-z_][a-z0-9_$]*|"[^"]+"|` + "`[^`]+`" + `|\[[^]]+\])`
const sqlColumn = sqlIdentifier + `(?:\s*\.\s*` + sqlIdentifier + `)*`

var columnRE = regexp.MustCompile(`(?i)(` + sqlColumn + `)\s*(?:=|<>|!=|<=|>=|<|>|(?:not\s+)?like)\s*(\?)`)
var listRE = regexp.MustCompile(`(?i)(` + sqlColumn + `)\s+(?:not\s+)?in\s*\(([^()]*)\)`)
var insertRE = regexp.MustCompile(`(?i)\binsert(?:\s+or\s+\w+)?\s+into\s+` + sqlColumn + `\s*\(([^()]*)\)\s*values\s*`)
var bindingSensitiveRE = regexp.MustCompile(`(?i)pass|pwd|secret|token|key|credential|auth|signature|session|cookie|jwt|card|cvv|cvc|iban|pin|otp|ssn|^cc|_cc|pan$|account|routing|recovery|code|national.?id|passport|id.?number|id.?no|id.?card|identity.?number|nic|tin|tax.?id|driving.?licen[cs]e|licen[cs]e.?number`)

// sqlSkeleton preserves offsets and identifiers while hiding non-placeholder question marks.
func sqlSkeleton(sql string) string {
	clean := []byte(sql)
	blank := func(start, end int, identifier bool) {
		for j := start; j < end; j++ {
			if !identifier || clean[j] == '?' {
				clean[j] = ' '
			}
		}
	}
	for i := 0; i < len(sql); {
		start := i
		switch {
		case sql[i] == '\'' || sql[i] == '"' || sql[i] == '`' || sql[i] == '[':
			quote := sql[i]
			end := quote
			if quote == '[' {
				end = ']'
			}
			i++
			for i < len(sql) {
				if sql[i] == '\\' && i+1 < len(sql) {
					i += 2
					continue
				}
				if sql[i] == end {
					i++
					if i < len(sql) && sql[i] == end {
						i++
						continue
					}
					break
				}
				i++
			}
			blank(start, i, quote != '\'')
		case i+1 < len(sql) && sql[i:i+2] == "--":
			i += 2
			for i < len(sql) && sql[i] != '\n' && sql[i] != '\r' {
				i++
			}
			blank(start, i, false)
		case i+1 < len(sql) && sql[i:i+2] == "/*":
			i += 2
			for i+1 < len(sql) && sql[i:i+2] != "*/" {
				i++
			}
			if i+1 < len(sql) {
				i += 2
			} else {
				i = len(sql)
			}
			blank(start, i, false)
		case i+1 < len(sql) && sql[i:i+2] == "??":
			i += 2
			blank(start, i, false)
		case sql[i] == '$':
			j := i + 1
			for j < len(sql) && (isWord(sql[j])) {
				j++
			}
			if j < len(sql) && sql[j] == '$' {
				delim := sql[i : j+1]
				if k := strings.Index(sql[j+1:], delim); k >= 0 {
					i = j + 1 + k + len(delim)
				} else {
					i = len(sql)
				}
				blank(start, i, false)
			} else {
				i++
			}
		default:
			i++
		}
	}
	return string(clean)
}

// SQLOptions specifies additional sensitive binding fields.
type SQLOptions struct {
	// Fields lists additional sensitive names.
	Fields []string
}

// SQL drops bindings by default. Modes "mask" and "scrub" enable interpolation.
func SQL(sql string, bindings []any, mode string, options ...SQLOptions) (string, []any) {
	if mode != "mask" && mode != "scrub" {
		return sql, nil
	}
	out := append([]any(nil), bindings...)
	text := sqlSkeleton(sql)
	positions := make([]int, 0)
	indices := make(map[int]int)
	for i := range text {
		if text[i] == '?' {
			indices[i] = len(positions)
			positions = append(positions, i)
		}
	}
	mapped := make([]bool, len(positions))
	sensitive := make([]bool, len(positions))
	mark := func(offset int, name string) {
		idx, ok := indices[offset]
		if !ok {
			return
		}
		original := name
		name = strings.Trim(strings.TrimSpace(name), "\"`[]")
		if dot := strings.LastIndex(name, "."); dot >= 0 {
			name = strings.Trim(strings.TrimSpace(name[dot+1:]), "\"`[]")
		}
		mapped[idx] = true
		sensitive[idx] = sensitive[idx] || bindingSensitiveRE.MatchString(original)
		for _, option := range options {
			for _, field := range option.Fields {
				if strings.EqualFold(name, field) || strings.EqualFold(strings.Trim(strings.TrimSpace(original), "\"`[]"), field) {
					sensitive[idx] = true
				}
			}
		}
	}
	for _, loc := range columnRE.FindAllStringSubmatchIndex(text, -1) {
		mark(loc[4], text[loc[2]:loc[3]])
	}
	for _, loc := range listRE.FindAllStringSubmatchIndex(text, -1) {
		for j := loc[4]; j < loc[5]; j++ {
			if text[j] == '?' {
				mark(j, text[loc[2]:loc[3]])
			}
		}
	}
	for _, loc := range insertRE.FindAllStringSubmatchIndex(text, -1) {
		names := strings.Split(text[loc[2]:loc[3]], ",")
		depth, pos := 0, 0
		for j := loc[1]; j < len(text); j++ {
			switch text[j] {
			case '(':
				depth++
			case ')':
				depth--
				if depth < 0 {
					j = len(text)
				}
			case ',':
				if depth == 1 {
					pos++
				} else if depth == 0 {
					pos = 0
				}
			case '?':
				if depth > 0 && pos < len(names) {
					mark(j, names[pos])
				}
			default:
				if depth == 0 && !strings.ContainsRune(" \t\r\n", rune(text[j])) {
					j = len(text)
				}
			}
		}
	}
	for i, v := range out {
		if s, ok := v.(string); ok {
			if mode == "mask" {
				out[i] = "?"
			} else if i >= len(mapped) || !mapped[i] || sensitive[i] || strings.HasPrefix(s, "$2a$") || strings.HasPrefix(s, "$2b$") || strings.HasPrefix(s, "$2x$") || strings.HasPrefix(s, "$2y$") || strings.HasPrefix(s, "$argon2") {
				out[i] = "[redacted]"
			} else {
				out[i] = (Scrub{}).Scrub(s)
			}
		}
	}
	var b strings.Builder
	last := 0
	for index, pos := range positions {
		if index >= len(out) {
			break
		}
		b.WriteString(sql[last:pos])
		b.WriteString(sqlValue(out[index]))
		last = pos + 1
	}
	b.WriteString(sql[last:])
	return b.String(), out
}
func sqlValue(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case string:
		return "'" + strings.ReplaceAll(x, "'", "''") + "'"
	case bool:
		if x {
			return "1"
		}
		return "0"
	default:
		return fmt.Sprint(v)
	}
}
