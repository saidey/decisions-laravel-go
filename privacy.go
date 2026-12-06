package decisions

import (
	"encoding/json"
	"net/url"
	"reflect"
	"regexp"
	"strings"

	"github.com/saidey/decisions-laravel-go/redact"
	"github.com/saidey/decisions-laravel-go/wire"
)

// boundedEvent checks the input before invoking JSON encoding. Only wire structs
// and JSON-shaped maps are accepted; arbitrary marshalers cannot run here.
func boundedEvent(event any) bool {
	v := reflect.ValueOf(event)
	for derefs := 0; v.IsValid() && (v.Kind() == reflect.Interface || v.Kind() == reflect.Pointer); derefs++ {
		if derefs > 20 || v.IsNil() {
			return false
		}
		v = v.Elem()
	}
	if !v.IsValid() || !(v.Kind() == reflect.Map && v.Type() == reflect.TypeOf(map[string]any{}) || v.Kind() == reflect.Struct && v.Type().PkgPath() == "github.com/saidey/decisions-laravel-go/wire") {
		return false
	}
	budget := wire.MaxRecordBytes
	type visit struct {
		typ reflect.Type
		ptr uintptr
	}
	active := make(map[visit]bool)
	var check func(reflect.Value, int) bool
	marshaler := reflect.TypeOf((*json.Marshaler)(nil)).Elem()
	raw := reflect.TypeOf(json.RawMessage{})
	check = func(v reflect.Value, depth int) bool {
		if depth > 20 {
			return false
		}
		for v.IsValid() && (v.Kind() == reflect.Interface || v.Kind() == reflect.Pointer) {
			depth++
			if depth > 20 {
				return false
			}
			if v.IsNil() {
				return true
			}
			if v.Kind() == reflect.Pointer {
				k := visit{v.Type(), v.Pointer()}
				if active[k] {
					return false
				}
				active[k] = true
				defer delete(active, k)
			}
			if v.Type().Implements(marshaler) {
				return false
			}
			v = v.Elem()
		}
		if !v.IsValid() {
			return true
		}
		if v.Type() == raw {
			budget -= v.Len()
			return budget >= 0
		}
		if v.Type().Implements(marshaler) || reflect.PointerTo(v.Type()).Implements(marshaler) {
			return false
		}
		budget -= 8
		if budget < 0 {
			return false
		}
		if (v.Kind() == reflect.Map || v.Kind() == reflect.Slice) && !v.IsNil() {
			k := visit{v.Type(), v.Pointer()}
			if active[k] {
				return false
			}
			active[k] = true
			defer delete(active, k)
		}
		switch v.Kind() {
		case reflect.String:
			budget -= v.Len()
		case reflect.Map:
			if v.Type().Key().Kind() != reflect.String {
				return false
			}
			it := v.MapRange()
			for it.Next() {
				budget -= it.Key().Len()
				if budget < 0 || !check(it.Value(), depth+1) {
					return false
				}
			}
		case reflect.Slice, reflect.Array:
			if v.Len() > budget {
				return false
			}
			for i := 0; i < v.Len(); i++ {
				if !check(v.Index(i), depth+1) {
					return false
				}
			}
		case reflect.Struct:
			if v.Type().PkgPath() != "github.com/saidey/decisions-laravel-go/wire" {
				return false
			}
			for i := 0; i < v.NumField(); i++ {
				if !check(v.Field(i), depth+1) {
					return false
				}
			}
		case reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Float32, reflect.Float64:
		default:
			return false
		}
		return budget >= 0
	}
	return check(v, 0)
}

func (c *Client) applyPrivacy(m map[string]any, typ string) {
	switch typ {
	case wire.TypeException:
		if s, ok := m["message"].(string); ok {
			m["message"] = redact.Error(s)
		}
	case wire.TypeCache:
		if s, ok := m["key"].(string); ok {
			m["key"] = redact.CacheKey(s, []byte(c.cfg.AppKey), c.cfg.Capture.CacheKeys, redact.CacheOptions{SessionPrefixes: c.cfg.Capture.SessionPrefixes})
		}
	case wire.TypeHTTP:
		if s, ok := m["url"].(string); ok {
			m["url"] = redact.URL(s, true)
		}
	case wire.TypeRequest:
		path, _ := m["path"].(string)
		if !c.cfg.Capture.Payloads || payloadExcluded(path, c.cfg.Capture.PayloadExcept) {
			delete(m, "payload")
		}
		if s, ok := m["path"].(string); ok {
			m["path"] = redact.URL(s, false)
		}
	case wire.TypeQuery:
		sql, _ := m["sql"].(string)
		bindings, _ := m["bindings"].([]any)
		mode := ""
		if c.cfg.Capture.Bindings {
			mode = c.cfg.Capture.BindingStrings
			if mode == "masked" {
				mode = "mask"
			}
		}
		sql, bindings = redact.SQL(sql, bindings, mode)
		m["sql"] = sql
		if bindings == nil {
			delete(m, "bindings")
		} else {
			m["bindings"] = bindings
		}
	}
	if !c.cfg.UserDetails {
		delete(m, "user_name")
		delete(m, "user_email")
	}
}

func payloadExcluded(path string, patterns []string) bool {
	path, _, _ = strings.Cut(path, "?")
	path = strings.Trim(path, "/")
	if path == "" {
		path = "/"
	}
	var err error
	path, err = url.PathUnescape(path)
	if err != nil {
		return true
	}
	for _, pattern := range patterns {
		if pattern == path {
			return true
		}
		expr := "^" + strings.ReplaceAll(regexp.QuoteMeta(pattern), `\*`, `(?s:.*)`) + `\z`
		if matched, _ := regexp.MatchString(expr, path); matched {
			return true
		}
	}
	return false
}
