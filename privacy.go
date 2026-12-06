package decisions

import (
	"bytes"
	"encoding/json"
	"math"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"time"

	"github.com/saidey/decisions-laravel-go/redact"
	"github.com/saidey/decisions-laravel-go/wire"
)

// privacyWalk converts bounded input to plain JSON values without calling user methods.
// Cycles, excessive depth or size reject the record. Non-finite floats become null.
// Structs with only unexported fields become empty objects, except time.Time.
func privacyWalk(event any) (out map[string]any, ok bool) {
	defer func() {
		if recover() != nil {
			out, ok = nil, false
		}
	}()
	root := reflect.ValueOf(event)
	for derefs := 0; root.IsValid() && (root.Kind() == reflect.Interface || root.Kind() == reflect.Pointer); derefs++ {
		if derefs > 20 {
			return nil, false
		}
		if root.IsNil() {
			return nil, false
		}
		root = root.Elem()
	}
	if !root.IsValid() || !(root.Kind() == reflect.Map && root.Type() == reflect.TypeOf(map[string]any{}) || root.Kind() == reflect.Struct && root.Type().PkgPath() == "github.com/saidey/decisions-laravel-go/wire") {
		return nil, false
	}
	type visit struct {
		typ reflect.Type
		ptr uintptr
	}
	active := map[visit]bool{}
	budget := wire.MaxRecordBytes
	var walk func(reflect.Value, int) (any, bool)
	walk = func(v reflect.Value, depth int) (any, bool) {
		if depth > 20 {
			return nil, false
		}
		if !v.IsValid() {
			return nil, true
		}
		budget -= 8
		if budget < 0 {
			return nil, false
		}
		if v.Type() == reflect.TypeOf(json.Number("")) {
			budget -= v.Len()
			return json.Number(v.String()), budget >= 0
		}
		if v.Type() == reflect.TypeOf(time.Time{}) && v.CanInterface() {
			return v.Interface().(time.Time).Format(time.RFC3339Nano), true
		}
		switch v.Kind() {
		case reflect.Interface:
			if v.IsNil() {
				return nil, true
			}
			return walk(v.Elem(), depth+1)
		case reflect.Pointer, reflect.Map, reflect.Slice:
			if v.Kind() == reflect.Slice && v.Type().Elem().Kind() == reflect.Uint8 {
				budget -= v.Len()
				return redact.Marker, budget >= 0
			}
			if v.IsNil() {
				return nil, true
			}
			k := visit{v.Type(), v.Pointer()}
			if active[k] {
				return nil, false
			}
			active[k] = true
			defer delete(active, k)
		}
		switch v.Kind() {
		case reflect.Pointer:
			return walk(v.Elem(), depth+1)
		case reflect.Slice:
			if v.Type().Elem().Kind() == reflect.Uint8 {
				budget -= v.Len()
				return redact.Marker, budget >= 0
			}
			fallthrough
		case reflect.Array:
			if v.Len() > budget {
				return nil, false
			}
			result := make([]any, v.Len())
			for i := range result {
				x, good := walk(v.Index(i), depth+1)
				if !good {
					return nil, false
				}
				result[i] = x
			}
			return result, true
		case reflect.Map:
			if v.Type().Key().Kind() != reflect.String {
				return nil, false
			}
			result := make(map[string]any)
			it := v.MapRange()
			for it.Next() {
				key := it.Key().String()
				budget -= len(key)
				if budget < 0 {
					return nil, false
				}
				x, good := walk(it.Value(), depth+1)
				if !good {
					return nil, false
				}
				result[key] = x
			}
			return result, true
		case reflect.Struct:
			result := make(map[string]any)
			typ := v.Type()
			for i := 0; i < v.NumField(); i++ {
				field := typ.Field(i)
				if field.PkgPath != "" {
					continue
				}
				tag := field.Tag.Get("json")
				name, opts, _ := strings.Cut(tag, ",")
				if name == "-" {
					continue
				}
				value := v.Field(i)
				if strings.Contains(","+opts+",", ",omitempty,") && value.IsZero() {
					continue
				}
				var x any
				var good bool
				if typ.PkgPath() == "github.com/saidey/decisions-laravel-go/wire" && value.Type() == reflect.TypeOf(json.RawMessage(nil)) {
					budget -= value.Len()
					if budget < 0 {
						return nil, false
					}
					var decoded any
					dec := json.NewDecoder(bytes.NewReader(value.Bytes()))
					dec.UseNumber()
					if value.IsNil() {
						x, good = nil, true
					} else if !json.Valid(value.Bytes()) || dec.Decode(&decoded) != nil {
						x, good = redact.Marker, true
					} else {
						x, good = walk(reflect.ValueOf(decoded), depth+1)
					}
				} else {
					x, good = walk(value, depth+1)
				}
				if !good {
					return nil, false
				}
				if field.Anonymous && name == "" {
					if embedded, yes := x.(map[string]any); yes {
						for k, val := range embedded {
							result[k] = val
						}
						continue
					}
				}
				if name == "" {
					name = field.Name
				}
				budget -= len(name)
				if budget < 0 {
					return nil, false
				}
				result[name] = x
			}
			return result, true
		case reflect.String:
			s := v.String()
			budget -= len(s)
			return s, budget >= 0
		case reflect.Bool:
			return v.Bool(), true
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
			return v.Int(), true
		case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
			return v.Uint(), true
		case reflect.Float32, reflect.Float64:
			f := v.Float()
			if math.IsNaN(f) || math.IsInf(f, 0) {
				return nil, true
			}
			return f, true
		default:
			return nil, true
		}
	}
	value, good := walk(root, 0)
	if !good {
		return nil, false
	}
	out, ok = value.(map[string]any)
	return
}

func (c *Client) applyPrivacy(m map[string]any, typ string) {
	if !c.cfg.Security.Capture && (typ == wire.TypeRequest || typ == wire.TypeSecurity) {
		delete(m, "ip")
		delete(m, "ua")
	}
	switch typ {
	case wire.TypeException:
		if s, ok := m["message"].(string); ok {
			m["message"] = redact.Error(s)
		}
	case wire.TypeCache:
		if s, ok := m["key"].(string); ok {
			m["key"] = redact.CacheKey(s, []byte(c.cfg.AppKey))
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
