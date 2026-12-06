package laravel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	decisions "github.com/saidey/decisions-laravel-go"
	"github.com/saidey/decisions-laravel-go/transport"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

func setup(t *testing.T, edit func(*decisions.Config)) (*decisions.Client, *transport.Fake) {
	t.Helper()
	cfg := decisions.Config{Enabled: true, Token: "synthetic", URL: "http://localhost", BufferSize: 1000, FlushInterval: time.Hour, Timeout: time.Second}
	if edit != nil {
		edit(&cfg)
	}
	fake := transport.NewFake()
	c, err := decisions.New(cfg, decisions.WithTransport(fake))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close(context.Background()) })
	return c, fake
}
func records(t *testing.T, c *decisions.Client, f *transport.Fake) []map[string]any {
	t.Helper()
	if err := c.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, b := range f.Batches() {
		for _, raw := range b.Records {
			var v map[string]any
			if err := json.Unmarshal(raw, &v); err != nil {
				t.Fatal(err)
			}
			out = append(out, v)
		}
	}
	return out
}
func TestResponsesAndIgnored(t *testing.T) {
	c, f := setup(t, func(c *decisions.Config) { c.IgnorePaths = []string{"health*"} })
	cases := []struct {
		path   string
		status int
		panic  bool
	}{{"/ok", 200, false}, {"/missing", 404, false}, {"/panic", 500, true}, {"/health/live", 200, false}}
	for _, tc := range cases {
		r := web.NewRequest(httptest.NewRequest("GET", tc.path, nil))
		h := web.Handler(func(r *web.Request) *web.Response {
			if tc.panic {
				panic("synthetic")
			}
			if tc.path == "/health/live" {
				c.Record(r.Context(), map[string]any{"t": "log"})
			}
			return &web.Response{Status: tc.status}
		}).Through(Middleware(c))
		if got := h.Respond(r).Status; got != tc.status {
			t.Fatalf("%s status %d", tc.path, got)
		}
	}
	got := records(t, c, f)
	if len(got) != 3 {
		t.Fatalf("events %v", got)
	}
	for i, e := range got {
		if e["status"] != float64(cases[i].status) || len(e["phases"].([]any)) != 1 {
			t.Fatal(e)
		}
	}
}
func TestPayloadAndUserSecurity(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(fmt.Sprint(enabled), func(t *testing.T) {
			c, f := setup(t, func(c *decisions.Config) {
				c.Capture.Payloads = enabled
				c.UserDetails = enabled
				c.Security.Capture = enabled
				c.Security.IPHeader = "X-Client-IP"
			})
			var body bytes.Buffer
			w := multipart.NewWriter(&body)
			_ = w.WriteField("title", "hello")
			_ = w.WriteField("password", "hidden")
			file, _ := w.CreateFormFile("upload", "file.txt")
			_, _ = file.Write([]byte("file content"))
			_ = w.Close()
			original := body.String()
			raw := httptest.NewRequest("POST", "/items", strings.NewReader(original))
			raw.Header.Set("Content-Type", w.FormDataContentType())
			raw.Header.Set("X-Client-IP", "192.0.2.5")
			raw.Header.Set("User-Agent", "synthetic agent")
			h := web.Handler(func(r *web.Request) *web.Response {
				b, _ := io.ReadAll(r.Body)
				if string(b) != original {
					t.Error("body changed")
				}
				r.SetRoute(web.Route{URI: "/items/{item}"})
				return web.Text("ok")
			}).Through(Middleware(c, WithUser(func(context.Context) (string, string, bool) { return "42", "Ada", true })))
			h.Respond(web.NewRequest(raw))
			e := records(t, c, f)[0]
			if e["route"] != "/items/{item}" || e["user"] != "42" {
				t.Fatal(e)
			}
			if enabled {
				p := e["payload"].(map[string]any)
				if p["title"] != "hello" || p["password"] != "[REDACTED]" || p["upload"] != nil || e["user_name"] != "Ada" || e["ip"] != "192.0.2.5" {
					t.Fatal(e)
				}
			} else if e["payload"] != nil || e["user_name"] != nil || e["ip"] != nil {
				t.Fatal(e)
			}
		})
	}
}
func TestPayloadLimitAndExcept(t *testing.T) {
	c, f := setup(t, func(c *decisions.Config) { c.Capture.Payloads = true; c.Capture.PayloadExcept = []string{"private/*"} })
	for _, item := range []struct{ path, body string }{{"/private/x", `{"x":"ok"}`}, {"/large", `{"x":"` + strings.Repeat("a", 40000) + `"}`}, {"/json", `{"x":"ok"}`}} {
		r := httptest.NewRequest("POST", item.path, strings.NewReader(item.body))
		r.Header.Set("Content-Type", "application/json")
		web.Handler(func(r *web.Request) *web.Response {
			b, _ := io.ReadAll(r.Body)
			if string(b) != item.body {
				t.Error("body changed")
			}
			return web.Text("ok")
		}).Through(Middleware(c)).Respond(web.NewRequest(r))
	}
	e := records(t, c, f)
	if e[0]["payload"] != nil || e[1]["payload"] != nil || e[2]["payload"].(map[string]any)["x"] != "ok" {
		t.Fatal(e)
	}
}
func TestConcurrentTraces(t *testing.T) {
	c, f := setup(t, nil)
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			web.Handler(func(r *web.Request) *web.Response {
				c.Record(r.Context(), map[string]any{"t": "log", "id": decisions.TraceFrom(r.Context())})
				return web.Text("ok")
			}).Through(Middleware(c)).Respond(web.NewRequest(httptest.NewRequest("GET", "/", nil)))
		}()
	}
	wg.Wait()
	seen := map[string]int{}
	for _, e := range records(t, c, f) {
		id := e["trace"].(string)
		if e["t"] == "log" && e["id"] != id {
			t.Fatal(e)
		}
		seen[id]++
	}
	if len(seen) != 50 {
		t.Fatal(len(seen))
	}
	for _, n := range seen {
		if n != 2 {
			t.Fatal(n)
		}
	}
}

func TestRouterAndForm(t *testing.T) {
	c, f := setup(t, func(c *decisions.Config) { c.Capture.Payloads = true })
	router := routing.New()
	router.Post("/items/{item}", func(r *web.Request) *web.Response {
		body, _ := io.ReadAll(r.Body)
		if string(body) != "title=hello&password=hidden" {
			t.Errorf("body: %s", body)
		}
		return web.Text("ok")
	})
	dispatch, err := router.Handler()
	if err != nil {
		t.Fatal(err)
	}
	handler := dispatch.Through(Middleware(c))
	request := httptest.NewRequest("POST", "/items/123", strings.NewReader("title=hello&password=hidden"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if res := handler.Respond(web.NewRequest(request)); res.Status != 200 {
		t.Fatal(res.Status)
	}
	if res := handler.Respond(web.NewRequest(httptest.NewRequest("GET", "/missing", nil))); res.Status != 404 {
		t.Fatal(res.Status)
	}
	events := records(t, c, f)
	if events[0]["route"] != "/items/{item}" || events[0]["payload"].(map[string]any)["password"] != "[REDACTED]" || events[1]["status"] != float64(404) {
		t.Fatal(events)
	}
}

func TestRequestTemplateAndInputMerge(t *testing.T) {
	c, f := setup(t, func(c *decisions.Config) { c.Capture.Payloads = true })
	router := routing.New()
	router.Post("/patients/{patient}", func(*web.Request) *web.Response { return web.Text("ok") })
	dispatch, err := router.Handler()
	if err != nil {
		t.Fatal(err)
	}
	h := dispatch.Through(Middleware(c))
	for _, tc := range []struct{ path, content, body string }{
		{"/patients/Alice?query=only&collision=query", "application/json", `{"collision":"body","json":"yes"}`},
		{"/patients/Alice?query=only&collision=query", "application/x-www-form-urlencoded", "collision=body&form=yes"},
		{"/patients/%41lice?query=only", "", ""},
		{"/missing", "", ""},
	} {
		r := httptest.NewRequest("POST", tc.path, strings.NewReader(tc.body))
		r.Header.Set("Content-Type", tc.content)
		h.Respond(web.NewRequest(r))
	}
	events := records(t, c, f)
	for i := 0; i < 3; i++ {
		if events[i]["path"] != "/patients/{patient}" || events[i]["route"] != "/patients/{patient}" {
			t.Error(events[i])
		}
		p := events[i]["payload"].(map[string]any)
		if p["query"] != "only" || (i < 2 && p["collision"] != "body") {
			t.Fatal(p)
		}
	}
	if events[0]["payload"].(map[string]any)["json"] != "yes" || events[1]["payload"].(map[string]any)["form"] != "yes" || events[3]["path"] != "/missing" || events[3]["status"] != float64(404) {
		t.Fatal(events)
	}
	raw, _ := json.Marshal(f.Batches())
	if strings.Contains(string(raw), "Alice") {
		t.Fatal(string(raw))
	}
}
