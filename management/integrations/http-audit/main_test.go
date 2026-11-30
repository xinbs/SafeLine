package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExchange(t *testing.T) {
	const site = "audit.example.test:878"
	const secret = "synthetic-private-canary-878"
	input := `{"symbol":"SPY","price":51.25,"nested":{"access_token":"` + secret + `"}}`
	output := `{"rows":[{"price":72.23,"refreshToken":"` + secret + `"}]}`
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	z.Write([]byte(output))
	z.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ := io.ReadAll(r.Body)
		if string(got) != input || r.Host != site || r.URL.RawQuery != "a=1%2B2" || r.Header.Get("Cookie") != "sid="+secret || r.Header.Get("X-Forwarded-For") != "198.51.100.8" {
			t.Error("request forwarding changed")
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Set-Cookie", "sid="+secret)
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(201)
		w.Write(buf.Bytes())
	}))
	defer origin.Close()
	u, _ := url.Parse(origin.URL)
	file := filepath.Join(t.TempDir(), "detail")
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DisableCompression = true
	a := audit{u, transport, make(chan struct{}, 1), file, site, "audit.example.test"}
	r := httptest.NewRequest("POST", "https://"+site+"/api/quotes?a=1%2B2", strings.NewReader(input))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Cookie", "sid="+secret)
	r.Header.Set("X-Forwarded-For", "198.51.100.8")
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	if w.Code != 201 || !bytes.Equal(w.Body.Bytes(), buf.Bytes()) || w.Header().Get("Set-Cookie") != "sid="+secret {
		t.Fatal("response forwarding changed")
	}
	b, e := os.ReadFile(file)
	if e != nil {
		t.Fatal(e)
	}
	var row map[string]string
	if e = json.Unmarshal(b, &row); e != nil {
		t.Fatal(e)
	}
	if strings.Contains(string(b), secret) || !strings.Contains(row["request_headers"], mask) || !strings.Contains(row["response_headers"], mask) || !strings.Contains(row["request_body"], "51.25") || !strings.Contains(row["response_body"], "72.23") || row["request_id"] != w.Header().Get("X-Stock-Audit-Id") {
		t.Fatal("unexpected audit record")
	}
}
func TestExcludedBodies(t *testing.T) {
	for _, tc := range []struct{ path, media, body, want string }{
		{"/oauth2/callback", "application/json", `{"price":12}`, "登录认证"},
		{"/", "application/json", `{"price":"`, "解析失败"},
		{"/", "application/json", strings.Repeat("x", limit+1), "超过"},
		{"/", "application/x-www-form-urlencoded", "price=12.5&password=secret", "12.5"},
		{"/", "application/octet-stream", "contents", "未采集"},
	} {
		h := http.Header{}
		h.Set("Content-Type", tc.media)
		b, c := begin(io.NopCloser(strings.NewReader(tc.body)), h, tc.path, int64(len(tc.body)), true)
		io.Copy(io.Discard, b)
		got := c.render()
		if !strings.Contains(got, tc.want) || strings.Contains(got, "secret") {
			t.Errorf("unexpected %s", tc.media)
		}
	}
}

func TestHTML(t *testing.T) {
	got := htmlPreview([]byte(`<title>行情</title><script>secret123</script><form><p>secret456</p></form><a href="/?token=secret789">股票价格</a>`))
	if strings.Contains(got, "secret") || !strings.Contains(got, "股票价格") {
		t.Fatal("HTML preview")
	}
}

func TestMultipleSites(t *testing.T) {
	file := filepath.Join(t.TempDir(), "audit.jsonl")
	sites := map[string]originConfig{}
	for _, name := range []string{"alpha.example:443", "beta.example:8443"} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(name)) }))
		defer srv.Close()
		sites[name] = originConfig{Origin: srv.URL}
	}
	data, _ := json.Marshal(sites)
	h, err := routes(data, file)
	if err != nil {
		t.Fatal(err)
	}
	for name := range sites {
		r := httptest.NewRequest("GET", "http://"+name+"/", nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Body.String() != name {
			t.Fatal("incorrect origin")
		}
	}
	content, _ := os.ReadFile(file)
	for name := range sites {
		if !strings.Contains(string(content), `"site":"`+name+`"`) {
			t.Fatal("missing site label")
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "http://other.example/", nil))
	if w.Code != 421 {
		t.Fatal("unexpected origin")
	}
}

func TestBusinessValuesAndPolicyHeaders(t *testing.T) {
	const id = "19f54d50-2b9b-4605-bbca-ad76aef03bd1"
	v := map[string]any{"shareObservationDate": "2026-11-30", "targetDate": "2026-12-01", "weights": []any{map[string]any{"id": id, "weightDate": "2026-11-27"}}, "email": "qa@example.invalid", "nested": map[string]any{"access_token": "private-canary"}}
	got := asJSON(clean(v, "", 0))
	for _, w := range []string{id, "2026-11-30", "2026-12-01", "2026-11-27", "qa@example.invalid"} {
		if !strings.Contains(got, w) {
			t.Errorf("missing %s", w)
		}
	}
	h := http.Header{"Server": {"nginx/1.28"}, "Permissions-Policy": {"camera=(), microphone=()"}, "Content-Security-Policy": {"script-src 'self' 'nonce-private-canary'"}, "X-Auth-Request-Email": {"qa@example.invalid"}, "X-Auth-Request-User": {"qa"}, "Cookie": {"session=private-canary"}, "Authorization": {"Bearer private-canary"}, "Set-Cookie": {"sid=private-canary"}, "X-Frame-Options": {"SAMEORIGIN"}}
	hs := headers(h)
	for _, want := range []string{"nginx/1.28", "camera=(), microphone=()", "script-src 'self'", "qa@example.invalid", "SAMEORIGIN"} {
		if !strings.Contains(hs, want) {
			t.Errorf("missing %s", want)
		}
	}
	if strings.Contains(got+hs, "private-canary") {
		t.Fatal("credential entered audit log")
	}
}

func TestReloadPreservesServingRoutesOnInvalidConfig(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer origin.Close()

	dir := t.TempDir()
	table := routeTable{config: filepath.Join(dir, "sites.json"), logFile: filepath.Join(dir, "detail.jsonl")}
	writeConfig := func(data string) {
		t.Helper()
		if err := os.WriteFile(table.config, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(want int) {
		t.Helper()
		rec := httptest.NewRecorder()
		table.ServeHTTP(rec, httptest.NewRequest("GET", "https://audit.example.test:8443/", nil))
		if rec.Code != want {
			t.Fatalf("status %d, expected %d", rec.Code, want)
		}
	}
	writeConfig(`{"audit.example.test:8443":{"origin":"` + origin.URL + `"}}`)
	if err := table.reload(); err != nil {
		t.Fatal(err)
	}
	check(http.StatusNoContent)

	writeConfig(`{"audit.example.test:8443":{"origin":"invalid"}}`)
	if err := table.reload(); err == nil {
		t.Fatal("invalid reload succeeded")
	}
	check(http.StatusNoContent)

	writeConfig(`{}`)
	if err := table.reload(); err != nil {
		t.Fatal(err)
	}
	check(http.StatusMisdirectedRequest)
}
