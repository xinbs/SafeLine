package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"

	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/andybalholm/brotli"
)

const limit = 256 << 10
const preview = 12 << 10
const mask = "[已遮盖]"

var privateKey = regexp.MustCompile("(?i)cookie|token|authorization|credential|secret|password|passwd|passphrase|apikey|privatekey|session|bearer|csrf|jwt|signature|verifier|challenge|assertion|ticket|nonce|oauth|otp|^pwd$|^pin$|^state$|^key$|^code$|^auth$")
var loginPath = regexp.MustCompile("(?i)(^|/)(oauth2?|auth|login|signin|sign-in|callback|token|session|password|reset-password|credential)(/|$)")
var mimeName = regexp.MustCompile("^[a-z0-9.+-]{1,48}/[a-z0-9.+-]{1,64}$")

func sensitive(k string) bool {
	return privateKey.MatchString(strings.NewReplacer("-", "", "_", "", ".", "").Replace(k))
}
func asJSON(v any) string { b, _ := json.Marshal(v); return string(b) }
func mimeType(h http.Header) string {
	m, _, _ := mime.ParseMediaType(h.Get("Content-Type"))
	if mimeName.MatchString(m) {
		return m
	}
	return ""
}

var cspNonce = regexp.MustCompile(`(?i)'nonce-[^']+'`)

func headerValue(name, value string) string {
	switch strings.ToLower(name) {
	case "content-security-policy", "content-security-policy-report-only":
		return cspNonce.ReplaceAllStringFunc(value, func(string) string { return "'nonce-" + mask + "'" })
	case "x-auth-request-user", "x-auth-request-email", "x-forwarded-user", "x-forwarded-email":
		return visibleText(value)
	case "gap-auth", "x-auth":
		switch strings.ToLower(value) {
		case "true", "false", "0", "1":
			return value
		}
		return mask
	case "location", "referer", "content-location":
		u, e := url.Parse(value)
		if e != nil {
			return mask
		}
		u.User = nil
		u.RawQuery = ""
		u.ForceQuery = false
		u.Fragment = ""
		return visibleText(u.String())
	}
	if sensitive(name) || strings.HasSuffix(strings.ToLower(name), "-auth") {
		return mask
	}
	return visibleText(value)
}

func headers(h http.Header) string {
	out := map[string]any{}
	for k, vs := range h {
		if len(out) >= 96 {
			out["..."] = "[头部数量超限]"
			break
		}
		if len(vs) == 1 {
			out[k] = headerValue(k, vs[0])
			continue
		}
		values := make([]string, len(vs))
		for i, v := range vs {
			values[i] = headerValue(k, v)
		}
		out[k] = values
	}
	return asJSON(out)
}

func clean(v any, key string, depth int) any {
	if sensitive(key) || depth > 16 {
		return mask
	}
	switch x := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, y := range x {
			if len(k) > 256 || secretText.MatchString(k) || tokenPattern.MatchString(k) {
				out["[动态键]"] = mask
				continue
			}
			out[k] = clean(y, k, depth+1)
		}
		return out
	case []any:
		n := min(100, len(x))
		out := make([]any, 0, n+1)
		for _, y := range x[:n] {
			out = append(out, clean(y, key, depth+1))
		}
		if n < len(x) {
			out = append(out, "[数组已截取]")
		}
		return out
	case string:
		return visibleText(x)
	case json.Number:
		return x
	case nil, bool:
		return x
	}
	return mask
}

type sample struct {
	mu       sync.Mutex
	b        []byte
	exceeded bool
	eof      bool
}

func (s *sample) add(p []byte, e error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e == io.EOF {
		s.eof = true
	}
	if s.exceeded {
		return
	}
	if len(s.b)+len(p) > limit {
		s.exceeded = true
		s.b = nil
		return
	}
	s.b = append(s.b, p...)
}

type tapped struct {
	io.ReadCloser
	sample *sample
}

func (t *tapped) Read(p []byte) (int, error) {
	n, e := t.ReadCloser.Read(p)
	t.sample.add(p[:n], e)
	return n, e
}

func supported(m, path string) bool {
	return m == "application/json" || strings.HasSuffix(m, "+json") || m == "application/x-www-form-urlencoded" || m == "text/plain" || m == "text/html"
}

type capture struct {
	s                            *sample
	state, media, encoding, path string
	length                       int64
}

func begin(b io.ReadCloser, h http.Header, path string, length int64, available bool) (io.ReadCloser, capture) {
	c := capture{media: mimeType(h), encoding: strings.ToLower(h.Get("Content-Encoding")), length: length, path: path}
	switch {
	case b == nil || b == http.NoBody || length == 0:
		c.state = "[无正文]"
	case loginPath.MatchString(path):
		c.state = "[登录认证路径]"
	case !supported(c.media, path):
		c.state = "[未采集此内容类型]"
	case !available:
		c.state = "[采样并发已满]"
	case length > limit:
		c.state = "[正文超过 256 KiB]"
	case c.encoding != "" && c.encoding != "identity" && c.encoding != "gzip" && c.encoding != "br":
		c.state = "[未支持的压缩格式]"
	default:
		c.s = &sample{}
		b = &tapped{b, c.s}
	}
	return b, c
}
func (c capture) render() string {
	if c.s == nil {
		return c.state
	}
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	if c.s.exceeded {
		return "[正文超过 256 KiB]"
	}
	b := c.s.b
	if !c.s.eof && int64(len(b)) != c.length {
		return "[传输未完成]"
	}
	if len(b) == 0 {
		return "[无正文]"
	}
	if c.encoding == "gzip" {
		z, e := gzip.NewReader(bytes.NewReader(b))
		if e != nil {
			return "[解压失败]"
		}
		defer z.Close()
		b, e = io.ReadAll(io.LimitReader(z, limit+1))
		if e != nil || len(b) > limit {
			return "[解压失败或正文超限]"
		}
	}
	if c.encoding == "br" {
		var e error
		b, e = io.ReadAll(io.LimitReader(brotli.NewReader(bytes.NewReader(b)), limit+1))
		if e != nil || len(b) > limit {
			return "[解压失败或正文超限]"
		}
	}
	var result string
	switch c.media {
	case "text/html":
		result = htmlPreview(b)
		if result == "" {
			result = "[页面无可见文字]"
		}
	case "text/plain":
		result = visibleText(string(b))
	case "application/x-www-form-urlencoded":
		vals, e := url.ParseQuery(string(b))
		if e != nil {
			return "[表单解析失败]"
		}
		o := map[string]any{}
		for k, a := range vals {
			vs := make([]any, len(a))
			for i, v := range a {
				vs[i] = v
			}
			o[k] = vs
		}
		result = asJSON(clean(o, "", 0))
	default:
		if !json.Valid(b) {
			return "[JSON 解析失败]"
		}
		var v any
		d := json.NewDecoder(bytes.NewReader(b))
		d.UseNumber()
		if d.Decode(&v) != nil {
			return "[JSON 解析失败]"
		}
		result = asJSON(clean(v, "", 0))
	}
	if len(result) > preview {
		cut := preview
		for cut > 0 && !utf8.RuneStart(result[cut]) {
			cut--
		}
		return result[:cut] + "… [预览已截取]"
	}
	return result
}

type audit struct {
	up        *url.URL
	transport http.RoundTripper
	slots     chan struct{}
	file      string
	site      string
	host      string
}

func (a *audit) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var id [12]byte
	rand.Read(id[:])
	rid := hex.EncodeToString(id[:])
	path := r.URL.Path
	src := ""
	xff := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
	if ip := net.ParseIP(strings.TrimSpace(xff[len(xff)-1])); ip != nil {
		src = ip.String()
	}
	available := false
	select {
	case a.slots <- struct{}{}:
		available = true
		defer func() { <-a.slots }()
	default:
	}
	h := r.Header.Clone()
	h.Set("Host", r.Host)
	var req capture
	r.Body, req = begin(r.Body, r.Header, path, r.ContentLength, available)
	resp := capture{state: "[无回源响应]"}
	rh := "{}"
	status := 502
	proxy := httputil.ReverseProxy{Transport: a.transport, ErrorLog: log.New(io.Discard, "", 0),
		Rewrite: func(p *httputil.ProxyRequest) {
			p.SetURL(a.up)
			p.Out.URL.RawQuery = p.In.URL.RawQuery
			p.Out.Host = p.In.Host
			for _, k := range []string{"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Forwarded"} {
				if v := p.In.Header.Values(k); len(v) > 0 {
					p.Out.Header[k] = v
				}
			}
		},
		ModifyResponse: func(res *http.Response) error {
			status = res.StatusCode
			rh = headers(res.Header)
			res.Header.Set("X-Stock-Audit-Id", rid)
			if status == 101 {
				resp.state = "[协议升级]"
			} else {
				res.Body, resp = begin(res.Body, res.Header, path, res.ContentLength, available)
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, e error) {
			w.Header().Set("X-Stock-Audit-Id", rid)
			http.Error(w, "Bad Gateway", 502)
		},
	}
	defer func() {
		if hit := loginPath.FindStringIndex(path); hit != nil {
			rest := strings.Trim(path[hit[1]:], "/")
			switch rest {
			case "", "callback", "start", "sign_in", "auth", "sign_out", "userinfo":
			default:
				path = path[:hit[1]] + "[已遮盖]"
			}
		}
		event := map[string]any{"timestamp": time.Now().UTC().Format(time.RFC3339Nano), "site": a.site, "message": r.Method + " " + path + " " + strconv.Itoa(status) + " · HTTP 明细", "event_kind": "detail", "request_id": rid, "src_ip": src, "method": r.Method, "path": path, "status": strconv.Itoa(status), "request_headers": headers(h), "request_body": req.render(), "response_headers": rh, "response_body": resp.render()}
		f, e := os.OpenFile(a.file, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0640)
		if e == nil {
			e = json.NewEncoder(f).Encode(event)
			f.Close()
		}
		if e != nil {
			log.Print("audit write failed")
		}
	}()
	proxy.ServeHTTP(w, r)
}
func main() {
	config, logFile := os.Getenv("SAFELINE_AUDIT_CONFIG"), os.Getenv("SAFELINE_AUDIT_LOG")
	if config == "" || logFile == "" {
		log.Fatal("set SAFELINE_AUDIT_CONFIG and SAFELINE_AUDIT_LOG")
	}
	relay := &routeTable{config: config, logFile: logFile}
	if err := relay.reload(); err != nil {
		log.Fatal("could not load audit routes")
	}
	peers := map[netip.Addr]bool{}
	for _, peer := range strings.Fields(os.Getenv("SAFELINE_AUDIT_PEERS")) {
		ip, err := netip.ParseAddr(peer)
		if err != nil {
			log.Fatal("invalid audit peer address")
		}
		peers[ip.Unmap()] = true
	}
	localOnly := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip, _, _ := net.SplitHostPort(r.RemoteAddr)
		peer, err := netip.ParseAddr(ip)
		if err != nil || (!peer.IsLoopback() && !peers[peer.Unmap()]) {
			http.Error(w, "Forbidden", 403)
			return
		}
		relay.ServeHTTP(w, r)
	})
	srv := &http.Server{Handler: localOnly, ReadHeaderTimeout: 15 * time.Second, IdleTimeout: 90 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	reload := make(chan os.Signal, 1)
	signal.Notify(reload, syscall.SIGHUP)
	defer signal.Stop(reload)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-reload:
				if err := relay.reload(); err != nil {
					log.Print("could not reload audit routes; retaining current routes")
				}
			}
		}
	}()
	drained := make(chan struct{})
	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		defer close(drained)
		srv.Shutdown(c)
	}()
	if os.Getenv("LISTEN_FDS") != "1" || os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) {
		log.Fatal("systemd socket required")
	}
	sock := os.NewFile(3, "safeline-audit.socket")
	listener, err := net.FileListener(sock)
	sock.Close()
	if err != nil {
		log.Fatal(err)
	}
	if e := srv.Serve(listener); !errors.Is(e, http.ErrServerClosed) {
		log.Fatal(e)
	}
	<-drained
}
