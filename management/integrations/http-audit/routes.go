package main

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
)

// Only administrator-configured destinations can receive proxied requests.
type originConfig struct {
	Origin  string `json:"origin"`
	TLSName string `json:"tls_name,omitempty"`
}

func routes(data []byte, file string) (http.Handler, error) {
	var sites map[string]originConfig
	if err := json.Unmarshal(data, &sites); err != nil {
		return nil, err
	}
	if sites == nil {
		return nil, fmt.Errorf("expected a JSON object of audit sites")
	}
	handlers := map[string]*audit{}
	defaults := map[string]*audit{}
	slots := make(chan struct{}, 24)
	for site, entry := range sites {
		host, port, err := net.SplitHostPort(site)
		if err != nil || host == "" || site != strings.ToLower(site) {
			return nil, fmt.Errorf("invalid site %q", site)
		}
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("invalid port for %s", site)
		}
		u, err := url.Parse(entry.Origin)
		if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") || (u.Scheme != "https" && u.Scheme != "http") {
			return nil, fmt.Errorf("invalid origin for %s", site)
		}
		t := http.DefaultTransport.(*http.Transport).Clone()
		t.Proxy = nil
		t.DisableCompression = true
		t.ForceAttemptHTTP2 = false
		name := entry.TLSName
		if name == "" {
			name = host
		}
		t.TLSClientConfig = &tls.Config{ServerName: name, MinVersion: tls.VersionTLS12}
		a := &audit{up: u, transport: t, slots: slots, file: file, site: site, host: host}
		handlers[site] = a
		if _, exists := defaults[host]; exists {
			defaults[host] = nil
		} else {
			defaults[host] = a
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authority := strings.ToLower(r.Host)
		a := handlers[authority]
		if h, p, e := net.SplitHostPort(authority); e == nil {
			a = handlers[net.JoinHostPort(strings.TrimSuffix(h, "."), p)]
		} else if a == nil {
			a = defaults[strings.TrimSuffix(authority, ".")]
		}
		if a == nil {
			http.Error(w, "Unknown site", 421)
			return
		}
		a.ServeHTTP(w, r)
	}), nil
}

type routeTable struct {
	current atomic.Pointer[http.Handler]
	config  string
	logFile string
}

func (table *routeTable) reload() error {
	data, err := os.ReadFile(table.config)
	if err != nil {
		return err
	}
	handler, err := routes(data, table.logFile)
	if err != nil {
		return err
	}
	table.current.Store(&handler)
	return nil
}

func (table *routeTable) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	(*table.current.Load()).ServeHTTP(w, r)
}
