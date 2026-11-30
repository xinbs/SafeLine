package controller

import (
	"encoding/json"
	"strings"
	"testing"

	"chaitin.cn/patronus/safeline-2/management/tcontrollerd/model"
)

func TestOriginTLSRendering(t *testing.T) {
	var site model.WebsiteConfig
	input := `{
		"id":5,"ports":["506"],"server_names":["nas.example.com"],
		"upstreams":["https://192.0.2.1:506"],"cert_filename":"cert_1.crt","key_filename":"cert_1.key",
		"upstream_tls_server_name":"nas.example.com","upstream_tls_verify":true,
		"upstream_tls_ca_filename":"dav-trust.pem","upstream_tls_verify_depth":5,"direct_origin_proxy":true
	}`
	if err := json.Unmarshal([]byte(input), &site); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name, caFile string
	}{
		{"custom CA", nginxTrustPath + "/dav-trust.pem"},
		{"system CA", systemTrustCA},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config, err := generateNginxConfig(&site)
			if err != nil {
				t.Fatal(err)
			}
			for _, line := range []string{
				"listen 0.0.0.0:506 ssl;", "ssl_certificate /etc/nginx/certs/cert_1.crt;",
				"ssl_certificate_key /etc/nginx/certs/cert_1.key;", "proxy_pass https://backend_5;",
				"proxy_ssl_server_name on;", "proxy_ssl_name nas.example.com;", "proxy_ssl_verify on;",
				"proxy_ssl_trusted_certificate " + tc.caFile + ";", "proxy_ssl_verify_depth 5;",
				"proxy_request_buffering off;", "proxy_buffering off;", "proxy_set_header X-Real-IP $remote_addr;",
				"proxy_set_header X-Forwarded-Proto $scheme;", `proxy_set_header Forwarded "";`,
			} {
				if !strings.Contains(config, line) {
					t.Errorf("configuration is missing %q", line)
				}
			}
		})
		site.UpstreamTLSCAFilename = ""
	}
}

func TestOriginTLSRejectsInvalidRouteUpdates(t *testing.T) {
	site := model.WebsiteConfig{
		Id: 5, Ports: []string{"506"}, ServerNames: []string{"nas.example.com"},
		Upstreams: []string{"http://192.0.2.1:506"},
	}
	config, err := generateNginxConfig(&site)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(config, "proxy_ssl_") {
		t.Fatal("legacy HTTP origin changed")
	}
	if strings.Contains(config, "proxy_request_buffering") || strings.Contains(config, "X-Forwarded-Proto") {
		t.Fatal("direct origin options leaked into audit relay configuration")
	}

	site.UpstreamTLSServerName = "nas.example.com"
	site.UpstreamTLSVerify = true
	if _, err = generateNginxConfig(&site); err == nil {
		t.Fatal("verified TLS options were accepted for an HTTP origin")
	}
	site.Upstreams[0] = "https://192.0.2.1:506"
	site.UpstreamTLSCAFilename = "../outside.pem"
	if _, err = generateNginxConfig(&site); err == nil {
		t.Fatal("untrusted external CA path was accepted")
	}
	site.UpstreamTLSCAFilename = ""
	site.CertFilename = "cert_1.crt"
	if _, err = generateNginxConfig(&site); err == nil {
		t.Fatal("incomplete listener TLS was accepted")
	}
}
