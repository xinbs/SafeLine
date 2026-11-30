package model

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"gorm.io/gorm/schema"
)

func TestUpstreamTLSFromSiteAPI(t *testing.T) {
	var site Website
	input := `{
		"server_names":["nas.example.com"],"ports":["506"],
		"upstreams":["https://192.0.2.1:506"],"cert_filename":"cert_1.crt","key_filename":"cert_1.key",
		"upstream_tls_server_name":"nas.example.com","upstream_tls_verify":true,
		"upstream_tls_ca_filename":"dav-trust.pem","upstream_tls_verify_depth":5,"direct_origin_proxy":true
	}`
	if err := json.Unmarshal([]byte(input), &site); err != nil {
		t.Fatal(err)
	}
	if err := site.Validate(); err != nil {
		t.Fatal(err)
	}

	var legacyUpdate Website
	if err := json.Unmarshal([]byte(`{"comment":"updated by old console"}`), &legacyUpdate); err != nil {
		t.Fatal(err)
	}
	site.UpstreamTLS.Apply(legacyUpdate.UpstreamTLS)
	wire, err := json.Marshal(site)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"upstream_tls_server_name":"nas.example.com"`, `"upstream_tls_verify":true`,
		`"upstream_tls_ca_filename":"dav-trust.pem"`, `"upstream_tls_verify_depth":5`, `"direct_origin_proxy":true`,
	} {
		if !strings.Contains(string(wire), want) {
			t.Errorf("legacy update lost %s in the site config", want)
		}
	}

	columns, err := schema.Parse(&site, &sync.Map{}, schema.NamingStrategy{})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"upstream_tls_server_name", "upstream_tls_verify", "upstream_tls_ca_filename", "upstream_tls_verify_depth", "direct_origin_proxy"} {
		if columns.FieldsByDBName[name] == nil {
			t.Errorf("AutoMigrate would omit %s", name)
		}
	}
}

func TestWebsiteRejectsInvalidTLSSettings(t *testing.T) {
	for _, tc := range []struct {
		name, json, want string
	}{
		{"HTTP origin", `"upstreams":["http://192.0.2.1"],"upstream_tls_verify":true`, "requires HTTPS"},
		{"missing server name", `"upstreams":["https://192.0.2.1"],"upstream_tls_verify":true`, "requires a server name"},
		{"dynamic server name", `"upstreams":["https://192.0.2.1"],"upstream_tls_server_name":"$host"`, "literal DNS name"},
		{"external trust file", `"upstreams":["https://192.0.2.1"],"upstream_tls_server_name":"nas.example.com","upstream_tls_verify":true,"upstream_tls_ca_filename":"../outside.pem"`, "invalid upstream CA file"},
		{"depth without verification", `"upstreams":["https://192.0.2.1"],"upstream_tls_verify_depth":5`, "require verification"},
		{"incomplete listener TLS", `"upstreams":["http://192.0.2.1"],"cert_filename":"cert_1.crt"`, "configured together"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var site Website
			if err := json.Unmarshal([]byte("{"+tc.json+"}"), &site); err != nil {
				t.Fatal(err)
			}
			err := site.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate() = %v, want error containing %q", err, tc.want)
			}
		})
	}
}
