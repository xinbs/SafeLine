package model

// WebsiteConfig is supposed to be same with webserver/model/website.go
type WebsiteConfig struct {
	Id           int      `json:"id"`
	ServerNames  []string `json:"server_names"`
	Ports        []string `json:"ports"`
	Upstreams    []string `json:"upstreams"`
	CertFilename string   `json:"cert_filename"`
	KeyFilename  string   `json:"key_filename"`

	UpstreamTLSServerName  string `json:"upstream_tls_server_name"`
	UpstreamTLSVerify      bool   `json:"upstream_tls_verify"`
	UpstreamTLSCAFilename  string `json:"upstream_tls_ca_filename"`
	UpstreamTLSVerifyDepth *int   `json:"upstream_tls_verify_depth"`
	DirectOriginProxy      bool   `json:"direct_origin_proxy"`
}
