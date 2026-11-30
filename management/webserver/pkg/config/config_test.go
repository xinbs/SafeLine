package config

import (
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

func TestInitConfigsPreservesDefaultsAndAppliesEnvironment(t *testing.T) {
	previous := GlobalConfig
	t.Cleanup(func() { GlobalConfig = previous })
	t.Setenv("DATABASE_URL", "postgres://127.0.0.1:15432/lab")
	t.Setenv("MANAGEMENT_RESOURCES_DIR", "/tmp/lab-management")
	path := filepath.Join(t.TempDir(), "config.yml")
	data := []byte("platform_addr: https://example.test\ngrpc_server:\n  listen_addr: '127.0.0.1:19002'\n")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := InitConfigs(path); err != nil {
		t.Fatal(err)
	}
	if GlobalConfig.PlatformAddr != "https://example.test" || GlobalConfig.GPRC.ListenAddr != "127.0.0.1:19002" {
		t.Fatalf("YAML config was not loaded: %q, %q", GlobalConfig.PlatformAddr, GlobalConfig.GPRC.ListenAddr)
	}
	if GlobalConfig.Server != DefaultServerConfig() || GlobalConfig.MgtResDir != "/tmp/lab-management" {
		t.Fatalf("server defaults or directory override changed: %+v, %q", GlobalConfig.Server, GlobalConfig.MgtResDir)
	}
	dsn, err := url.Parse(GlobalConfig.DB.URL)
	if err != nil || dsn.Host != "127.0.0.1:15432" || dsn.Query().Get("sslmode") != "disable" {
		t.Fatalf("database URL = %q, err = %v", GlobalConfig.DB.URL, err)
	}
}
