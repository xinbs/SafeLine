package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestInitConfigsPreservesDefaultsAndAppliesEnvironment(t *testing.T) {
	previous := GlobalConfig
	t.Cleanup(func() { GlobalConfig = previous })
	t.Setenv("MGT_ADDR", "127.0.0.1:19002")
	t.Setenv("MGT_TOKEN_FILE", "")
	if err := os.Unsetenv("MGT_TOKEN_FILE"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config.yml")
	if err := os.WriteFile(path, []byte("mgt_addr: '127.0.0.1:9002'\nlog:\n  level: debug\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := InitConfigs(path); err != nil {
		t.Fatal(err)
	}
	if GlobalConfig.Log.Level != "debug" || GlobalConfig.Log.Output != "stdout" {
		t.Fatalf("log config = %+v", GlobalConfig.Log)
	}
	if GlobalConfig.MgtTokenFile != DefaultMgtTokenFile {
		t.Fatalf("default token path = %q", GlobalConfig.MgtTokenFile)
	}
	if GlobalConfig.MgtWebserver != "127.0.0.1:19002" {
		t.Fatalf("management address = %q", GlobalConfig.MgtWebserver)
	}

	t.Setenv("MGT_TOKEN_FILE", "/tmp/test-mgt-grpc-token")
	if err := InitConfigs(path); err != nil {
		t.Fatal(err)
	}
	if GlobalConfig.MgtTokenFile != "/tmp/test-mgt-grpc-token" {
		t.Fatalf("token path override = %q", GlobalConfig.MgtTokenFile)
	}
}
