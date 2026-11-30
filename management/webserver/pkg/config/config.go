package config

import (
	"os"

	"gopkg.in/yaml.v3"
)

var (
	GlobalConfig = DefaultGlobalConfig()
)

func InitConfigs(configFilePath string) error {
	data, err := os.ReadFile(configFilePath)
	if err != nil {
		return err
	}

	cfg := DefaultGlobalConfig()
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return err
	}

	if err := cfg.DB.applyEnvironment(); err != nil {
		return err
	}

	if v, ok := os.LookupEnv("MANAGEMENT_RESOURCES_DIR"); ok {
		cfg.MgtResDir = v
	}

	if v, ok := os.LookupEnv("NGINX_RESOURCES_DIR"); ok {
		cfg.NgxResDir = v
	}

	GlobalConfig = cfg
	return nil
}
