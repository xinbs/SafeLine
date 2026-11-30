package config

type ServerConfig struct {
	ListenAddr  string `yaml:"listen_addr"`
	DevMode     bool   `yaml:"dev_mode"`
	IntenseMode bool   `yaml:"intense_mode"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		ListenAddr: ":9001",
		DevMode:    false,
	}
}
