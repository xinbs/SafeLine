package config

type GRPCConfig struct {
	ListenAddr string `yaml:"listen_addr"`
}

func DefaultGRPCConfig() GRPCConfig {
	return GRPCConfig{
		ListenAddr: ":9002",
	}
}
