package config

type Config struct {
	Log          LogConfig `yaml:"log"`
	MgtWebserver string    `yaml:"mgt_addr"`
	MgtTokenFile string    `yaml:"mgt_token_file"`
}

func DefaultGlobalConfig() Config {
	return Config{
		Log:          DefaultLogConfig(),
		MgtWebserver: "169.254.0.4:9002",
		MgtTokenFile: DefaultMgtTokenFile,
	}
}
