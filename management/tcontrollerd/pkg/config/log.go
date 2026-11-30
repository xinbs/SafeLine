package config

type LogConfig struct {
	Output string `yaml:"output"`
	Level  string `yaml:"level"`
}

func DefaultLogConfig() LogConfig {
	return LogConfig{
		Output: "stdout",
		Level:  "info",
	}
}
