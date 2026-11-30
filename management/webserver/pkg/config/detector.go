package config

type DetectorConfig struct {
	Addr        string `yaml:"addr"`
	FslBytecode string `yaml:"fsl_bytecode"`
}

func DefaultDetectorConfig() DetectorConfig {
	return DetectorConfig{
		Addr:        "http://127.0.0.1:8001",
		FslBytecode: "bytecode",
	}
}
