package config

type TelemetryConfig struct {
	Addr string `yaml:"addr"`
}

func DefaultTelemetryConfig() TelemetryConfig {
	return TelemetryConfig{
		Addr: "rivers-telemetry:10086",
	}
}
