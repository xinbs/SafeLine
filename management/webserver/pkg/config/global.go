package config

type Config struct {
	Log          LogConfig       `yaml:"log"`
	DB           DBConfig        `yaml:"db"`
	Server       ServerConfig    `yaml:"server"`
	Detector     DetectorConfig  `yaml:"detector"`
	Telemetry    TelemetryConfig `yaml:"telemetry"`
	GPRC         GRPCConfig      `yaml:"grpc_server"`
	PlatformAddr string          `yaml:"platform_addr"`
	MgtResDir    string          `yaml:"-"`
	NgxResDir    string          `yaml:"-"`
}

func DefaultGlobalConfig() Config {
	return Config{
		Log:          DefaultLogConfig(),
		DB:           DefaultDBConfig(),
		Server:       DefaultServerConfig(),
		Detector:     DefaultDetectorConfig(),
		Telemetry:    DefaultTelemetryConfig(),
		GPRC:         DefaultGRPCConfig(),
		PlatformAddr: "https://waf-ce.chaitin.cn",
		MgtResDir:    "/resources/management",
		NgxResDir:    "/resources/nginx",
	}
}
