package config

import (
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	PanelPort           int
	PanelPassword       string
	DataDir             string
	WorkerContextDir    string
	DockerSocket        string
	DockerNetwork       string
	WorkerImage         string
	SocksPortStart      int
	SocksPortEnd        int
	PoolGatewayPort     int
	PoolGatewayUser     string
	PoolGatewayPass     string
	DefaultProxyUser    string
	DefaultProxyPass    string
	VPNGateAPIURLs      []string
	VPNGateSyncInterval time.Duration
	HealthCheckInterval time.Duration
	MaxHealthFailures   int
	ConnectTimeout      time.Duration
}

func Load() *Config {
	urlsRaw := getEnv("VPNGATE_API_URLS", "https://www.vpngate.net/api/iphone/,http://www.vpngate.net/api/iphone/")
	var urls []string
	for _, u := range strings.Split(urlsRaw, ",") {
		u = strings.TrimSpace(u)
		if u != "" {
			urls = append(urls, u)
		}
	}

	return &Config{
		PanelPort:           getEnvInt("PANEL_PORT", 8080),
		PanelPassword:       os.Getenv("PANEL_PASSWORD"),
		DataDir:             getEnv("DATA_DIR", "/app/data"),
		WorkerContextDir:    getEnv("WORKER_CTX_DIR", "/app/worker-ctx"),
		DockerSocket:        getEnv("DOCKER_SOCKET", "/var/run/docker.sock"),
		DockerNetwork:       getEnv("DOCKER_NETWORK", "gatepool-net"),
		WorkerImage:         getEnv("WORKER_IMAGE", "gatepool-worker:latest"),
		SocksPortStart:      getEnvInt("SOCKS_PORT_START", 10800),
		SocksPortEnd:        getEnvInt("SOCKS_PORT_END", 10850),
		PoolGatewayPort:     getEnvInt("POOL_GATEWAY_PORT", 10800),
		PoolGatewayUser:     os.Getenv("POOL_GATEWAY_USER"),
		PoolGatewayPass:     os.Getenv("POOL_GATEWAY_PASS"),
		DefaultProxyUser:    os.Getenv("DEFAULT_PROXY_USER"),
		DefaultProxyPass:    os.Getenv("DEFAULT_PROXY_PASS"),
		VPNGateAPIURLs:      urls,
		VPNGateSyncInterval: getEnvDuration("VPNGATE_SYNC_INTERVAL", 15*time.Minute),
		HealthCheckInterval: getEnvDuration("HEALTH_CHECK_INTERVAL", 30*time.Second),
		MaxHealthFailures:   getEnvInt("MAX_HEALTH_FAILURES", 2),
		ConnectTimeout:      getEnvDuration("CONNECT_TIMEOUT", 45*time.Second),
	}
}

func getEnv(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func getEnvInt(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}

func getEnvDuration(key string, fallback time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return fallback
	}
	return d
}
