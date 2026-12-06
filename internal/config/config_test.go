package config

import (
	"testing"
	"time"
)

func env(m map[string]string) Getenv { return func(k string) string { return m[k] } }

func TestDefaults(t *testing.T) {
	c, err := Load(env(nil))
	if err != nil {
		t.Fatal(err)
	}
	want := Config{Addr: ":8080", GrypePath: "grype", ScanTimeout: 5 * time.Minute, JobTTL: time.Hour,
		CleanupInterval: 5 * time.Minute, PreferCVE: true, LogLevel: "info",
		DBUpdateInterval: 6 * time.Hour, MaxConcurrent: 2, QueueTimeout: 30 * time.Minute, SyftPath: "syft",
		StatusFromFix: true, SBOMEnabled: true}
	if c != want {
		t.Fatalf("defaults = %+v, want %+v", c, want)
	}
}

func TestOverrides(t *testing.T) {
	c, err := Load(env(map[string]string{
		"SCANNER_API_ADDR": ":9000", "SCANNER_GRYPE_PATH": "/opt/grype", "SCANNER_SCAN_TIMEOUT": "90s",
		"SCANNER_JOB_TTL": "0", "SCANNER_CLEANUP_INTERVAL": "1m", "SCANNER_REGISTRY_INSECURE_SKIP_TLS": "TRUE",
		"SCANNER_REGISTRY_USE_HTTP": "1", "SCANNER_GRYPE_DB_AUTO_UPDATE": "true", "SCANNER_PREFER_CVE": "false",
		"SCANNER_LOG_LEVEL": "debug", "SCANNER_GRYPE_DB_UPDATE_INTERVAL": "30m", "SCANNER_MAX_CONCURRENT": "4", "SCANNER_QUEUE_TIMEOUT": "10m",
		"SCANNER_SYFT_PATH": "/opt/syft", "SCANNER_SYFT_INCLUDE_OWNED_BINARIES": "true",
		"SCANNER_STATUS_FROM_FIX": "false", "SCANNER_SBOM_ENABLED": "0",
	}))
	if err != nil {
		t.Fatal(err)
	}
	want := Config{Addr: ":9000", GrypePath: "/opt/grype", ScanTimeout: 90 * time.Second, JobTTL: 0,
		CleanupInterval: time.Minute, InsecureSkipTLS: true, UseHTTP: true, DBAutoUpdate: true, PreferCVE: false, LogLevel: "debug",
		DBUpdateInterval: 30 * time.Minute, MaxConcurrent: 4, QueueTimeout: 10 * time.Minute, SyftPath: "/opt/syft", SyftIncludeOwned: true}
	if c != want {
		t.Fatalf("got %+v, want %+v", c, want)
	}
}

func TestInvalidValues(t *testing.T) {
	for k, v := range map[string]string{
		"SCANNER_SCAN_TIMEOUT":                "soon",
		"SCANNER_REGISTRY_INSECURE_SKIP_TLS":  "yes",
		"SCANNER_LOG_LEVEL":                   "loud",
		"SCANNER_MAX_CONCURRENT":              "0",
		"SCANNER_SYFT_INCLUDE_OWNED_BINARIES": "maybe",
		"SCANNER_SBOM_ENABLED":                "nope",
		"SCANNER_GRYPE_DB_UPDATE_INTERVAL":    "-1h",
	} {
		if _, err := Load(env(map[string]string{k: v})); err == nil {
			t.Errorf("%s=%q must be rejected", k, v)
		}
	}
}

func TestDBUpdateDisabled(t *testing.T) {
	c, err := Load(env(map[string]string{"SCANNER_GRYPE_DB_UPDATE_INTERVAL": "0"}))
	if err != nil {
		t.Fatal(err)
	}
	if c.DBUpdateInterval != 0 {
		t.Fatalf("interval = %v, want 0", c.DBUpdateInterval)
	}
}
