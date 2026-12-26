package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParsePrecedenceJSONYAMLAndEnv(t *testing.T) {
	dir := t.TempDir()
	jsonPath := filepath.Join(dir, "cfg.json")
	if err := os.WriteFile(jsonPath, []byte(`{
		"iface": "eth-json",
		"data_dir": "/tmp/json-data",
		"http_addr": ":9001",
		"dns_addr": ":5454",
		"no_ebpf": true,
		"list_refresh_hours": 12
	}`), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Parse([]string{"--config", jsonPath})
	if err != nil {
		t.Fatalf("Parse JSON config: %v", err)
	}
	if cfg.Iface != "eth-json" || cfg.HTTPAddr != ":9001" || cfg.DNSAddr != ":5454" || !cfg.NoEBPF || cfg.ListRefreshHours != 12 {
		t.Fatalf("unexpected JSON parsed config: %+v", cfg)
	}

	yamlPath := filepath.Join(dir, "cfg.yaml")
	if err := os.WriteFile(yamlPath, []byte("iface: eth-yaml\ndata_dir: /tmp/yaml-data\nhttp_addr: :9002\ndns_addr: :5353\nenable_arp_intercept: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOMESNITCH_CONFIG", yamlPath)
	t.Setenv("HOMESNITCH_HTTP_ADDR", ":9090")
	t.Setenv("HOMESNITCH_NO_LIST_FETCH", "true")

	// CLI flag must win over env var, which wins over YAML file.
	cfg, err = Parse([]string{"--dns-addr", "127.0.0.1:5359"})
	if err != nil {
		t.Fatalf("Parse YAML + env + flag: %v", err)
	}
	if cfg.Iface != "eth-yaml" || !cfg.EnableARPIntercept || !cfg.NoListFetch || cfg.HTTPAddr != ":9090" || cfg.DNSAddr != "127.0.0.1:5359" {
		t.Fatalf("precedence mismatch: %+v", cfg)
	}
}

func TestUpstreamsParsing(t *testing.T) {
	ups, err := Upstreams("1.1.1.1, tls://9.9.9.9, tls://dns.quad9.net:8853, https://1.1.1.1/dns-query")
	if err != nil {
		t.Fatalf("Upstreams: %v", err)
	}
	if len(ups) != 4 {
		t.Fatalf("len(ups) = %d, want 4", len(ups))
	}
	if ups[0].Network != "udp" || ups[0].Address != "1.1.1.1:53" {
		t.Fatalf("udp upstream = %+v", ups[0])
	}
	if !ups[1].TLS || ups[1].Address != "9.9.9.9:853" || ups[1].ServerName != "9.9.9.9" {
		t.Fatalf("dot upstream = %+v", ups[1])
	}
	if !ups[2].TLS || ups[2].Address != "dns.quad9.net:8853" || ups[2].ServerName != "dns.quad9.net" {
		t.Fatalf("custom port dot upstream = %+v", ups[2])
	}
	if !ups[3].HTTPS || ups[3].Network != "https" || ups[3].Address != "https://1.1.1.1/dns-query" {
		t.Fatalf("doh upstream = %+v", ups[3])
	}
	if _, err := Upstreams(" ,  "); err == nil {
		t.Fatal("expected error for blank upstream list")
	}
}

func TestValidateAndEnsureDataDir(t *testing.T) {
	c := Default()
	if err := c.Validate(); err != nil {
		t.Fatalf("Default Validate failed: %v", err)
	}
	bad := Default()
	bad.HTTPAddr = "  "
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "http-addr") {
		t.Fatalf("expected http-addr error, got %v", err)
	}

	root := filepath.Join(t.TempDir(), "hs-data")
	if err := EnsureDataDir(root); err != nil {
		t.Fatalf("EnsureDataDir: %v", err)
	}
	for _, sub := range []string{"lists", "geoip", "exports"} {
		if info, err := os.Stat(filepath.Join(root, sub)); err != nil || !info.IsDir() {
			t.Fatalf("expected directory %s: %v", sub, err)
		}
	}
}
