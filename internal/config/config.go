// Package config loads HomeSnitch configuration from defaults, an optional
// JSON/YAML file, HOMESNITCH_* environment variables, and CLI flags (in that
// order of increasing precedence).
package config

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Config is the daemon configuration.
type Config struct {
	Iface              string `json:"iface" yaml:"iface"`
	DataDir            string `json:"data_dir" yaml:"data_dir"`
	HTTPAddr           string `json:"http_addr" yaml:"http_addr"`
	DNSAddr            string `json:"dns_addr" yaml:"dns_addr"`
	UpstreamDNS        string `json:"upstream_dns" yaml:"upstream_dns"`
	EnableARPIntercept bool   `json:"enable_arp_intercept" yaml:"enable_arp_intercept"`
	TelegramToken      string `json:"telegram_token" yaml:"telegram_token"`
	TelegramChatID     string `json:"telegram_chat_id" yaml:"telegram_chat_id"`
	NoEBPF             bool   `json:"no_ebpf" yaml:"no_ebpf"`
	NoListFetch        bool   `json:"no_list_fetch" yaml:"no_list_fetch"`
	CleanupOnly        bool   `json:"cleanup_only" yaml:"cleanup_only"`
	ListRefreshHours   int    `json:"list_refresh_hours" yaml:"list_refresh_hours"`
	ConfigFile         string `json:"-" yaml:"-"`
}

// Default returns the built-in defaults.
func Default() Config {
	return Config{
		DataDir:            "./data",
		HTTPAddr:           ":8080",
		DNSAddr:            ":53",
		UpstreamDNS:        "1.1.1.1:53,9.9.9.9:53",
		EnableARPIntercept: false,
		ListRefreshHours:   24,
	}
}

// Parse resolves configuration. args excludes argv[0].
func Parse(args []string) (Config, error) {
	cfg := Default()
	cfg.ConfigFile = configFileFrom(args)

	if cfg.ConfigFile != "" {
		if err := loadFile(cfg.ConfigFile, &cfg); err != nil {
			return cfg, fmt.Errorf("load config %q: %w", cfg.ConfigFile, err)
		}
		// A config file cannot relocate itself.
		cfg.ConfigFile = configFileFrom(args)
	}
	if err := applyEnv(&cfg); err != nil {
		return cfg, err
	}

	fs := flag.NewFlagSet("homesnitch", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.String("config", cfg.ConfigFile, "JSON or YAML config file (also HOMESNITCH_CONFIG)")
	fs.StringVar(&cfg.Iface, "iface", cfg.Iface, "LAN interface (empty = auto-detect default route)")
	fs.StringVar(&cfg.DataDir, "data-dir", cfg.DataDir, "data directory")
	fs.StringVar(&cfg.HTTPAddr, "http-addr", cfg.HTTPAddr, "HTTP listen address")
	fs.StringVar(&cfg.DNSAddr, "dns-addr", cfg.DNSAddr, "DNS listen address (use 127.0.0.1:5353 for non-root dev)")
	fs.StringVar(&cfg.UpstreamDNS, "upstream-dns", cfg.UpstreamDNS, "comma-separated upstream resolvers; tls://host:853 enables DoT")
	fs.BoolVar(&cfg.EnableARPIntercept, "enable-arp-intercept", cfg.EnableARPIntercept, "opt-in selective ARP redirection")
	fs.StringVar(&cfg.TelegramToken, "telegram-token", cfg.TelegramToken, "Telegram bot token (optional)")
	fs.StringVar(&cfg.TelegramChatID, "telegram-chat-id", cfg.TelegramChatID, "Telegram chat ID (optional)")
	fs.BoolVar(&cfg.NoEBPF, "no-ebpf", cfg.NoEBPF, "disable eBPF datapath (development)")
	fs.BoolVar(&cfg.NoListFetch, "no-list-fetch", cfg.NoListFetch, "use cached blocklists only; never download")
	fs.BoolVar(&cfg.CleanupOnly, "cleanup-only", cfg.CleanupOnly, "remove stale HomeSnitch TC filters and exit")
	fs.IntVar(&cfg.ListRefreshHours, "list-refresh-hours", cfg.ListRefreshHours, "blocklist refresh interval in hours")
	cleanupAlias := fs.Bool("cleanup", cfg.CleanupOnly, "alias for --cleanup-only")
	if err := fs.Parse(args); err != nil {
		return cfg, err
	}
	if *cleanupAlias {
		cfg.CleanupOnly = true
	}
	if cfg.CleanupOnly && cfg.Iface == "" {
		// Allow cleanup-only callers to omit --iface by falling back to the
		// default-route interface; errors are handled by the caller.
	}
	if cfg.Iface == "" && !cfg.CleanupOnly {
		iface, err := DetectInterface()
		if err != nil {
			return cfg, fmt.Errorf("auto-detect interface: %w (pass --iface)", err)
		}
		cfg.Iface = iface
	}
	if cfg.ListRefreshHours <= 0 {
		cfg.ListRefreshHours = 24
	}
	return cfg, nil
}

// Validate checks fields that must be usable before services start.
func (c Config) Validate() error {
	if strings.TrimSpace(c.DataDir) == "" {
		return errors.New("data-dir must not be empty")
	}
	if !c.CleanupOnly && strings.TrimSpace(c.HTTPAddr) == "" {
		return errors.New("http-addr must not be empty")
	}
	if _, err := Upstreams(c.UpstreamDNS); err != nil {
		return err
	}
	return nil
}

// Upstream describes a normalized upstream resolver.
type Upstream struct {
	Network    string // udp or tcp
	Address    string
	TLS        bool
	HTTPS      bool
	ServerName string
}

// Upstreams parses the comma-separated upstream list. Plain entries are
// host[:port] UDP resolvers; tls:// enables DNS-over-TLS on port 853;
// https:// enables RFC 8484 DNS-over-HTTPS.
func Upstreams(spec string) ([]Upstream, error) {
	parts := strings.Split(spec, ",")
	out := make([]Upstream, 0, len(parts))
	for _, raw := range parts {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		u := Upstream{Network: "udp", Address: p}
		switch {
		case strings.HasPrefix(p, "https://") || strings.HasPrefix(p, "http://"):
			u.Network = "https"
			u.HTTPS = true
			u.Address = p
		case strings.HasPrefix(p, "tls://"):
			host := strings.TrimPrefix(p, "tls://")
			u.TLS = true
			u.ServerName = host
			if !strings.Contains(host, ":") {
				host += ":853"
			}
			u.Address = host
			if h, _, ok := strings.Cut(host, ":"); ok {
				u.ServerName = h
			}
		case !strings.Contains(p, ":"):
			u.Address = p + ":53"
		}
		out = append(out, u)
	}
	if len(out) == 0 {
		return nil, errors.New("upstream-dns must contain at least one resolver")
	}
	return out, nil
}

// EnsureDataDir creates the data directory layout.
func EnsureDataDir(dataDir string) error {
	for _, d := range []string{
		dataDir,
		filepath.Join(dataDir, "lists"),
		filepath.Join(dataDir, "geoip"),
		filepath.Join(dataDir, "exports"),
	} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			return err
		}
	}
	return nil
}

func configFileFrom(args []string) string {
	if p := os.Getenv("HOMESNITCH_CONFIG"); p != "" {
		return p
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--config" || a == "-config" {
			if i+1 < len(args) {
				return args[i+1]
			}
		}
		if v, ok := strings.CutPrefix(a, "--config="); ok {
			return v
		}
		if v, ok := strings.CutPrefix(a, "-config="); ok {
			return v
		}
	}
	return ""
}

func loadFile(path string, cfg *Config) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	trimmed := strings.TrimSpace(string(b))
	if strings.HasSuffix(strings.ToLower(path), ".json") || strings.HasPrefix(trimmed, "{") {
		if err := json.Unmarshal(b, cfg); err != nil {
			return fmt.Errorf("parse JSON: %w", err)
		}
		return nil
	}
	if err := yaml.Unmarshal(b, cfg); err != nil {
		return fmt.Errorf("parse YAML: %w", err)
	}
	return nil
}

func applyEnv(cfg *Config) error {
	str := func(key string, dst *string) {
		if v, ok := os.LookupEnv(key); ok {
			*dst = v
		}
	}
	boolean := func(key string, dst *bool) error {
		v, ok := os.LookupEnv(key)
		if !ok {
			return nil
		}
		b, err := strconv.ParseBool(strings.TrimSpace(v))
		if err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
		*dst = b
		return nil
	}
	str("HOMESNITCH_IFACE", &cfg.Iface)
	str("HOMESNITCH_DATA_DIR", &cfg.DataDir)
	str("HOMESNITCH_HTTP_ADDR", &cfg.HTTPAddr)
	str("HOMESNITCH_DNS_ADDR", &cfg.DNSAddr)
	str("HOMESNITCH_UPSTREAM_DNS", &cfg.UpstreamDNS)
	str("HOMESNITCH_TELEGRAM_TOKEN", &cfg.TelegramToken)
	str("HOMESNITCH_TELEGRAM_CHAT_ID", &cfg.TelegramChatID)
	if v, ok := os.LookupEnv("HOMESNITCH_LIST_REFRESH_HOURS"); ok {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return fmt.Errorf("HOMESNITCH_LIST_REFRESH_HOURS: %w", err)
		}
		cfg.ListRefreshHours = n
	}
	for key, dst := range map[string]*bool{
		"HOMESNITCH_ENABLE_ARP_INTERCEPT": &cfg.EnableARPIntercept,
		"HOMESNITCH_NO_EBPF":              &cfg.NoEBPF,
		"HOMESNITCH_NO_LIST_FETCH":        &cfg.NoListFetch,
		"HOMESNITCH_CLEANUP_ONLY":         &cfg.CleanupOnly,
	} {
		if err := boolean(key, dst); err != nil {
			return err
		}
	}
	return nil
}
