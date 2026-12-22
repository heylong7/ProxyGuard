package config

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	DefaultConfigPath = "/etc/proxy-guard/config.yaml"
	DefaultDataDir    = "/var/lib/proxy-guard"
	DefaultSocketPath = "/run/proxy-guard.sock"
	DefaultBackupDir  = "/var/backups/proxy-guard"
)

type Config struct {
	DataDir          string          `yaml:"data_dir"`
	SocketPath       string          `yaml:"socket_path"`
	PublicHost       string          `yaml:"public_host"`
	WANInterface     string          `yaml:"wan_interface,omitempty"`
	Timezone         string          `yaml:"timezone"`
	DefaultSpeedMbps int             `yaml:"default_speed_mbps"`
	Billing          BillingConfig   `yaml:"billing"`
	Protocols        ProtocolsConfig `yaml:"protocols"`
	BlockedDomains   []string        `yaml:"blocked_domains,omitempty"`
	RuleSets         []RuleSetConfig `yaml:"rule_sets,omitempty"`
	Alerts           AlertConfig     `yaml:"alerts"`
	Telegram         TelegramConfig     `yaml:"telegram,omitempty"`
	LLM              LLMConfig          `yaml:"llm,omitempty"`
	Subscription     SubscriptionConfig `yaml:"subscription,omitempty"`
	Backup           BackupConfig       `yaml:"backup,omitempty"`
}

type BillingConfig struct {
	Mode           string  `yaml:"mode"`                 // in_plus_out | out_only | max
	ResetDay       int     `yaml:"reset_day"`            // 1-31
	MonthlyLimitGB float64 `yaml:"monthly_limit_gb"`     // 0 = 不限制
	StopAt95       *bool   `yaml:"stop_at_95,omitempty"` // 默认 true；false 时达 95% 仅提醒不停代理
}

func (b BillingConfig) ShouldStopAt95() bool {
	if b.StopAt95 == nil {
		return true
	}
	return *b.StopAt95
}

type ProtocolsConfig struct {
	VLESS       VLESSConfig       `yaml:"vless"`
	Hysteria2   Hysteria2Config   `yaml:"hysteria2"`
	Shadowsocks ShadowsocksConfig `yaml:"shadowsocks"`
	Trojan      TrojanConfig      `yaml:"trojan"`
}

type VLESSConfig struct {
	Enabled           bool   `yaml:"enabled"`
	ListenPort        uint16 `yaml:"listen_port"`
	RealityPrivateKey string `yaml:"reality_private_key,omitempty"`
	RealityPublicKey  string `yaml:"reality_public_key,omitempty"`
	RealityShortID    string `yaml:"reality_short_id,omitempty"`
	RealityServer     string `yaml:"reality_server,omitempty"`
	RealityServerPort uint16 `yaml:"reality_server_port,omitempty"`
}

type Hysteria2Config struct {
	Enabled    bool   `yaml:"enabled"`
	ListenPort uint16 `yaml:"listen_port"`
	CertPath   string `yaml:"cert_path,omitempty"`
	KeyPath    string `yaml:"key_path,omitempty"`
	SNI        string `yaml:"sni,omitempty"`
	Insecure   bool   `yaml:"insecure,omitempty"`
}

type ShadowsocksConfig struct {
	Enabled    bool   `yaml:"enabled"`
	ListenPort uint16 `yaml:"listen_port"`
	Method     string `yaml:"method,omitempty"`
	Password   string `yaml:"password,omitempty"`
}

type TrojanConfig struct {
	Enabled    bool   `yaml:"enabled"`
	ListenPort uint16 `yaml:"listen_port"`
	CertPath   string `yaml:"cert_path,omitempty"`
	KeyPath    string `yaml:"key_path,omitempty"`
	SNI        string `yaml:"sni,omitempty"`
}

type RuleSetConfig struct {
	Tag string `yaml:"tag"`
	URL string `yaml:"url"`
}

type AlertConfig struct {
	DomainWhitelist      []string `yaml:"domain_whitelist,omitempty"`
	CooldownMinutes      int      `yaml:"cooldown_minutes"`
	MaxSourceIPs10m      int      `yaml:"max_source_ips_10m"`
	EnforceMaxIPs        bool     `yaml:"enforce_max_ips"`
	MinHighConns         int      `yaml:"min_high_conns"`
	ConnMedianMultiplier int      `yaml:"conn_median_multiplier"`
	SameDomain5m         int      `yaml:"same_domain_5m"`
	PortScan5m           int      `yaml:"port_scan_5m"`
	SustainedBWMinutes   int      `yaml:"sustained_bw_minutes"`
	SustainedBWMbps      int      `yaml:"sustained_bw_mbps"`
	Auto24hActiveHours   int      `yaml:"auto_24h_active_hours"`
	Auto24hMinConns      int      `yaml:"auto_24h_min_conns"`
}

type TelegramConfig struct {
	BotToken string  `yaml:"bot_token,omitempty"`
	AdminIDs []int64 `yaml:"admin_ids,omitempty"`
}

const (
	LLMAPIChatCompletions = "chat_completions"
	LLMAPIResponses       = "responses"
)

type LLMConfig struct {
	BaseURL string `yaml:"base_url,omitempty" json:"base_url,omitempty"`
	APIKey  string `yaml:"api_key,omitempty" json:"api_key,omitempty"`
	Model   string `yaml:"model,omitempty" json:"model,omitempty"`
	APIType string `yaml:"api_type,omitempty" json:"api_type,omitempty"` // chat_completions | responses
}

func NormalizeLLMAPIType(s string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", LLMAPIChatCompletions:
		return LLMAPIChatCompletions, nil
	case LLMAPIResponses:
		return LLMAPIResponses, nil
	default:
		return "", fmt.Errorf("不支持的 llm.api_type: %q（仅支持 %s 或 %s）", s, LLMAPIChatCompletions, LLMAPIResponses)
	}
}

type SubscriptionConfig struct {
	Listen  string `yaml:"listen,omitempty"`
	BaseURL string `yaml:"base_url,omitempty"`
}

type BackupConfig struct {
	AgeRecipient string `yaml:"age_recipient,omitempty"`
	Dir          string `yaml:"dir,omitempty"`
}

func Default() *Config {
	return &Config{
		DataDir:    DefaultDataDir,
		SocketPath: DefaultSocketPath,
		Timezone:   "Asia/Shanghai",
		Billing: BillingConfig{
			Mode:     "in_plus_out",
			ResetDay: 1,
		},
		Protocols: ProtocolsConfig{
			VLESS: VLESSConfig{
				ListenPort:        443,
				RealityServer:     "www.microsoft.com",
				RealityServerPort: 443,
			},
			Hysteria2: Hysteria2Config{
				ListenPort: 8443,
			},
			Shadowsocks: ShadowsocksConfig{
				ListenPort: 25541,
				Method:     "2022-blake3-aes-128-gcm",
			},
			Trojan: TrojanConfig{
				ListenPort: 2053,
			},
		},
		Alerts: AlertConfig{
			DomainWhitelist:      []string{"cloudflare.com", "googlevideo.com", "akamaihd.net"},
			CooldownMinutes:      15,
			MaxSourceIPs10m:      4,
			MinHighConns:         300,
			ConnMedianMultiplier: 10,
			SameDomain5m:         150,
			PortScan5m:           200,
			SustainedBWMinutes:   30,
			SustainedBWMbps:      30,
			Auto24hActiveHours:   22,
			Auto24hMinConns:      500,
		},
		Backup: BackupConfig{
			Dir: DefaultBackupDir,
		},
	}
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg := Default()
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if apiType, err := NormalizeLLMAPIType(cfg.LLM.APIType); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	} else if cfg.LLM.APIType != "" {
		cfg.LLM.APIType = apiType
	}
	cfg.ApplyDefaults()
	return cfg, nil
}

func Save(path string, cfg *Config) error {
	cfg.ApplyDefaults()
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

func (c *Config) ApplyDefaults() {
	def := Default()
	if c.DataDir == "" {
		c.DataDir = def.DataDir
	}
	if c.SocketPath == "" {
		c.SocketPath = def.SocketPath
	}
	if c.Timezone == "" {
		c.Timezone = def.Timezone
	}
	if c.Billing.Mode == "" {
		c.Billing.Mode = def.Billing.Mode
	}
	if c.Billing.ResetDay < 1 || c.Billing.ResetDay > 31 {
		c.Billing.ResetDay = def.Billing.ResetDay
	}
	if c.Protocols.VLESS.RealityServer == "" {
		c.Protocols.VLESS.RealityServer = def.Protocols.VLESS.RealityServer
	}
	if c.Protocols.VLESS.RealityServerPort == 0 {
		c.Protocols.VLESS.RealityServerPort = def.Protocols.VLESS.RealityServerPort
	}
	if c.Protocols.Shadowsocks.Method == "" {
		c.Protocols.Shadowsocks.Method = def.Protocols.Shadowsocks.Method
	}
	if len(c.Alerts.DomainWhitelist) == 0 {
		c.Alerts.DomainWhitelist = def.Alerts.DomainWhitelist
	}
	if c.Alerts.CooldownMinutes <= 0 {
		c.Alerts.CooldownMinutes = def.Alerts.CooldownMinutes
	}
	if c.Alerts.MaxSourceIPs10m <= 0 {
		c.Alerts.MaxSourceIPs10m = def.Alerts.MaxSourceIPs10m
	}
	if c.Alerts.MinHighConns <= 0 {
		c.Alerts.MinHighConns = def.Alerts.MinHighConns
	}
	if c.Alerts.ConnMedianMultiplier <= 0 {
		c.Alerts.ConnMedianMultiplier = def.Alerts.ConnMedianMultiplier
	}
	if c.Alerts.SameDomain5m <= 0 {
		c.Alerts.SameDomain5m = def.Alerts.SameDomain5m
	}
	if c.Alerts.PortScan5m <= 0 {
		c.Alerts.PortScan5m = def.Alerts.PortScan5m
	}
	if c.Alerts.SustainedBWMinutes <= 0 {
		c.Alerts.SustainedBWMinutes = def.Alerts.SustainedBWMinutes
	}
	if c.Alerts.SustainedBWMbps <= 0 {
		c.Alerts.SustainedBWMbps = def.Alerts.SustainedBWMbps
	}
	if c.Alerts.Auto24hActiveHours <= 0 {
		c.Alerts.Auto24hActiveHours = def.Alerts.Auto24hActiveHours
	}
	if c.Alerts.Auto24hMinConns <= 0 {
		c.Alerts.Auto24hMinConns = def.Alerts.Auto24hMinConns
	}
	if c.Backup.Dir == "" {
		c.Backup.Dir = def.Backup.Dir
	}
}

func (c *Config) DBPath() string {
	return filepath.Join(c.DataDir, "pg.db")
}

// GenerateRealityKeys generates X25519 keypair + 8-byte hex shortID matching sing-box Reality format.
func GenerateRealityKeys() (privKey, pubKey, shortID string, err error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", "", err
	}
	sid := make([]byte, 4)
	if _, err := rand.Read(sid); err != nil {
		return "", "", "", err
	}
	return base64.RawURLEncoding.EncodeToString(key.Bytes()),
		base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()),
		hex.EncodeToString(sid),
		nil
}

func SS2022KeyLen(method string) int {
	if strings.Contains(method, "256") || strings.Contains(method, "chacha20") {
		return 32
	}
	return 16
}

func GenerateSS2022Key(method string) (string, error) {
	buf := make([]byte, SS2022KeyLen(method))
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(buf), nil
}

func ParseBytes(s string) (int64, error) {
	s = strings.TrimSpace(strings.ToUpper(s))
	if s == "" || s == "0" || s == "UNLIMITED" || s == "NONE" {
		return 0, nil
	}
	s = strings.TrimSuffix(s, "B")
	s = strings.TrimSuffix(s, "I")
	var mul float64 = 1
	switch {
	case strings.HasSuffix(s, "T"):
		mul = 1024 * 1024 * 1024 * 1024
		s = strings.TrimSuffix(s, "T")
	case strings.HasSuffix(s, "G"):
		mul = 1024 * 1024 * 1024
		s = strings.TrimSuffix(s, "G")
	case strings.HasSuffix(s, "M"):
		mul = 1024 * 1024
		s = strings.TrimSuffix(s, "M")
	case strings.HasSuffix(s, "K"):
		mul = 1024
		s = strings.TrimSuffix(s, "K")
	}
	v, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil || v < 0 {
		return 0, fmt.Errorf("invalid traffic size: %q", s)
	}
	return int64(v * mul), nil
}

func FormatBytes(n int64) string {
	const (
		kb = 1024.0
		mb = kb * 1024
		gb = mb * 1024
		tb = gb * 1024
	)
	f := float64(n)
	switch {
	case f >= tb:
		return fmt.Sprintf("%.2f TB", f/tb)
	case f >= gb:
		return fmt.Sprintf("%.2f GB", f/gb)
	case f >= mb:
		return fmt.Sprintf("%.1f MB", f/mb)
	case f >= kb:
		return fmt.Sprintf("%.1f KB", f/kb)
	default:
		return fmt.Sprintf("%d B", n)
	}
}
