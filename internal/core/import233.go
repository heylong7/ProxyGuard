package core

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"proxy-guard/internal/config"
	"proxy-guard/internal/store"

	"github.com/google/uuid"
	"gopkg.in/yaml.v3"
)

type ImportReport struct {
	ImportedProtocols []string
	SkippedProtocols  []string
	ImportedUsers     []string
	FromV01           bool
}

type legacySingFile struct {
	Inbounds []legacyInbound `json:"inbounds"`
}

type legacyInbound struct {
	Type       string `json:"type"`
	Tag        string `json:"tag"`
	ListenPort uint16 `json:"listen_port"`
	Method     string `json:"method"`
	Password   string `json:"password"`
	Users      []struct {
		Name     string `json:"name"`
		UUID     string `json:"uuid"`
		Password string `json:"password"`
	} `json:"users"`
	TLS *struct {
		Enabled         bool   `json:"enabled"`
		ServerName      string `json:"server_name"`
		CertificatePath string `json:"certificate_path"`
		KeyPath         string `json:"key_path"`
		Reality         *struct {
			Enabled   bool `json:"enabled"`
			Handshake struct {
				Server     string `json:"server"`
				ServerPort uint16 `json:"server_port"`
			} `json:"handshake"`
			PrivateKey string   `json:"private_key"`
			ShortID    []string `json:"short_id"`
		} `json:"reality"`
	} `json:"tls"`
}

type legacyV01Config struct {
	WANInterface string `yaml:"wan_interface"`
	Timezone     string `yaml:"timezone"`
	Billing      struct {
		Mode     string `yaml:"mode"`
		ResetDay int    `yaml:"reset_day"`
	} `yaml:"billing"`
	Telegram struct {
		BotToken string  `yaml:"bot_token"`
		AdminIDs []int64 `yaml:"admin_ids"`
	} `yaml:"telegram"`
	Backup struct {
		AgeRecipient string `yaml:"age_recipient"`
	} `yaml:"backup"`
	LLM struct {
		BaseURL string `yaml:"base_url"`
		APIKey  string `yaml:"api_key"`
		Model   string `yaml:"model"`
	} `yaml:"llm"`
	Quotas []struct {
		Scope        string `yaml:"scope"`
		Target       string `yaml:"target"`
		MonthlyBytes int64  `yaml:"monthly_bytes"`
	} `yaml:"quotas"`
	Users []struct {
		Name     string `yaml:"name"`
		ExpireAt string `yaml:"expire_at"`
	} `yaml:"users"`
}

// ImportLegacy imports 233boy /etc/sing-box/conf/*.json and optional ProxyGuard v0.1 config.yaml.
func ImportLegacy(cfg *config.Config, st *store.Store, singConfDir, oldPGConfigPath string) (*ImportReport, error) {
	rep := &ImportReport{}
	userCreds := make(map[string]*store.User)

	if singConfDir != "" {
		entries, err := filepath.Glob(filepath.Join(singConfDir, "*.json"))
		if err == nil {
			for _, f := range entries {
				if filepath.Base(f) == "00-pg-guard.json" {
					continue
				}
				raw, err := os.ReadFile(f)
				if err != nil {
					continue
				}
				var parsed legacySingFile
				if err := json.Unmarshal(raw, &parsed); err != nil {
					continue
				}
				for _, inb := range parsed.Inbounds {
					switch strings.ToLower(inb.Type) {
					case "vless":
						cfg.Protocols.VLESS.Enabled = true
						cfg.Protocols.VLESS.ListenPort = inb.ListenPort
						if inb.TLS != nil && inb.TLS.Reality != nil && inb.TLS.Reality.Enabled {
							cfg.Protocols.VLESS.RealityPrivateKey = inb.TLS.Reality.PrivateKey
							cfg.Protocols.VLESS.RealityPublicKey = deriveRealityPubKey(inb.TLS.Reality.PrivateKey)
							if len(inb.TLS.Reality.ShortID) > 0 {
								cfg.Protocols.VLESS.RealityShortID = inb.TLS.Reality.ShortID[0]
							}
							if inb.TLS.Reality.Handshake.Server != "" {
								cfg.Protocols.VLESS.RealityServer = inb.TLS.Reality.Handshake.Server
							}
							if inb.TLS.Reality.Handshake.ServerPort > 0 {
								cfg.Protocols.VLESS.RealityServerPort = inb.TLS.Reality.Handshake.ServerPort
							}
						}
						rep.ImportedProtocols = appendUnique(rep.ImportedProtocols, "vless")
						for i, u := range inb.Users {
							name := normalizeUserName(u.Name, i)
							rec := ensureImportUser(userCreds, name, cfg.Protocols.Shadowsocks.Method)
							if u.UUID != "" {
								rec.UUID = u.UUID
							}
						}
					case "hysteria2":
						cfg.Protocols.Hysteria2.Enabled = true
						cfg.Protocols.Hysteria2.ListenPort = inb.ListenPort
						if inb.TLS != nil {
							cfg.Protocols.Hysteria2.SNI = inb.TLS.ServerName
							cfg.Protocols.Hysteria2.CertPath = inb.TLS.CertificatePath
							cfg.Protocols.Hysteria2.KeyPath = inb.TLS.KeyPath
						}
						rep.ImportedProtocols = appendUnique(rep.ImportedProtocols, "hysteria2")
						for i, u := range inb.Users {
							name := normalizeUserName(u.Name, i)
							rec := ensureImportUser(userCreds, name, cfg.Protocols.Shadowsocks.Method)
							if u.Password != "" && rec.UUID == "" {
								rec.UUID = u.Password
							}
						}
					case "shadowsocks":
						if !strings.HasPrefix(inb.Method, "2022-") {
							rep.SkippedProtocols = appendUnique(rep.SkippedProtocols, fmt.Sprintf("%s(%s)", inb.Type, inb.Method))
							continue
						}
						cfg.Protocols.Shadowsocks.Enabled = true
						cfg.Protocols.Shadowsocks.ListenPort = inb.ListenPort
						cfg.Protocols.Shadowsocks.Method = inb.Method
						cfg.Protocols.Shadowsocks.Password = inb.Password
						rep.ImportedProtocols = appendUnique(rep.ImportedProtocols, "shadowsocks")
						for i, u := range inb.Users {
							name := normalizeUserName(u.Name, i)
							rec := ensureImportUser(userCreds, name, inb.Method)
							if u.Password != "" {
								rec.SSKey = u.Password
							}
						}
					case "trojan":
						cfg.Protocols.Trojan.Enabled = true
						cfg.Protocols.Trojan.ListenPort = inb.ListenPort
						if inb.TLS != nil {
							cfg.Protocols.Trojan.SNI = inb.TLS.ServerName
							cfg.Protocols.Trojan.CertPath = inb.TLS.CertificatePath
							cfg.Protocols.Trojan.KeyPath = inb.TLS.KeyPath
						}
						rep.ImportedProtocols = appendUnique(rep.ImportedProtocols, "trojan")
						for i, u := range inb.Users {
							name := normalizeUserName(u.Name, i)
							rec := ensureImportUser(userCreds, name, cfg.Protocols.Shadowsocks.Method)
							if u.Password != "" && rec.UUID == "" {
								rec.UUID = u.Password
							}
						}
					default:
						if inb.Type != "" {
							rep.SkippedProtocols = appendUnique(rep.SkippedProtocols, inb.Type)
						}
					}
				}
			}
		}
	}

	if oldPGConfigPath != "" {
		if raw, err := os.ReadFile(oldPGConfigPath); err == nil {
			var old legacyV01Config
			if err := yaml.Unmarshal(raw, &old); err == nil {
				rep.FromV01 = true
				if old.WANInterface != "" {
					cfg.WANInterface = old.WANInterface
				}
				if old.Timezone != "" {
					cfg.Timezone = old.Timezone
				}
				if old.Billing.Mode != "" {
					m := old.Billing.Mode
					if m == "max(in,out)" {
						m = "max"
					}
					cfg.Billing.Mode = m
				}
				if old.Billing.ResetDay >= 1 && old.Billing.ResetDay <= 31 {
					cfg.Billing.ResetDay = old.Billing.ResetDay
				}
				if old.Telegram.BotToken != "" && !strings.Contains(old.Telegram.BotToken, "REPLACE_") {
					cfg.Telegram.BotToken = old.Telegram.BotToken
					cfg.Telegram.AdminIDs = old.Telegram.AdminIDs
				}
				if old.Backup.AgeRecipient != "" && !strings.Contains(old.Backup.AgeRecipient, "replacewith") {
					cfg.Backup.AgeRecipient = old.Backup.AgeRecipient
				}
				if old.LLM.BaseURL != "" && old.LLM.APIKey != "" {
					cfg.LLM.BaseURL = old.LLM.BaseURL
					cfg.LLM.APIKey = old.LLM.APIKey
					cfg.LLM.Model = old.LLM.Model
				}

				loc, err := time.LoadLocation(cfg.Timezone)
				if err != nil {
					loc = time.Local
				}
				for _, u := range old.Users {
					if u.Name == "" {
						continue
					}
					rec := ensureImportUser(userCreds, u.Name, cfg.Protocols.Shadowsocks.Method)
					if u.ExpireAt != "" {
						if t, err := time.ParseInLocation("2006-01-02", u.ExpireAt, loc); err == nil {
							rec.ExpireAt = t.Unix()
						}
					}
				}
				for _, q := range old.Quotas {
					if q.Scope == "total" && q.MonthlyBytes > 0 {
						cfg.Billing.MonthlyLimitGB = float64(q.MonthlyBytes) / (1024 * 1024 * 1024)
					} else if q.Scope == "user" && q.Target != "" && q.MonthlyBytes > 0 {
						rec := ensureImportUser(userCreds, q.Target, cfg.Protocols.Shadowsocks.Method)
						rec.TrafficLimitBytes = q.MonthlyBytes
					}
				}
			}
		}
	}

	if st != nil {
		for _, rec := range userCreds {
			if rec.UUID == "" {
				rec.UUID = uuid.NewString()
			}
			if rec.SSKey == "" {
				rec.SSKey, _ = config.GenerateSS2022Key(cfg.Protocols.Shadowsocks.Method)
			}
			if existing, err := st.GetUser(rec.Name); err == nil && existing != nil {
				continue
			}
			if err := st.CreateUser(rec); err == nil {
				rep.ImportedUsers = append(rep.ImportedUsers, rec.Name)
			}
		}
	}

	return rep, nil
}

func ensureImportUser(m map[string]*store.User, name, ssMethod string) *store.User {
	if u, ok := m[name]; ok {
		return u
	}
	u := &store.User{
		Name:    name,
		Enabled: true,
	}
	m[name] = u
	return u
}

func normalizeUserName(name string, idx int) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return fmt.Sprintf("u%d", idx+1)
	}
	return name
}

func deriveRealityPubKey(priv string) string {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(priv))
	if err != nil {
		return ""
	}
	k, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(k.PublicKey().Bytes())
}

func appendUnique(list []string, val string) []string {
	for _, s := range list {
		if s == val {
			return list
		}
	}
	return append(list, val)
}
