package core

import (
	"encoding/base64"
	"fmt"
	"net/url"

	"proxy-guard/internal/config"
	"proxy-guard/internal/store"
)

type ShareLink struct {
	Protocol string `json:"protocol"`
	URI      string `json:"uri"`
}

func BuildShareLinks(cfg *config.Config, u store.User) []ShareLink {
	host := cfg.PublicHost
	if host == "" {
		host = "YOUR_SERVER_IP"
	}
	var out []ShareLink

	if cfg.Protocols.VLESS.Enabled {
		p := cfg.Protocols.VLESS
		uri := &url.URL{
			Scheme:   "vless",
			User:     url.User(u.UUID),
			Host:     fmt.Sprintf("%s:%d", host, p.ListenPort),
			Fragment: fmt.Sprintf("%s-vless", u.Name),
		}
		q := uri.Query()
		q.Set("encryption", "none")
		q.Set("type", "tcp")
		q.Set("flow", "xtls-rprx-vision")
		if p.RealityPublicKey != "" {
			q.Set("security", "reality")
			q.Set("sni", p.RealityServer)
			q.Set("fp", "chrome")
			q.Set("pbk", p.RealityPublicKey)
			if p.RealityShortID != "" {
				q.Set("sid", p.RealityShortID)
			}
		}
		uri.RawQuery = q.Encode()
		out = append(out, ShareLink{Protocol: "vless", URI: uri.String()})
	}

	if cfg.Protocols.Hysteria2.Enabled {
		p := cfg.Protocols.Hysteria2
		uri := &url.URL{
			Scheme:   "hysteria2",
			User:     url.User(u.UUID),
			Host:     fmt.Sprintf("%s:%d", host, p.ListenPort),
			Fragment: fmt.Sprintf("%s-hy2", u.Name),
		}
		q := uri.Query()
		if p.SNI != "" {
			q.Set("sni", p.SNI)
		}
		if p.Insecure {
			q.Set("insecure", "1")
		}
		uri.RawQuery = q.Encode()
		out = append(out, ShareLink{Protocol: "hysteria2", URI: uri.String()})
	}

	if cfg.Protocols.Shadowsocks.Enabled {
		p := cfg.Protocols.Shadowsocks
		// Shadowsocks-2022 multi-user SIP002 password format: serverPassword:userPassword
		creds := fmt.Sprintf("%s:%s:%s", p.Method, p.Password, u.SSKey)
		encoded := base64.URLEncoding.EncodeToString([]byte(creds))
		uri := &url.URL{
			Scheme:   "ss",
			User:     url.User(encoded),
			Host:     fmt.Sprintf("%s:%d", host, p.ListenPort),
			Fragment: fmt.Sprintf("%s-ss2022", u.Name),
		}
		out = append(out, ShareLink{Protocol: "shadowsocks", URI: uri.String()})
	}

	if cfg.Protocols.Trojan.Enabled {
		p := cfg.Protocols.Trojan
		uri := &url.URL{
			Scheme:   "trojan",
			User:     url.User(u.UUID),
			Host:     fmt.Sprintf("%s:%d", host, p.ListenPort),
			Fragment: fmt.Sprintf("%s-trojan", u.Name),
		}
		q := uri.Query()
		if p.SNI != "" {
			q.Set("sni", p.SNI)
		}
		uri.RawQuery = q.Encode()
		out = append(out, ShareLink{Protocol: "trojan", URI: uri.String()})
	}

	return out
}
