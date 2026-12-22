package core

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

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
			Host:     net.JoinHostPort(host, strconv.Itoa(int(p.ListenPort))),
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
			Host:     net.JoinHostPort(host, strconv.Itoa(int(p.ListenPort))),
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
			Host:     net.JoinHostPort(host, strconv.Itoa(int(p.ListenPort))),
			Fragment: fmt.Sprintf("%s-ss2022", u.Name),
		}
		out = append(out, ShareLink{Protocol: "shadowsocks", URI: uri.String()})
	}

	if cfg.Protocols.Trojan.Enabled {
		p := cfg.Protocols.Trojan
		uri := &url.URL{
			Scheme:   "trojan",
			User:     url.User(u.UUID),
			Host:     net.JoinHostPort(host, strconv.Itoa(int(p.ListenPort))),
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

// BuildSubURL returns the read-only subscription URL for Sub-Store or clients,
// or an empty string when subscription serving is disabled.
func BuildSubURL(cfg *config.Config, u store.User) string {
	listen := strings.TrimSpace(cfg.Subscription.Listen)
	if listen == "" {
		return ""
	}
	if base := strings.TrimRight(strings.TrimSpace(cfg.Subscription.BaseURL), "/"); base != "" {
		return base + "/sub/" + u.UUID
	}
	_, port, err := net.SplitHostPort(listen)
	if err != nil || port == "" {
		return ""
	}
	host := strings.TrimSpace(cfg.PublicHost)
	if host == "" {
		host = "YOUR_SERVER_IP"
	}
	return "http://" + net.JoinHostPort(host, port) + "/sub/" + u.UUID
}

// BuildSubUserInfo formats the standard Subscription-Userinfo header value.
// Unlimited traffic or permanent expiry omit total/expire so clients don't render 0B or 1970-01-01.
func BuildSubUserInfo(u store.User) string {
	parts := []string{
		"upload=0",
		fmt.Sprintf("download=%d", u.UsedBytes),
	}
	if u.TrafficLimitBytes > 0 {
		parts = append(parts, fmt.Sprintf("total=%d", u.TrafficLimitBytes))
	}
	if u.ExpireAt > 0 {
		parts = append(parts, fmt.Sprintf("expire=%d", u.ExpireAt))
	}
	return strings.Join(parts, "; ")
}
