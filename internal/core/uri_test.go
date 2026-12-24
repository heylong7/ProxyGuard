package core

import (
	"net/url"
	"strings"
	"testing"

	"proxy-guard/internal/config"
	"proxy-guard/internal/store"
)

func TestBuildShareLinksSS2022SIP002(t *testing.T) {
	cases := []struct {
		name     string
		host     string
		wantHost string
		userName string
		wantFrag string
	}{
		{
			name:     "ipv4-ascii",
			host:     "72.253.152.37",
			wantHost: "72.253.152.37:25541",
			userName: "alice",
			wantFrag: "alice-ss2022",
		},
		{
			name:     "ipv6-unicode-space",
			host:     "2001:db8::1",
			wantHost: "[2001:db8::1]:25541",
			userName: "测试 用户",
			wantFrag: "测试 用户-ss2022",
		},
	}

	serverKey := "ab+cd/ef=="
	userKey := "xy+z0/12=="
	wantPass := serverKey + ":" + userKey

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Default()
			cfg.PublicHost = tc.host
			cfg.Protocols.VLESS.Enabled = false
			cfg.Protocols.Shadowsocks.Enabled = true
			cfg.Protocols.Shadowsocks.ListenPort = 25541
			cfg.Protocols.Shadowsocks.Method = "2022-blake3-aes-128-gcm"
			cfg.Protocols.Shadowsocks.Password = serverKey

			links := BuildShareLinks(cfg, store.User{Name: tc.userName, SSKey: userKey})
			if len(links) != 1 || links[0].Protocol != "shadowsocks" {
				t.Fatalf("expected 1 shadowsocks link, got %+v", links)
			}
			raw := links[0].URI

			// Assert raw SIP002/SIP022 encoding: plaintext method and percent-encoded Base64 key separators.
			wantPrefix := "ss://2022-blake3-aes-128-gcm:ab%2Bcd%2Fef%3D%3D%3Axy%2Bz0%2F12%3D%3D@" + tc.wantHost + "#"
			if !strings.HasPrefix(raw, wantPrefix) {
				t.Fatalf("unexpected raw SS-2022 URI:\n got: %s\nwant prefix: %s", raw, wantPrefix)
			}

			u, err := url.Parse(raw)
			if err != nil {
				t.Fatalf("url.Parse(%q) failed: %v", raw, err)
			}
			if u.Scheme != "ss" || u.Host != tc.wantHost || u.Fragment != tc.wantFrag {
				t.Fatalf("unexpected parsed fields: scheme=%q host=%q frag=%q", u.Scheme, u.Host, u.Fragment)
			}
			if u.User.Username() != "2022-blake3-aes-128-gcm" {
				t.Fatalf("unexpected method: %q", u.User.Username())
			}
			gotPass, ok := u.User.Password()
			if !ok || gotPass != wantPass {
				t.Fatalf("unexpected password: ok=%v got=%q want=%q", ok, gotPass, wantPass)
			}
		})
	}
}
