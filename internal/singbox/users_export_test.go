package singbox_test

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"proxy-guard/internal/config"
	"proxy-guard/internal/singbox"
)

func TestDeriveRealityPublicKeyMatchesRFC7748Vector(t *testing.T) {
	// RFC 7748 Section 6.1 Alice private -> public X25519 test vector
	privHex := "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
	wantPubHex := "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"

	privBytes, err := hex.DecodeString(privHex)
	if err != nil {
		t.Fatalf("decode hex: %v", err)
	}
	wantPubBytes, _ := hex.DecodeString(wantPubHex)
	wantPubB64 := base64.RawURLEncoding.EncodeToString(wantPubBytes)

	// Test both RawURLEncoding (sing-box default) and padded StdEncoding
	for _, encoded := range []string{
		base64.RawURLEncoding.EncodeToString(privBytes),
		base64.StdEncoding.EncodeToString(privBytes),
	} {
		got, err := singbox.DeriveRealityPublicKey(encoded)
		if err != nil {
			t.Fatalf("DeriveRealityPublicKey(%q) failed: %v", encoded, err)
		}
		if got != wantPubB64 {
			t.Fatalf("expected public key %q, got %q", wantPubB64, got)
		}
	}
}

func TestAdoptExistingUsersPreservesAllSamePortUUIDsAndAddRemoveRollback(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	logFile := filepath.Join(root, "logs", "access.log")
	mainCfg := filepath.Join(root, "config.json")
	confDir := filepath.Join(root, "conf")
	guardOut := filepath.Join(confDir, "00-pg-guard.json")
	if err := os.MkdirAll(confDir, 0o700); err != nil {
		t.Fatalf("mkdir conf: %v", err)
	}
	if err := os.WriteFile(mainCfg, []byte(`{"log":{"level":"warn"}}`), 0o600); err != nil {
		t.Fatalf("write mainCfg: %v", err)
	}

	privBytes, _ := hex.DecodeString("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	privB64 := base64.RawURLEncoding.EncodeToString(privBytes)

	// Single shared port 443 inbound with 3 existing UUIDs (1 already named, 2 unnamed)
	// plus a second single-user exclusive inbound on 9443 left unmanaged.
	vlessPath := filepath.Join(confDir, "10-vless-reality.json")
	vlessInitial := fmt.Sprintf(`{
  "inbounds": [
    {
      "type": "vless",
      "tag": "vless-443",
      "listen": "::",
      "listen_port": 443,
      "users": [
        {"uuid": "11111111-1111-1111-1111-111111111111", "flow": "xtls-rprx-vision"},
        {"name": "alice", "uuid": "22222222-2222-2222-2222-222222222222", "flow": "xtls-rprx-vision"},
        {"uuid": "33333333-3333-3333-3333-333333333333", "flow": "xtls-rprx-vision"}
      ],
      "tls": {
        "enabled": true,
        "server_name": "www.microsoft.com",
        "reality": {
          "enabled": true,
          "private_key": %q,
          "short_id": ["0123abcd"]
        }
      }
    }
  ]
}`, privB64)
	if err := os.WriteFile(vlessPath, []byte(vlessInitial), 0o600); err != nil {
		t.Fatalf("write vlessPath: %v", err)
	}

	exclPath := filepath.Join(confDir, "20-hy2-exclusive.json")
	exclInitial := `{
  "inbounds": [
    {
      "type": "hysteria2",
      "tag": "hy2-exclusive",
      "listen_port": 9443,
      "users": [{"password": "relay-b-password"}]
    }
  ]
}`
	if err := os.WriteFile(exclPath, []byte(exclInitial), 0o600); err != nil {
		t.Fatalf("write exclPath: %v", err)
	}

	// 1. Adopt existing users: rename user#0 -> "owner", auto-name user#2 -> "u1", leave hy2-exclusive unmanaged
	adopted, err := singbox.AdoptExistingUsers(mainCfg, confDir, guardOut, singbox.AdoptionPlan{
		Renames: []singbox.UserRename{
			{InboundTag: "vless-443", UserIndex: 0, NewName: "owner"},
		},
		UnmanagedInbounds: []string{"hy2-exclusive"},
		AutoNameRemaining: true,
	})
	if err != nil {
		t.Fatalf("AdoptExistingUsers failed: %v", err)
	}
	if len(adopted.Users) != 3 || adopted.Users[0].Name != "owner" || adopted.Users[1].Name != "alice" || adopted.Users[2].Name != "u1" {
		t.Fatalf("unexpected adopted users: %+v", adopted.Users)
	}

	// Verify ALL 3 existing UUIDs were preserved byte-for-byte without change!
	_, entries, err := singbox.InspectInboundUsers(mainCfg, confDir, guardOut)
	if err != nil {
		t.Fatalf("InspectInboundUsers failed: %v", err)
	}
	if entries[0].UUID != "11111111-1111-1111-1111-111111111111" ||
		entries[1].UUID != "22222222-2222-2222-2222-222222222222" ||
		entries[2].UUID != "33333333-3333-3333-3333-333333333333" {
		t.Fatalf("existing UUIDs must never be altered during adoption: %+v", entries)
	}

	// Build & save initial config.yaml and apply guard
	cfg := &config.Config{
		DataDir:      dataDir,
		WANInterface: "eth0",
		SSHPort:      8086,
		ProxyPorts: []config.ProxyPort{
			{Port: 443, Proto: config.ProtoTCP},
			{Port: 9443, Proto: config.ProtoUDP},
		},
		Timezone: "Asia/Shanghai",
		Billing:  config.BillingConfig{Mode: config.BillingModeInPlusOut, ResetDay: 1},
		SingBox: config.SingBoxConfig{
			Binary:            "sing-box",
			MainConfig:        mainCfg,
			ConfDir:           confDir,
			GuardConfigOutput: guardOut,
			VersionPin:        "1.12.0",
			LogSource:         config.LogSourceFile,
			LogFile:           logFile,
			UnmanagedInbounds: adopted.UnmanagedInbounds,
		},
		Users: adopted.Users,
	}
	runner := simulateSingBoxCommands(false)
	rep, err := singbox.PatchAndApplyGuard(context.Background(), cfg, runner)
	if err != nil {
		t.Fatalf("initial PatchAndApplyGuard failed: %v", err)
	}
	cfg.ClashAPI.Secret = rep.ClashSecret
	cfgPath := filepath.Join(root, "config.yaml")
	if err := config.SaveFile(cfgPath, cfg); err != nil {
		t.Fatalf("SaveFile failed: %v", err)
	}

	// 2. Batch AddUsers (bob + charlie) onto the shared port 443 inbound
	addRes, err := singbox.AddUsers(context.Background(), singbox.AddUsersRequest{
		ConfigPath: cfgPath,
		UserNames:  []string{"bob", "charlie"},
	}, runner)
	if err != nil {
		t.Fatalf("AddUsers batch failed: %v", err)
	}
	if len(addRes.AddedUsers) != 2 || len(addRes.TargetInbounds) != 1 || addRes.TargetInbounds[0] != "vless-443" {
		t.Fatalf("unexpected AddUsers result: %+v", addRes)
	}

	// 3. Verify rollback when sing-box check fails during AddUsers
	beforeCfgRaw, _ := os.ReadFile(cfgPath)
	beforeInbRaw, _ := os.ReadFile(vlessPath)
	if _, err := singbox.AddUsers(context.Background(), singbox.AddUsersRequest{
		ConfigPath: cfgPath,
		UserNames:  []string{"rollback_user"},
	}, simulateSingBoxCommands(true)); err == nil {
		t.Fatalf("expected AddUsers to fail when sing-box check fails")
	}
	afterCfgRaw, _ := os.ReadFile(cfgPath)
	afterInbRaw, _ := os.ReadFile(vlessPath)
	if string(beforeCfgRaw) != string(afterCfgRaw) || string(beforeInbRaw) != string(afterInbRaw) {
		t.Fatalf("expected byte-for-byte rollback of config.yaml and inbound JSON on check failure")
	}

	// 4. RemoveUsers ("u1", "charlie") and confirm zero drift afterwards
	if _, err := singbox.RemoveUsers(context.Background(), cfgPath, []string{"u1", "charlie"}, runner); err != nil {
		t.Fatalf("RemoveUsers failed: %v", err)
	}
	reloadedCfg, err := config.LoadFile(cfgPath)
	if err != nil {
		t.Fatalf("reload config after RemoveUsers: %v", err)
	}
	if len(reloadedCfg.Users) != 3 { // owner, alice, bob
		t.Fatalf("expected 3 users [owner, alice, bob], got: %+v", reloadedCfg.Users)
	}
	drifts, err := singbox.SyncInboundDrift(reloadedCfg)
	if err != nil || len(drifts) != 0 {
		t.Fatalf("expected 0 drift findings after AddUsers/RemoveUsers, err=%v drifts=%+v", err, drifts)
	}
}

func TestExportUserSharesAcrossAllSupportedProtocols(t *testing.T) {
	root := t.TempDir()
	mainCfg := filepath.Join(root, "config.json")
	confDir := filepath.Join(root, "conf")
	guardOut := filepath.Join(confDir, "00-pg-guard.json")
	_ = os.MkdirAll(confDir, 0o700)
	_ = os.WriteFile(mainCfg, []byte(`{"log":{"level":"info"}}`), 0o600)

	privBytes, _ := hex.DecodeString("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	privB64 := base64.RawURLEncoding.EncodeToString(privBytes)
	wantPubBytes, _ := hex.DecodeString("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
	wantPubB64 := base64.RawURLEncoding.EncodeToString(wantPubBytes)

	serverSSKey := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	userSSKey := base64.StdEncoding.EncodeToString([]byte("fedcba9876543210"))

	multiProtoJSON := fmt.Sprintf(`{
  "inbounds": [
    {
      "type": "vless",
      "tag": "vless-443",
      "listen_port": 443,
      "users": [{"name": "alice", "uuid": "11111111-1111-1111-1111-111111111111", "flow": "xtls-rprx-vision"}],
      "tls": {
        "enabled": true,
        "server_name": "www.microsoft.com",
        "reality": {"enabled": true, "private_key": %q, "short_id": ["abcd1234"]}
      }
    },
    {
      "type": "hysteria2",
      "tag": "hy2-8443",
      "listen_port": 8443,
      "users": [{"name": "alice", "password": "hy2-secret-pwd"}],
      "obfs": {"type": "salamander", "password": "obfs-key"},
      "tls": {"enabled": true, "server_name": "hy2.example.com", "alpn": ["h3"]}
    },
    {
      "type": "trojan",
      "tag": "trojan-444",
      "listen_port": 444,
      "users": [{"name": "alice", "password": "trojan-pwd"}],
      "tls": {"enabled": true, "server_name": "trojan.example.com"},
      "transport": {"type": "ws", "path": "/ws", "headers": {"Host": "cdn.example.com"}}
    },
    {
      "type": "tuic",
      "tag": "tuic-8444",
      "listen_port": 8444,
      "congestion_control": "bbr",
      "users": [{"name": "alice", "uuid": "22222222-2222-2222-2222-222222222222", "password": "tuic-pwd"}],
      "tls": {"enabled": true, "server_name": "tuic.example.com", "alpn": ["h3"]}
    },
    {
      "type": "shadowsocks",
      "tag": "ss2022-9000",
      "listen_port": 9000,
      "method": "2022-blake3-aes-128-gcm",
      "password": %q,
      "users": [{"name": "alice", "password": %q}]
    }
  ]
}`, privB64, serverSSKey, userSSKey)
	if err := os.WriteFile(filepath.Join(confDir, "10-all.json"), []byte(multiProtoJSON), 0o600); err != nil {
		t.Fatalf("write multiProtoJSON: %v", err)
	}

	exports, err := singbox.ExportUserShares(context.Background(), singbox.ExportOptions{
		MainConfig:   mainCfg,
		ConfDir:      confDir,
		GuardOutput:  guardOut,
		UserFilter:   "alice",
		HostOverride: "198.51.100.25",
	})
	if err != nil {
		t.Fatalf("ExportUserShares failed: %v", err)
	}
	if len(exports) != 5 {
		t.Fatalf("expected 5 protocol exports for alice, got %d", len(exports))
	}

	// Verify VLESS Reality derived public key in URI & Outbound JSON
	vlessExp := exports[0]
	parsedURI, err := url.Parse(vlessExp.ShareURI)
	if err != nil {
		t.Fatalf("parse vless URI: %v", err)
	}
	if parsedURI.Scheme != "vless" || parsedURI.Host != "198.51.100.25:443" {
		t.Fatalf("unexpected vless URI host/scheme: %s", vlessExp.ShareURI)
	}
	if gotPBK := parsedURI.Query().Get("pbk"); gotPBK != wantPubB64 {
		t.Fatalf("expected derived Reality pbk %q, got %q", wantPubB64, gotPBK)
	}
	if parsedURI.Query().Get("flow") != "xtls-rprx-vision" || parsedURI.Query().Get("sid") != "abcd1234" {
		t.Fatalf("unexpected vless query params: %s", vlessExp.ShareURI)
	}
	var vlessOB map[string]any
	if err := json.Unmarshal([]byte(vlessExp.OutboundJSON), &vlessOB); err != nil {
		t.Fatalf("unmarshal vless outbound JSON: %v", err)
	}
	if vlessOB["type"] != "vless" || !strings.Contains(vlessExp.OutboundJSON, wantPubB64) {
		t.Fatalf("unexpected vless outbound JSON:\n%s", vlessExp.OutboundJSON)
	}

	// Verify Shadowsocks 2022 concatenates <server_psk>:<user_usk>
	ssExp := exports[4]
	wantCombinedSS := serverSSKey + ":" + userSSKey
	if !strings.Contains(ssExp.OutboundJSON, wantCombinedSS) {
		t.Fatalf("expected SIP022 combined server:user password in outbound JSON:\n%s", ssExp.OutboundJSON)
	}

	// Verify VMess over gRPC preserves service_name in vmess:// share JSON
	vmessPath := filepath.Join(confDir, "20-vmess-grpc.json")
	vmessGRPC := `{
  "inbounds": [{
    "type": "vmess",
    "tag": "vmess-grpc-445",
    "listen_port": 445,
    "users": [{"name": "alice", "uuid": "33333333-3333-3333-3333-333333333333"}],
    "tls": {"enabled": true, "server_name": "vmess.example.com"},
    "transport": {"type": "grpc", "service_name": "grpc-tunnel-svc"}
  }]
}`
	if err := os.WriteFile(vmessPath, []byte(vmessGRPC), 0o600); err != nil {
		t.Fatalf("write vmessGRPC: %v", err)
	}
	exportsWithVMess, err := singbox.ExportUserShares(context.Background(), singbox.ExportOptions{
		MainConfig:   mainCfg,
		ConfDir:      confDir,
		GuardOutput:  guardOut,
		UserFilter:   "alice",
		HostOverride: "198.51.100.25",
	})
	if err != nil || len(exportsWithVMess) != 6 {
		t.Fatalf("ExportUserShares with vmess-grpc failed: err=%v len=%d", err, len(exportsWithVMess))
	}
	vmessExp := exportsWithVMess[5]
	b64Payload := strings.TrimPrefix(vmessExp.ShareURI, "vmess://")
	decodedVMess, err := base64.StdEncoding.DecodeString(b64Payload)
	if err != nil {
		t.Fatalf("decode vmess base64: %v", err)
	}
	var v2Map map[string]any
	if err := json.Unmarshal(decodedVMess, &v2Map); err != nil {
		t.Fatalf("unmarshal vmess json: %v", err)
	}
	if v2Map["net"] != "grpc" || v2Map["path"] != "grpc-tunnel-svc" || v2Map["type"] != "gun" {
		t.Fatalf("expected vmess gRPC service_name encoded in path/gun, got: %+v", v2Map)
	}
}
