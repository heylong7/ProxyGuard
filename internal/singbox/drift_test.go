package singbox_test

import (
	"os"
	"path/filepath"
	"testing"

	"proxy-guard/internal/config"
	"proxy-guard/internal/singbox"
)

func TestSyncInboundDriftSupportsPerInboundBaselinesAndUnmanagedInbounds(t *testing.T) {
	root := t.TempDir()
	mainPath := filepath.Join(root, "config.json")
	confDir := filepath.Join(root, "conf")
	dataDir := filepath.Join(root, "data")
	if err := os.MkdirAll(confDir, 0o700); err != nil {
		t.Fatalf("mkdir conf: %v", err)
	}
	if err := os.WriteFile(mainPath, []byte(`{"log":{"level":"info"}}`), 0o600); err != nil {
		t.Fatalf("write main config: %v", err)
	}

	// Inbound 1: shared multi-user port for Relay A (u1 + u2)
	vlessFile := filepath.Join(confDir, "10-vless-443.json")
	vlessJSON := `{
		"inbounds": [{
			"type": "vless",
			"tag": "vless-443",
			"listen_port": 443,
			"users": [
				{"name": "u1", "uuid": "11111111-1111-1111-1111-111111111111"},
				{"name": "u2", "uuid": "22222222-2222-2222-2222-222222222222"}
			]
		}]
	}`
	if err := os.WriteFile(vlessFile, []byte(vlessJSON), 0o600); err != nil {
		t.Fatalf("write vless inbound: %v", err)
	}

	// Inbound 2: managed secondary inbound assigned only to u1 + u3
	trojanFile := filepath.Join(confDir, "20-trojan-8443.json")
	trojanJSON := `{
		"inbounds": [{
			"type": "trojan",
			"tag": "trojan-8443",
			"listen_port": 8443,
			"users": [
				{"name": "u1", "password": "p1"},
				{"name": "u3", "password": "p3"}
			]
		}]
	}`
	if err := os.WriteFile(trojanFile, []byte(trojanJSON), 0o600); err != nil {
		t.Fatalf("write trojan inbound: %v", err)
	}

	// Inbound 3: exclusive relay single unnamed user inbound (unmanaged)
	hy2File := filepath.Join(confDir, "30-hy2-exclusive.json")
	hy2JSON := `{
		"inbounds": [{
			"type": "hysteria2",
			"tag": "hy2-exclusive",
			"listen_port": 9443,
			"users": [
				{"password": "exclusive-password"}
			]
		}]
	}`
	if err := os.WriteFile(hy2File, []byte(hy2JSON), 0o600); err != nil {
		t.Fatalf("write hy2 inbound: %v", err)
	}

	cfg := &config.Config{
		DataDir: dataDir,
		SSHPort: 8086,
		ProxyPorts: []config.ProxyPort{
			{Port: 443, Proto: config.ProtoTCP},
			{Port: 8443, Proto: config.ProtoTCP},
			{Port: 9443, Proto: config.ProtoUDP},
		},
		Timezone: "Asia/Shanghai",
		Billing:  config.BillingConfig{Mode: config.BillingModeInPlusOut, ResetDay: 1},
		SingBox: config.SingBoxConfig{
			MainConfig:        mainPath,
			ConfDir:           confDir,
			GuardConfigOutput: filepath.Join(confDir, "00-pg-guard.json"),
			VersionPin:        "1.11.4",
			UnmanagedInbounds: []string{"hy2-exclusive"},
		},
		Users: []config.UserConfig{
			{Name: "u1"},
			{Name: "u2", Inbounds: []string{"vless-443"}},
			{Name: "u3", Inbounds: []string{"trojan-8443"}},
		},
	}

	// 1. Healthy multi-inbound baseline + unmanaged exclusive inbound -> 0 drift findings!
	findings, err := singbox.SyncInboundDrift(cfg)
	if err != nil {
		t.Fatalf("SyncInboundDrift failed: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected 0 drift findings, got: %+v", findings)
	}

	// Even unmanaged inbound files must still have a local backup saved.
	backups, err := os.ReadDir(filepath.Join(dataDir, "inbound-backups"))
	if err != nil || len(backups) != 3 {
		t.Fatalf("expected 3 inbound backups (including unmanaged), err=%v count=%d", err, len(backups))
	}

	// 2. Simulate 233boy `sb change` overwriting vless-443 with a single unnamed user -> must alert only vless-443!
	overwritten := `{"inbounds":[{"type":"vless","tag":"vless-443","listen_port":443,"users":[{"uuid":"9999"}]}]}`
	if err := os.WriteFile(vlessFile, []byte(overwritten), 0o600); err != nil {
		t.Fatalf("overwrite vless inbound: %v", err)
	}
	findings, err = singbox.SyncInboundDrift(cfg)
	if err != nil {
		t.Fatalf("SyncInboundDrift after overwrite failed: %v", err)
	}
	if len(findings) != 1 || findings[0].InboundTag != "vless-443" {
		t.Fatalf("expected drift finding only on vless-443, got: %+v", findings)
	}
	if len(findings[0].MissingUsers) != 2 || findings[0].MissingUsers[0] != "u1" || findings[0].MissingUsers[1] != "u2" {
		t.Fatalf("expected missing [u1, u2] on vless-443, got: %+v", findings[0].MissingUsers)
	}
}
