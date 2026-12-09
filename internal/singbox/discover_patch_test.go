package singbox_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"proxy-guard/internal/config"
	"proxy-guard/internal/singbox"
)

type testRunner struct {
	fn func(ctx context.Context, name string, args ...string) ([]byte, []byte, error)
}

func (r *testRunner) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	if r.fn != nil {
		return r.fn(ctx, name, args...)
	}
	return nil, nil, nil
}

const sampleVersionOut = `sing-box version 1.12.0

Environment: go1.24.0 linux/amd64
Tags: with_gvisor,with_quic,with_reality_server,with_clash_api
`

func simulateSingBoxCommands(failCheck bool) *testRunner {
	return &testRunner{
		fn: func(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
			if len(args) == 0 {
				return nil, nil, errors.New("missing args")
			}
			switch args[0] {
			case "version":
				if strings.Contains(name, "wrapper") {
					return []byte("233boy sing-box management script v1.0\n"), nil, nil
				}
				return []byte(sampleVersionOut), nil, nil
			case "check":
				if failCheck {
					return nil, []byte("simulated sing-box check syntax failure"), errors.New("exit status 1")
				}
				return nil, nil, nil
			case "merge":
				if len(args) < 6 {
					return nil, []byte("bad merge args"), errors.New("exit 1")
				}
				outPath := args[1]
				var mainPath, confDir string
				for i := 2; i < len(args)-1; i++ {
					switch args[i] {
					case "-c":
						mainPath = args[i+1]
					case "-C":
						confDir = args[i+1]
					}
				}
				return nil, nil, mergeJSONFilesForTest(outPath, mainPath, confDir)
			}
			if name == "ip" {
				return []byte("default via 203.0.113.1 dev ens3 proto static\n"), nil, nil
			}
			return nil, nil, fmt.Errorf("unexpected cmd: %s %v", name, args)
		},
	}
}

func mergeJSONFilesForTest(outPath, mainPath, confDir string) error {
	files := []string{mainPath}
	entries, err := os.ReadDir(confDir)
	if err != nil {
		return err
	}
	var confs []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			confs = append(confs, filepath.Join(confDir, e.Name()))
		}
	}
	sort.Strings(confs)
	files = append(files, confs...)

	var allRules []any
	var routeFinal string
	var allOutbounds []any
	mergedExp := map[string]any{}
	mergedLog := map[string]any{}

	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			return err
		}
		if logCfg, ok := doc["log"].(map[string]any); ok {
			for k, v := range logCfg {
				mergedLog[k] = v
			}
		}
		if route, ok := doc["route"].(map[string]any); ok {
			if fin, ok := route["final"].(string); ok && fin != "" {
				routeFinal = fin
			}
			if rules, ok := route["rules"].([]any); ok {
				allRules = append(allRules, rules...)
			}
		}
		if obs, ok := doc["outbounds"].([]any); ok {
			allOutbounds = append(allOutbounds, obs...)
		}
		if exp, ok := doc["experimental"].(map[string]any); ok {
			for k, v := range exp {
				mergedExp[k] = v
			}
		}
	}

	merged := map[string]any{
		"log":          mergedLog,
		"route":        map[string]any{"final": routeFinal, "rules": allRules},
		"outbounds":    allOutbounds,
		"experimental": mergedExp,
	}
	encoded, err := json.MarshalIndent(merged, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(outPath, encoded, 0o600)
}

func TestDiscoverEnvironmentPrefers233BoyCoreAndDetectsHostParams(t *testing.T) {
	root := t.TempDir()
	coreBin := filepath.Join(root, "core-sing-box")
	wrapperBin := filepath.Join(root, "wrapper-sing-box")
	if err := os.WriteFile(coreBin, []byte("bin"), 0o755); err != nil {
		t.Fatalf("write fake core bin: %v", err)
	}
	if err := os.WriteFile(wrapperBin, []byte("sh"), 0o755); err != nil {
		t.Fatalf("write fake wrapper: %v", err)
	}

	mainCfg := filepath.Join(root, "config.json")
	confDir := filepath.Join(root, "conf")
	guardOut := filepath.Join(confDir, "00-pg-guard.json")
	if err := os.MkdirAll(confDir, 0o700); err != nil {
		t.Fatalf("mkdir conf: %v", err)
	}
	if err := os.WriteFile(mainCfg, []byte(`{"log":{"level":"warn"}}`), 0o600); err != nil {
		t.Fatalf("write mainCfg: %v", err)
	}
	inbJSON := `{
		"inbounds": [
			{"type": "vless", "tag": "vless-443", "listen_port": 443},
			{"type": "hysteria2", "tag": "hy2-8443", "listen_port": 8443},
			{"type": "shadowsocks", "tag": "ss-9000", "listen_port": 9000},
			{"type": "vless", "tag": "accidental-ssh-port", "listen_port": 8086}
		]
	}`
	if err := os.WriteFile(filepath.Join(confDir, "10-inbounds.json"), []byte(inbJSON), 0o600); err != nil {
		t.Fatalf("write inbound file: %v", err)
	}

	procRoute := filepath.Join(root, "proc_net_route")
	procContent := "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n" +
		"lo\t00000000\t00000000\t0001\t0\t0\t0\t00000000\n" +
		"enp1s0\t00000000\t010011AC\t0003\t0\t0\t100\t00000000\n"
	if err := os.WriteFile(procRoute, []byte(procContent), 0o600); err != nil {
		t.Fatalf("write proc route: %v", err)
	}

	sshdCfg := filepath.Join(root, "sshd_config")
	if err := os.WriteFile(sshdCfg, []byte("# Comment\nPort 8086\n"), 0o600); err != nil {
		t.Fatalf("write sshd_config: %v", err)
	}

	env, err := singbox.DiscoverEnvironment(context.Background(), singbox.DiscoverOptions{
		CandidateBinaries: []string{coreBin},
		MainConfig:        mainCfg,
		ConfDir:           confDir,
		GuardConfigOutput: guardOut,
		ProcNetRoutePath:  procRoute,
		EtcTimezonePath:   filepath.Join(root, "missing-timezone"),
		LocaltimePath:     filepath.Join(root, "localtime"),
		Readlink: func(string) (string, error) {
			return "/usr/share/zoneinfo/Asia/Tokyo", nil
		},
		SSHConfigPath: sshdCfg,
		SSHConfigDir:  filepath.Join(root, "missing-sshd-d"),
		Env:           func(string) string { return "" },
		LookPath:      func(string) (string, error) { return wrapperBin, nil },
		Runner:        simulateSingBoxCommands(false),
	})
	if err != nil {
		t.Fatalf("DiscoverEnvironment failed: %v", err)
	}

	if env.Binary != coreBin {
		t.Fatalf("expected 233boy core binary %q, got %q", coreBin, env.Binary)
	}
	if env.SingBoxVersion.String() != "1.12.0" {
		t.Fatalf("expected version 1.12.0, got %s", env.SingBoxVersion)
	}
	if env.WANInterface != "enp1s0" {
		t.Fatalf("expected WANInterface enp1s0, got %q", env.WANInterface)
	}
	if env.SSHPort != 8086 {
		t.Fatalf("expected SSHPort 8086 from sshd_config, got %d", env.SSHPort)
	}
	if env.Timezone != "Asia/Tokyo" {
		t.Fatalf("expected Timezone Asia/Tokyo from localtime symlink, got %q", env.Timezone)
	}

	// SSH port 8086 MUST be excluded from ProxyPorts!
	for _, pp := range env.ProxyPorts {
		if pp.Port == 8086 {
			t.Fatalf("ProxyPorts must never include SSH port 8086: %+v", env.ProxyPorts)
		}
	}
	if len(env.ProxyPorts) != 4 {
		t.Fatalf("expected 4 proxy_ports (443/tcp, 8443/udp, 9000/tcp, 9000/udp), got %+v", env.ProxyPorts)
	}
}

func TestDiscoverEnvironmentFailsWhenSingBoxOrInboundsMissing(t *testing.T) {
	root := t.TempDir()
	_, err := singbox.DiscoverEnvironment(context.Background(), singbox.DiscoverOptions{
		CandidateBinaries: []string{filepath.Join(root, "nonexistent")},
		LookPath:          func(string) (string, error) { return "", errors.New("not found") },
		Runner:            simulateSingBoxCommands(false),
	})
	if err == nil || !strings.Contains(err.Error(), "sing-box") {
		t.Fatalf("expected missing sing-box error, got: %v", err)
	}

	// Binary exists, but conf_dir has 0 proxy inbounds
	bin := filepath.Join(root, "sing-box")
	_ = os.WriteFile(bin, []byte("bin"), 0o755)
	mainCfg := filepath.Join(root, "config.json")
	confDir := filepath.Join(root, "conf")
	_ = os.MkdirAll(confDir, 0o700)
	_ = os.WriteFile(mainCfg, []byte(`{"log":{"level":"info"}}`), 0o600)

	_, err = singbox.DiscoverEnvironment(context.Background(), singbox.DiscoverOptions{
		CandidateBinaries: []string{bin},
		MainConfig:        mainCfg,
		ConfDir:           confDir,
		GuardConfigOutput: filepath.Join(confDir, "00-pg-guard.json"),
		Runner:            simulateSingBoxCommands(false),
	})
	if err == nil || !strings.Contains(err.Error(), "inbound") {
		t.Fatalf("expected missing inbound error, got: %v", err)
	}
}

func TestPatchAndApplyGuardFixes233BoyDefaultsPassesPreflightAndRollsBackOnCheckFailure(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	logFile := filepath.Join(root, "logs", "access.log")
	mainCfg := filepath.Join(root, "config.json")
	confDir := filepath.Join(root, "conf")
	guardOut := filepath.Join(confDir, "00-pg-guard.json")
	if err := os.MkdirAll(confDir, 0o700); err != nil {
		t.Fatalf("mkdir conf: %v", err)
	}

	// Typical 233boy out-of-the-box main config: warn log, no timestamp, shadowing rules, deprecated block/dns outbounds
	origMain := `{
  "log": {
    "level": "warn"
  },
  "dns": {
    "servers": [{"tag": "google", "address": "8.8.8.8"}]
  },
  "outbounds": [
    {"tag": "direct", "type": "direct"},
    {"tag": "block", "type": "block"},
    {"tag": "dns-out", "type": "dns"}
  ],
  "route": {
    "rules": [
      {"protocol": "dns", "outbound": "dns-out"},
      {"ip_is_private": true, "outbound": "block"}
    ]
  }
}`
	// Typical 233boy inbound with deprecated sniff/domain_strategy fields AND custom Reality TLS fields
	origInbound := `{
  "inbounds": [
    {
      "type": "vless",
      "tag": "VLESS-REALITY-443",
      "listen": "::",
      "listen_port": 443,
      "sniff": true,
      "sniff_override_destination": true,
      "domain_strategy": "prefer_ipv4",
      "users": [
        {"name": "u1", "uuid": "11111111-1111-1111-1111-111111111111", "flow": "xtls-rprx-vision"},
        {"name": "u2", "uuid": "22222222-2222-2222-2222-222222222222", "flow": "xtls-rprx-vision"}
      ],
      "tls": {
        "enabled": true,
        "server_name": "www.microsoft.com",
        "reality": {
          "enabled": true,
          "private_key": "test-priv-key",
          "short_id": ["01234567"]
        }
      }
    }
  ]
}`
	inboundPath := filepath.Join(confDir, "VLESS-REALITY-443.json")
	if err := os.WriteFile(mainCfg, []byte(origMain), 0o600); err != nil {
		t.Fatalf("write origMain: %v", err)
	}
	if err := os.WriteFile(inboundPath, []byte(origInbound), 0o600); err != nil {
		t.Fatalf("write origInbound: %v", err)
	}

	cfgYAML := fmt.Sprintf(`
data_dir: %q
ssh_port: 8086
proxy_ports:
  - port: 443
    proto: tcp
timezone: Asia/Shanghai
billing:
  mode: in_plus_out
  reset_day: 1
singbox:
  binary: sing-box
  main_config: %q
  conf_dir: %q
  guard_config_output: %q
  version_pin: "1.12.0"
  log_source: file
  log_file: %q
users:
  - name: u1
  - name: u2
`, dataDir, mainCfg, confDir, guardOut, logFile)
	cfg, err := config.Parse([]byte(cfgYAML))
	if err != nil {
		t.Fatalf("parse config: %v", err)
	}

	// 1. Simulate `sing-box check` failure -> live files MUST remain untouched!
	if _, err := singbox.PatchAndApplyGuard(context.Background(), cfg, simulateSingBoxCommands(true)); err == nil {
		t.Fatalf("expected error when sing-box check fails")
	}
	afterFailMain, _ := os.ReadFile(mainCfg)
	if string(afterFailMain) != origMain {
		t.Fatalf("main_config must not be modified when check fails")
	}
	if _, err := os.Stat(guardOut); !os.IsNotExist(err) {
		t.Fatalf("guard config must not be written when check fails")
	}

	// 2. Healthy run -> backs up originals, patches files, generates guard config, and passes full RunPreflight!
	runner := simulateSingBoxCommands(false)
	report, err := singbox.PatchAndApplyGuard(context.Background(), cfg, runner)
	if err != nil {
		t.Fatalf("PatchAndApplyGuard failed: %v", err)
	}
	if !report.SecretGenerated || len(report.ClashSecret) < 32 {
		t.Fatalf("expected generated clash secret >= 32 chars, got %+v", report)
	}
	if !report.SingBoxChanged {
		t.Fatalf("expected SingBoxChanged=true on initial patch")
	}

	// Verify initial backup captured the unpatched original main config
	backedUpMain, err := os.ReadFile(filepath.Join(report.BackupDir, "main", "config.json"))
	if err != nil || string(backedUpMain) != origMain {
		t.Fatalf("expected initial backup to preserve original main config, err=%v", err)
	}

	// Verify custom Reality TLS & DNS fields survived lossless patching
	patchedInbRaw, _ := os.ReadFile(inboundPath)
	if !strings.Contains(string(patchedInbRaw), `"private_key": "test-priv-key"`) || strings.Contains(string(patchedInbRaw), `"sniff"`) {
		t.Fatalf("expected reality fields preserved and sniff stripped, got:\n%s", string(patchedInbRaw))
	}

	// Verify RunPreflight passes immediately on the patched files!
	cfg.ClashAPI.Secret = report.ClashSecret
	if _, err := singbox.RunPreflight(context.Background(), cfg, runner, func(s string) (string, error) {
		return "/usr/sbin/" + s, nil
	}); err != nil {
		t.Fatalf("RunPreflight failed after PatchAndApplyGuard: %v", err)
	}

	// 3. Re-running PatchAndApplyGuard with unchanged config must be idempotent (SingBoxChanged=false, initial backup preserved)
	report2, err := singbox.PatchAndApplyGuard(context.Background(), cfg, runner)
	if err != nil {
		t.Fatalf("second PatchAndApplyGuard failed: %v", err)
	}
	if report2.BackupCreated || report2.SingBoxChanged {
		t.Fatalf("expected idempotent second run (BackupCreated=false, SingBoxChanged=false), got %+v", report2)
	}

	// 4. DetachGuardFromSingBox (uninstall) removes 00-pg-guard.json, ensures direct outbound, and preserves inbound multi-users!
	// Also test the case where main_config had its direct outbound removed beforehand.
	_ = os.WriteFile(mainCfg, []byte(`{"log":{"level":"info"}}`), 0o600)
	if err := singbox.DetachGuardFromSingBox(context.Background(), cfg, runner); err != nil {
		t.Fatalf("DetachGuardFromSingBox failed: %v", err)
	}
	if _, err := os.Stat(guardOut); !os.IsNotExist(err) {
		t.Fatalf("expected 00-pg-guard.json removed after DetachGuardFromSingBox")
	}
	detachedMainRaw, _ := os.ReadFile(mainCfg)
	if !strings.Contains(string(detachedMainRaw), `"tag": "direct"`) {
		t.Fatalf("expected DetachGuardFromSingBox to ensure direct outbound in main config, got:\n%s", string(detachedMainRaw))
	}
	afterDetachInbound, _ := os.ReadFile(inboundPath)
	if !strings.Contains(string(afterDetachInbound), "11111111-1111-1111-1111-111111111111") ||
		!strings.Contains(string(afterDetachInbound), "22222222-2222-2222-2222-222222222222") {
		t.Fatalf("DetachGuardFromSingBox must preserve all inbound multi-user UUIDs untouched!")
	}
}

func TestPatchAndApplyGuardAvoidsDuplicateDirectWhenDefinedInConfDir(t *testing.T) {
	root := t.TempDir()
	mainCfg := filepath.Join(root, "config.json")
	confDir := filepath.Join(root, "conf")
	guardOut := filepath.Join(confDir, "00-pg-guard.json")
	_ = os.MkdirAll(confDir, 0o700)

	// Main config has NO outbounds; conf/20-outbounds.json defines `"tag": "direct"`!
	_ = os.WriteFile(mainCfg, []byte(`{"log":{"level":"warn"}}`), 0o600)
	_ = os.WriteFile(filepath.Join(confDir, "10-vless.json"), []byte(`{
		"inbounds": [{"type": "vless", "tag": "vless-443", "listen_port": 443, "users": [{"name": "u1", "uuid": "11111111-1111-1111-1111-111111111111"}]}]
	}`), 0o600)
	_ = os.WriteFile(filepath.Join(confDir, "20-outbounds.json"), []byte(`{
		"outbounds": [{"type": "direct", "tag": "direct"}]
	}`), 0o600)

	cfg := &config.Config{
		DataDir:  filepath.Join(root, "data"),
		SSHPort:  8086,
		Timezone: "Asia/Shanghai",
		Billing:  config.BillingConfig{Mode: config.BillingModeInPlusOut, ResetDay: 1},
		ProxyPorts: []config.ProxyPort{
			{Port: 443, Proto: config.ProtoTCP},
		},
		SingBox: config.SingBoxConfig{
			Binary:            "sing-box",
			MainConfig:        mainCfg,
			ConfDir:           confDir,
			GuardConfigOutput: guardOut,
			VersionPin:        "1.12.0",
			LogSource:         config.LogSourceFile,
			LogFile:           filepath.Join(root, "access.log"),
		},
		Users: []config.UserConfig{{Name: "u1"}},
	}

	if _, err := singbox.PatchAndApplyGuard(context.Background(), cfg, simulateSingBoxCommands(false)); err != nil {
		t.Fatalf("PatchAndApplyGuard failed when direct outbound lived in conf/*.json: %v", err)
	}
	guardRaw, err := os.ReadFile(guardOut)
	if err != nil {
		t.Fatalf("read guardOut: %v", err)
	}
	if strings.Contains(string(guardRaw), `"type": "direct"`) {
		t.Fatalf("expected 00-pg-guard.json to omit duplicate direct outbound when conf/*.json defines it, got:\n%s", string(guardRaw))
	}
}
