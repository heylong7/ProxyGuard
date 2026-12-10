package ops_test

import (
	"bytes"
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
	"proxy-guard/internal/ops"
	"proxy-guard/internal/singbox"
)

type opsFakeRunner struct {
	calls [][]string
}

func (r *opsFakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	call := append([]string{name}, args...)
	r.calls = append(r.calls, call)

	if strings.Contains(name, "sing-box") && len(args) > 0 {
		switch args[0] {
		case "version":
			return []byte("sing-box version 1.12.1\n\nTags: with_quic,with_reality_server,with_clash_api\n"), nil, nil
		case "check":
			return nil, nil, nil
		case "merge":
			if len(args) < 6 {
				return nil, []byte("bad merge"), errors.New("exit 1")
			}
			outPath := args[1]
			var mainPath, confDir string
			for i := 2; i < len(args)-1; i++ {
				if args[i] == "-c" {
					mainPath = args[i+1]
				} else if args[i] == "-C" {
					confDir = args[i+1]
				}
			}
			return nil, nil, fakeMergeForOps(outPath, mainPath, confDir)
		}
	}
	if name == "ufw" && len(args) == 1 && args[0] == "status" {
		return []byte("Status: active\n\nTo                         Action      From\n--                         ------      ----\n443/tcp                    ALLOW       198.51.100.10              # pg-relay\n"), nil, nil
	}
	if name == "ip" {
		return []byte("default via 198.51.100.1 dev eth0\n"), nil, nil
	}
	return nil, nil, nil
}

func fakeMergeForOps(outPath, mainPath, confDir string) error {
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

	var allRules, allOutbounds []any
	var routeFinal string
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
		if l, ok := doc["log"].(map[string]any); ok {
			for k, v := range l {
				mergedLog[k] = v
			}
		}
		if rt, ok := doc["route"].(map[string]any); ok {
			if fin, ok := rt["final"].(string); ok && fin != "" {
				routeFinal = fin
			}
			if rules, ok := rt["rules"].([]any); ok {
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
	raw, _ := json.MarshalIndent(merged, "", "  ")
	return os.WriteFile(outPath, raw, 0o600)
}

func prepareFakeSingBoxServer(t *testing.T) (root, binPath, mainCfg, confDir, guardOut string) {
	t.Helper()
	root = t.TempDir()
	binPath = filepath.Join(root, "sing-box")
	mainCfg = filepath.Join(root, "config.json")
	confDir = filepath.Join(root, "conf")
	guardOut = filepath.Join(confDir, "00-pg-guard.json")
	_ = os.MkdirAll(confDir, 0o700)
	_ = os.WriteFile(binPath, []byte("bin"), 0o755)
	_ = os.WriteFile(mainCfg, []byte(`{"log":{"level":"warn"},"outbounds":[{"tag":"direct","type":"direct"}]}`), 0o600)

	inb := `{
  "inbounds": [{
    "type": "vless",
    "tag": "vless-443",
    "listen_port": 443,
    "sniff": true,
    "users": [
      {"uuid": "11111111-1111-1111-1111-111111111111", "flow": "xtls-rprx-vision"},
      {"uuid": "22222222-2222-2222-2222-222222222222", "flow": "xtls-rprx-vision"}
    ]
  }]
}`
	_ = os.WriteFile(filepath.Join(confDir, "10-vless.json"), []byte(inb), 0o600)
	return root, binPath, mainCfg, confDir, guardOut
}

func TestRunInstallInteractiveThreeStepWizardAndRelayCRUD(t *testing.T) {
	root, binPath, mainCfg, confDir, guardOut := prepareFakeSingBoxServer(t)
	cfgPath := filepath.Join(root, "etc", "config.yaml")
	dataDir := filepath.Join(root, "var", "lib")
	logFile := filepath.Join(root, "var", "log", "access.log")
	unitPath := filepath.Join(root, "systemd", "proxy-guard.service")
	lrPath := filepath.Join(root, "logrotate", "sing-box")

	// Simulate interactive user input:
	// Step 1: Name UUID #1 "owner", press Enter on UUID #2 (defaults to "u1")
	// Step 2: Billing mode "2" (out_only), reset_day "15"
	// Step 3: TG Token "123456:TOKEN", Admin IDs "10001, 10002"
	// Step 4: Relay "中转A", IP "198.51.100.99", exclusive "n", sync UFW "y", next relay Enter ("")
	wizardInput := strings.Join([]string{
		"owner",
		"",
		"2",
		"15",
		"123456:TOKEN",
		"10001, 10002",
		"中转A",
		"198.51.100.99",
		"n",
		"y",
		"",
	}, "\n") + "\n"

	runner := &opsFakeRunner{}
	var stdout, stderr bytes.Buffer
	res, err := ops.RunInstall(context.Background(), ops.InstallOptions{
		ConfigPath:      cfgPath,
		DataDir:         dataDir,
		LogFile:         logFile,
		SystemdUnitPath: unitPath,
		LogrotatePath:   lrPath,
		Discover: singbox.DiscoverOptions{
			CandidateBinaries: []string{binPath},
			MainConfig:        mainCfg,
			ConfDir:           confDir,
			GuardConfigOutput: guardOut,
			Env: func(k string) string {
				if k == "SSH_CONNECTION" {
					return "198.51.100.1 54321 203.0.113.5 8086"
				}
				return ""
			},
		},
		Stdin:    strings.NewReader(wizardInput),
		Stdout:   &stdout,
		Stderr:   &stderr,
		Runner:   runner,
		LookPath: func(s string) (string, error) { return "/usr/sbin/" + s, nil },
	})
	if err != nil {
		t.Fatalf("RunInstall interactive failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout.String(), stderr.String())
	}
	if strings.TrimSpace(stderr.String()) != "" {
		t.Fatalf("expected no preflight warnings during RunInstall, got stderr:\n%s", stderr.String())
	}
	if !res.RelayUFWSynced || len(res.Config.Users) != 2 {
		t.Fatalf("unexpected InstallResult: %+v", res)
	}

	loaded, err := config.LoadFile(cfgPath)
	if err != nil {
		t.Fatalf("LoadFile generated config.yaml failed: %v", err)
	}
	if loaded.SSHPort != 8086 || loaded.Users[0].Name != "owner" || loaded.Users[1].Name != "u1" {
		t.Fatalf("unexpected loaded config users/ssh_port: %+v", loaded)
	}
	if loaded.Billing.Mode != config.BillingModeOutOnly || loaded.Billing.ResetDay != 15 {
		t.Fatalf("expected billing mode out_only and reset_day 15, got: %+v", loaded.Billing)
	}
	if loaded.Telegram.BotToken != "123456:TOKEN" || len(loaded.Telegram.AdminIDs) != 2 {
		t.Fatalf("unexpected telegram config: %+v", loaded.Telegram)
	}
	if len(loaded.Relays) != 1 || loaded.Relays[0].Name != "中转A" || loaded.Relays[0].IPs[0] != "198.51.100.99" {
		t.Fatalf("unexpected relay config: %+v", loaded.Relays)
	}

	// Verify embedded systemd unit & logrotate were written with custom paths
	unitRaw, err := os.ReadFile(unitPath)
	if err != nil || !strings.Contains(string(unitRaw), cfgPath) {
		t.Fatalf("expected systemd unit referencing %s, err=%v", cfgPath, err)
	}
	lrRaw, err := os.ReadFile(lrPath)
	if err != nil || !strings.Contains(string(lrRaw), logFile) {
		t.Fatalf("expected logrotate referencing %s, err=%v", logFile, err)
	}

	// Verify exact systemctl call order & UFW allow rule (no `ufw enable`!)
	var sysCalls, ufwAllowCalls []string
	for _, c := range runner.calls {
		joined := strings.Join(c, " ")
		if strings.Contains(joined, "ufw enable") {
			t.Fatalf("must NEVER call ufw enable: %s", joined)
		}
		if c[0] == "systemctl" {
			sysCalls = append(sysCalls, joined)
		}
		if c[0] == "ufw" && len(c) > 1 && c[1] == "allow" {
			ufwAllowCalls = append(ufwAllowCalls, joined)
		}
	}
	wantSys := fmt.Sprintf("%v", []string{
		"systemctl daemon-reload",
		"systemctl restart sing-box",
		"systemctl enable proxy-guard",
		"systemctl restart proxy-guard",
	})
	if fmt.Sprintf("%v", sysCalls) != wantSys {
		t.Fatalf("unexpected systemctl sequence: got %v, want %s", sysCalls, wantSys)
	}
	if len(ufwAllowCalls) != 1 || !strings.Contains(ufwAllowCalls[0], "198.51.100.99") || !strings.Contains(ufwAllowCalls[0], "pg-relay") {
		t.Fatalf("unexpected ufw allow calls: %v", ufwAllowCalls)
	}

	// Test Relay CRUD (`UpsertRelay` + `RemoveRelay`)
	if err := ops.UpsertRelay(context.Background(), cfgPath, config.RelayConfig{
		Name:      "中转B",
		IPs:       []string{"203.0.113.20"},
		Exclusive: true,
	}, false, runner); err != nil {
		t.Fatalf("UpsertRelay failed: %v", err)
	}
	if _, err := ops.RemoveRelay(context.Background(), cfgPath, "中转A", true, runner); err != nil {
		t.Fatalf("RemoveRelay failed: %v", err)
	}
	afterRelayCfg, _ := config.LoadFile(cfgPath)
	if len(afterRelayCfg.Relays) != 1 || afterRelayCfg.Relays[0].Name != "中转B" || !afterRelayCfg.Relays[0].Exclusive {
		t.Fatalf("unexpected relays after CRUD: %+v", afterRelayCfg.Relays)
	}
}

func TestRunInstallAllEnterSkipAndNonInteractiveSilentMode(t *testing.T) {
	// Path A: All Enter presses ("\n\n\n\n\n\n") in interactive mode
	rootA, binA, mainA, confA, guardA := prepareFakeSingBoxServer(t)
	cfgA := filepath.Join(rootA, "config.yaml")
	resA, err := ops.RunInstall(context.Background(), ops.InstallOptions{
		ConfigPath:      cfgA,
		DataDir:         filepath.Join(rootA, "data"),
		LogFile:         filepath.Join(rootA, "access.log"),
		SystemdUnitPath: filepath.Join(rootA, "pg.service"),
		LogrotatePath:   filepath.Join(rootA, "sb.logrotate"),
		Discover: singbox.DiscoverOptions{
			CandidateBinaries: []string{binA},
			MainConfig:        mainA,
			ConfDir:           confA,
			GuardConfigOutput: guardA,
		},
		Stdin:    strings.NewReader("\n\n\n\n\n\n"),
		Runner:   &opsFakeRunner{},
		LookPath: func(s string) (string, error) { return "/usr/sbin/" + s, nil },
	})
	if err != nil {
		t.Fatalf("RunInstall all-Enter skip failed: %v", err)
	}
	if resA.Config.Billing.Mode != config.BillingModeInPlusOut || resA.Config.Billing.ResetDay != 1 {
		t.Fatalf("expected default billing in_plus_out & reset_day=1 on all-Enter, got: %+v", resA.Config.Billing)
	}

	// Path B: Non-interactive -y mode with --relay spec and custom billing options
	rootB, binB, mainB, confB, guardB := prepareFakeSingBoxServer(t)
	cfgB := filepath.Join(rootB, "config.yaml")
	resB, err := ops.RunInstall(context.Background(), ops.InstallOptions{
		ConfigPath:      cfgB,
		DataDir:         filepath.Join(rootB, "data"),
		LogFile:         filepath.Join(rootB, "access.log"),
		SystemdUnitPath: filepath.Join(rootB, "pg.service"),
		LogrotatePath:   filepath.Join(rootB, "sb.logrotate"),
		Discover: singbox.DiscoverOptions{
			CandidateBinaries: []string{binB},
			MainConfig:        mainB,
			ConfDir:           confB,
			GuardConfigOutput: guardB,
		},
		NonInteractive:  true,
		BillingMode:     "max(in,out)",
		BillingResetDay: 31,
		RelaySpecs:      []string{"中转B=2001:db8::99:exclusive"},
		Runner:          &opsFakeRunner{},
		LookPath:        func(s string) (string, error) { return "/usr/sbin/" + s, nil },
	})
	if err != nil {
		t.Fatalf("RunInstall -y silent mode failed: %v", err)
	}
	if resB.Config.Billing.Mode != config.BillingModeMax || resB.Config.Billing.ResetDay != 31 {
		t.Fatalf("expected billing max(in,out) & reset_day=31, got: %+v", resB.Config.Billing)
	}
	if len(resB.Config.Users) != 2 || resB.Config.Users[0].Name != "u1" || resB.Config.Users[1].Name != "u2" {
		t.Fatalf("expected auto-named u1, u2 in silent mode, got: %+v", resB.Config.Users)
	}
	if len(resB.Config.Relays) != 1 || !resB.Config.Relays[0].Exclusive || resB.Config.Relays[0].IPs[0] != "2001:db8::99" {
		t.Fatalf("expected IPv6 exclusive relay parsed cleanly, got: %+v", resB.Config.Relays)
	}
}

func TestRunInstallStagesUserRenamesAfterPristineBackupAndRollsBackOnError(t *testing.T) {
	root, binPath, mainCfg, confDir, guardOut := prepareFakeSingBoxServer(t)
	inbFile := filepath.Join(confDir, "10-vless.json")
	pristineInb, err := os.ReadFile(inbFile)
	if err != nil {
		t.Fatalf("read pristine inbound: %v", err)
	}

	// 1. Fail in Step 2 (TG token provided without admin ID) AFTER Step 1 planned renames:
	//    Live inbound file on disk MUST NOT be mutated!
	_, err = ops.RunInstall(context.Background(), ops.InstallOptions{
		ConfigPath:      filepath.Join(root, "config.yaml"),
		DataDir:         filepath.Join(root, "data"),
		LogFile:         filepath.Join(root, "access.log"),
		SystemdUnitPath: filepath.Join(root, "pg.service"),
		LogrotatePath:   filepath.Join(root, "sb.logrotate"),
		Discover: singbox.DiscoverOptions{
			CandidateBinaries: []string{binPath},
			MainConfig:        mainCfg,
			ConfDir:           confDir,
			GuardConfigOutput: guardOut,
		},
		TGToken:  "12345:MISSING_ADMIN",
		Stdin:    strings.NewReader("owner\nu1\n"),
		Runner:   &opsFakeRunner{},
		LookPath: func(s string) (string, error) { return "/usr/sbin/" + s, nil },
	})
	if err == nil {
		t.Fatalf("expected error when TGToken has no TGAdminIDs")
	}
	afterStep2Fail, _ := os.ReadFile(inbFile)
	if string(afterStep2Fail) != string(pristineInb) {
		t.Fatalf("inbound file was mutated before backup/validation on wizard error:\n%s", string(afterStep2Fail))
	}

	// 2. Successful install -> initial backup MUST contain the pristine pre-rename inbound JSON!
	res, err := ops.RunInstall(context.Background(), ops.InstallOptions{
		ConfigPath:      filepath.Join(root, "config.yaml"),
		DataDir:         filepath.Join(root, "data"),
		LogFile:         filepath.Join(root, "access.log"),
		SystemdUnitPath: filepath.Join(root, "pg.service"),
		LogrotatePath:   filepath.Join(root, "sb.logrotate"),
		Discover: singbox.DiscoverOptions{
			CandidateBinaries: []string{binPath},
			MainConfig:        mainCfg,
			ConfDir:           confDir,
			GuardConfigOutput: guardOut,
		},
		Stdin:    strings.NewReader("owner\nu1\n\n\n\n\n"),
		Runner:   &opsFakeRunner{},
		LookPath: func(s string) (string, error) { return "/usr/sbin/" + s, nil },
	})
	if err != nil {
		t.Fatalf("RunInstall failed: %v", err)
	}
	backedUpInb, err := os.ReadFile(filepath.Join(res.BackupDir, "conf", "10-vless.json"))
	if err != nil {
		t.Fatalf("read initial backup inbound: %v", err)
	}
	if string(backedUpInb) != string(pristineInb) {
		t.Fatalf("expected initial backup to preserve pristine unnamed original inbound, got:\n%s", string(backedUpInb))
	}
	liveInb, _ := os.ReadFile(inbFile)
	if !strings.Contains(string(liveInb), `"name": "owner"`) {
		t.Fatalf("expected live inbound to have renamed user owner, got:\n%s", string(liveInb))
	}
}
