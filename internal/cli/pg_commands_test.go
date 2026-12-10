package cli_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"proxy-guard/internal/buildinfo"
	"proxy-guard/internal/cli"
)

type fullPGFakeRunner struct {
	calls [][]string
}

func (f *fullPGFakeRunner) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	call := append([]string{name}, args...)
	f.calls = append(f.calls, call)

	if strings.Contains(name, "sing-box") && len(args) > 0 {
		switch args[0] {
		case "version":
			return []byte(validSingBoxVersionOutput), nil, nil
		case "check":
			return nil, nil, nil
		case "merge":
			return simulateSingBoxMerge(ctx, "sing-box", args...)
		}
	}
	if name == "systemctl" && len(args) == 2 && args[0] == "is-active" {
		return []byte("active\n"), nil, nil
	}
	if name == "ufw" && len(args) == 1 && args[0] == "status" {
		return []byte("Status: active\n\nTo                         Action      From\n--                         ------      ----\n443/tcp                    ALLOW       198.51.100.10              # pg-relay\n"), nil, nil
	}
	if name == "journalctl" {
		return []byte("Dec 09 15:00:00 host proxy-guard[100]: proxy-guard started\n"), nil, nil
	}
	return nil, nil, nil
}

func (f *fullPGFakeRunner) resetCalls() {
	f.calls = nil
}

func (f *fullPGFakeRunner) hasCall(prefix ...string) bool {
	want := strings.Join(prefix, " ")
	for _, c := range f.calls {
		if strings.HasPrefix(strings.Join(c, " "), want) {
			return true
		}
	}
	return false
}

func setupPGTestWorkspace(t *testing.T) (root string, deps cli.Deps, runner *fullPGFakeRunner, inbPath string) {
	t.Helper()
	root = t.TempDir()
	binCore := filepath.Join(root, "sing-box-core")
	_ = os.WriteFile(binCore, []byte("core"), 0o755)

	mainCfg := filepath.Join(root, "sing-box", "config.json")
	confDir := filepath.Join(root, "sing-box", "conf")
	guardOut := filepath.Join(confDir, "00-pg-guard.json")
	_ = os.MkdirAll(confDir, 0o700)
	_ = os.WriteFile(mainCfg, []byte(`{"log":{"level":"warn"}}`), 0o600)

	privBytes, _ := hex.DecodeString("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	privB64 := base64.RawURLEncoding.EncodeToString(privBytes)

	inbPath = filepath.Join(confDir, "10-vless-reality.json")
	inbJSON := fmt.Sprintf(`{
  "inbounds": [{
    "type": "vless",
    "tag": "vless-443",
    "listen_port": 443,
    "users": [
      {"name": "owner", "uuid": "11111111-1111-1111-1111-111111111111", "flow": "xtls-rprx-vision"}
    ],
    "tls": {
      "enabled": true,
      "server_name": "www.microsoft.com",
      "reality": {"enabled": true, "private_key": %q, "short_id": ["abcd0123"]}
    }
  }]
}`, privB64)
	_ = os.WriteFile(inbPath, []byte(inbJSON), 0o600)

	pgBin := filepath.Join(root, "bin", "proxy-guard")
	pgSym := filepath.Join(root, "bin", "pg")
	_ = os.MkdirAll(filepath.Dir(pgBin), 0o755)
	_ = os.WriteFile(pgBin, []byte("old-binary"), 0o755)

	runner = &fullPGFakeRunner{}
	deps = cli.Deps{
		Runner:          runner,
		LookPath:        allToolsPresent,
		PublicIPFunc:    func(context.Context, string) string { return "198.51.100.50" },
		DefaultConfig:   filepath.Join(root, "etc", "proxy-guard", "config.yaml"),
		BinaryPath:      pgBin,
		SymlinkPath:     pgSym,
		SystemdUnitPath: filepath.Join(root, "systemd", "proxy-guard.service"),
		LogrotatePath:   filepath.Join(root, "logrotate", "sing-box"),
		Discover: func() (d cli.Deps) {
			d.Discover.CandidateBinaries = []string{binCore}
			d.Discover.MainConfig = mainCfg
			d.Discover.ConfDir = confDir
			d.Discover.GuardConfigOutput = guardOut
			d.Discover.Env = func(k string) string {
				if k == "SSH_CONNECTION" {
					return "198.51.100.1 12345 198.51.100.50 8086"
				}
				return ""
			}
			return d
		}().Discover,
	}
	return root, deps, runner, inbPath
}

func TestPGShortcutsMinimalRestartEditMenuUpdateAndUninstall(t *testing.T) {
	root, deps, runner, inbPath := setupPGTestWorkspace(t)
	var stdout, stderr bytes.Buffer
	deps.Stdout = &stdout
	deps.Stderr = &stderr

	dataDir := filepath.Join(root, "var", "lib", "proxy-guard")
	logFile := filepath.Join(root, "var", "log", "sing-box", "access.log")

	// 1. `pg install -y --billing-mode out_only --reset-day 20`
	if err := cli.Run(context.Background(), []string{"install", "-y", "--billing-mode", "out_only", "--reset-day", "20", "--data-dir", dataDir, "--log-file", logFile}, deps); err != nil {
		t.Fatalf("pg install -y failed: %v\nstderr: %s", err, stderr.String())
	}

	// 2. `pg a alice bob` (batch add -> must display existing users before & after, restart BOTH services + print vless:// share links)
	runner.resetCalls()
	stdout.Reset()
	if err := cli.Run(context.Background(), []string{"a", "alice", "bob"}, deps); err != nil {
		t.Fatalf("pg a alice bob failed: %v", err)
	}
	if !runner.hasCall("systemctl", "restart", "sing-box") || !runner.hasCall("systemctl", "restart", "proxy-guard") {
		t.Fatalf("expected both sing-box and proxy-guard restarted on user add, calls: %v", runner.calls)
	}
	if !strings.Contains(stdout.String(), "当前现有用户 (1): owner") || !strings.Contains(stdout.String(), "当前现有用户 (3): owner, alice, bob") {
		t.Fatalf("expected existing user list before and after pg a, got:\n%s", stdout.String())
	}
	if !strings.Contains(stdout.String(), "vless://") || !strings.Contains(stdout.String(), "198.51.100.50:443") {
		t.Fatalf("expected vless share URI printed after pg a, got:\n%s", stdout.String())
	}

	// 3. `pg url alice --json` (flags AFTER positional arg!)
	stdout.Reset()
	if err := cli.Run(context.Background(), []string{"url", "alice", "--json"}, deps); err != nil {
		t.Fatalf("pg url alice --json failed: %v", err)
	}
	var obDoc map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &obDoc); err != nil || obDoc["tag"] != "out-alice" {
		t.Fatalf("expected valid sing-box outbound JSON for alice, err=%v got:\n%s", err, stdout.String())
	}

	// 4. `pg r add 中转A 198.51.100.10 --ufw` & `pg tg` -> MUST restart ONLY proxy-guard (ZERO sing-box restart!)
	runner.resetCalls()
	if err := cli.Run(context.Background(), []string{"r", "add", "中转A", "198.51.100.10", "--ufw"}, deps); err != nil {
		t.Fatalf("pg r add failed: %v", err)
	}
	if runner.hasCall("systemctl", "restart", "sing-box") {
		t.Fatalf("pg relay add must NOT restart sing-box! calls: %v", runner.calls)
	}
	if !runner.hasCall("systemctl", "restart", "proxy-guard") {
		t.Fatalf("pg relay add must restart proxy-guard! calls: %v", runner.calls)
	}

	runner.resetCalls()
	stdout.Reset()
	if err := cli.Run(context.Background(), []string{"tg", "--token", "999:TEST_BOT", "--admin", "777001"}, deps); err != nil {
		t.Fatalf("pg tg failed: %v", err)
	}
	if runner.hasCall("systemctl", "restart", "sing-box") || !runner.hasCall("systemctl", "restart", "proxy-guard") {
		t.Fatalf("pg tg must restart ONLY proxy-guard! calls: %v", runner.calls)
	}
	if !strings.Contains(stdout.String(), "现有 TG 管理员名单 (1): 777001") {
		t.Fatalf("expected TG admin list displayed after pg tg, got:\n%s", stdout.String())
	}

	// `pg tg add` and `pg tg del` must show existing TG admin list before & after, and restart ONLY proxy-guard!
	runner.resetCalls()
	stdout.Reset()
	if err := cli.Run(context.Background(), []string{"tg", "add", "777002", "777003"}, deps); err != nil {
		t.Fatalf("pg tg add failed: %v", err)
	}
	if !strings.Contains(stdout.String(), "现有 TG 管理员名单 (1): 777001") || !strings.Contains(stdout.String(), "现有 TG 管理员名单 (3): 777001, 777002, 777003") {
		t.Fatalf("expected before & after TG admin list on pg tg add, got:\n%s", stdout.String())
	}
	if runner.hasCall("systemctl", "restart", "sing-box") || !runner.hasCall("systemctl", "restart", "proxy-guard") {
		t.Fatalf("pg tg add must restart ONLY proxy-guard! calls: %v", runner.calls)
	}

	runner.resetCalls()
	stdout.Reset()
	if err := cli.Run(context.Background(), []string{"tg", "del", "777002"}, deps); err != nil {
		t.Fatalf("pg tg del failed: %v", err)
	}
	if !strings.Contains(stdout.String(), "现有 TG 管理员名单 (3): 777001, 777002, 777003") || !strings.Contains(stdout.String(), "现有 TG 管理员名单 (2): 777001, 777003") {
		t.Fatalf("expected before & after TG admin list on pg tg del, got:\n%s", stdout.String())
	}

	// 5. `pg edit`:
	//    (a) Invalid YAML in interactive mode -> rejected, user chooses "n" -> live config untouched!
	beforeCfg, _ := os.ReadFile(deps.DefaultConfig)
	deps.IsInteractive = func() bool { return true }
	deps.Stdin = strings.NewReader("n\n")
	deps.EditorFunc = func(_ context.Context, tempPath string) error {
		return os.WriteFile(tempPath, []byte("ssh_port: [invalid yaml"), 0o600)
	}
	if err := cli.Run(context.Background(), []string{"e"}, deps); err != nil {
		t.Fatalf("pg e abort after invalid yaml should return nil cleanly, got: %v", err)
	}
	afterAbortCfg, _ := os.ReadFile(deps.DefaultConfig)
	if string(beforeCfg) != string(afterAbortCfg) {
		t.Fatalf("live config.yaml must remain untouched after aborted invalid edit")
	}

	//    (b) Valid non-guard edit (adjusting threshold) -> restarts ONLY proxy-guard!
	runner.resetCalls()
	deps.EditorFunc = func(_ context.Context, tempPath string) error {
		raw, _ := os.ReadFile(tempPath)
		updated := strings.Replace(string(raw), "port25_per_min: 5", "port25_per_min: 9", 1)
		return os.WriteFile(tempPath, []byte(updated), 0o600)
	}
	if err := cli.Run(context.Background(), []string{"edit"}, deps); err != nil {
		t.Fatalf("pg edit valid threshold change failed: %v", err)
	}
	if runner.hasCall("systemctl", "restart", "sing-box") || !runner.hasCall("systemctl", "restart", "proxy-guard") {
		t.Fatalf("pg edit of threshold must restart ONLY proxy-guard! calls: %v", runner.calls)
	}

	//    (c) Changing singbox.log_file in `pg edit` MUST patch main_config log.output, update PG logrotate, and restart sing-box!
	newLogFile := filepath.Join(root, "var", "log", "sing-box", "rotated-access.log")
	runner.resetCalls()
	deps.EditorFunc = func(_ context.Context, tempPath string) error {
		raw, _ := os.ReadFile(tempPath)
		oldEsc := strings.ReplaceAll(logFile, `\`, `\\`)
		newEsc := strings.ReplaceAll(newLogFile, `\`, `\\`)
		updated := strings.Replace(string(raw), logFile, newLogFile, 1)
		if updated == string(raw) {
			updated = strings.Replace(string(raw), oldEsc, newEsc, 1)
		}
		return os.WriteFile(tempPath, []byte(updated), 0o600)
	}
	if err := cli.Run(context.Background(), []string{"edit"}, deps); err != nil {
		t.Fatalf("pg edit changing singbox.log_file failed: %v", err)
	}
	if !runner.hasCall("systemctl", "restart", "sing-box") || !runner.hasCall("systemctl", "restart", "proxy-guard") {
		t.Fatalf("pg edit of singbox.log_file must patch & restart BOTH sing-box and proxy-guard! calls: %v", runner.calls)
	}
	patchedMainAfterEdit, _ := os.ReadFile(deps.Discover.MainConfig)
	if !strings.Contains(string(patchedMainAfterEdit), "rotated-access.log") {
		t.Fatalf("expected sing-box main config log.output updated to rotated-access.log, got:\n%s", string(patchedMainAfterEdit))
	}
	updatedLR, _ := os.ReadFile(deps.LogrotatePath)
	if !strings.Contains(string(updatedLR), "rotated-access.log") {
		t.Fatalf("expected managed logrotate updated to rotated-access.log, got:\n%s", string(updatedLR))
	}

	// 6. Interactive Menu (`pg` with 0 args):
	//    - `1 -> 2`: Add user "menu_user" + temp user -> shows existing user list
	//    - `1 -> 2`: Add temp_del_user, then `1 -> 3`: Delete temp_del_user -> shows existing user list
	//    - `3 -> 2`: Add TG admin 777004, `3 -> 3`: Delete TG admin 777003 -> shows existing TG admin list
	stdout.Reset()
	deps.Stdin = strings.NewReader(strings.Join([]string{
		"1", "2", "menu_user temp_del",
		"1", "3", "temp_del",
		"3", "2", "777004",
		"3", "3", "777003",
		"0",
	}, "\n") + "\n")
	if err := cli.Run(context.Background(), nil, deps); err != nil {
		t.Fatalf("interactive menu failed: %v", err)
	}
	menuOut := stdout.String()
	for _, mustContain := range []string{
		"ProxyGuard 管理面板",
		"当前现有用户 (3): owner, alice, bob",
		"当前现有用户 (5): owner, alice, bob, menu_user, temp_del",
		"当前现有用户 (4): owner, alice, bob, menu_user",
		"现有 TG 管理员名单 (2): 777001, 777003",
		"现有 TG 管理员名单 (3): 777001, 777003, 777004",
		"现有 TG 管理员名单 (2): 777001, 777004",
	} {
		if !strings.Contains(menuOut, mustContain) {
			t.Fatalf("expected interactive menu output to contain %q, got:\n%s", mustContain, menuOut)
		}
	}

	// 7. `pg update`: verify SHA256 validation passes on authentic release and rejects tampered binary!
	origVer := buildinfo.Version
	buildinfo.Version = "v0.1.0"
	t.Cleanup(func() { buildinfo.Version = origVer })

	newBinPayload := []byte("ELF-fake-proxy-guard-v0.2.0-static-binary")
	sum := sha256.Sum256(newBinPayload)
	goodHash := hex.EncodeToString(sum[:])
	tamperedMode := false

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/heylong7/ProxyGuard/releases/latest":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name": "v0.2.0",
				"assets": []map[string]any{
					{"name": "proxy-guard-linux-amd64", "browser_download_url": srv.URL + "/dl/proxy-guard-linux-amd64"},
					{"name": "checksums.txt", "browser_download_url": srv.URL + "/dl/checksums.txt"},
				},
			})
		case "/dl/checksums.txt":
			fmt.Fprintf(w, "%s  proxy-guard-linux-amd64\n", goodHash)
		case "/dl/proxy-guard-linux-amd64":
			if tamperedMode {
				_, _ = w.Write([]byte("CORRUPTED-PAYLOAD"))
				return
			}
			_, _ = w.Write(newBinPayload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	deps.UpdateAPIBase = srv.URL
	deps.UpdateArch = "amd64"

	// Tampered download MUST fail and leave old binary intact
	tamperedMode = true
	if err := cli.Run(context.Background(), []string{"u"}, deps); err == nil || !strings.Contains(err.Error(), "SHA256") {
		t.Fatalf("expected SHA256 mismatch error on tampered release, got: %v", err)
	}
	curBin, _ := os.ReadFile(deps.BinaryPath)
	if string(curBin) != "old-binary" {
		t.Fatalf("binary must not be overwritten when SHA256 fails")
	}

	// Authentic download MUST replace binary and restart proxy-guard
	tamperedMode = false
	runner.resetCalls()
	if err := cli.Run(context.Background(), []string{"u"}, deps); err != nil {
		t.Fatalf("pg u authentic update failed: %v", err)
	}
	curBin, _ = os.ReadFile(deps.BinaryPath)
	if !bytes.Equal(curBin, newBinPayload) || !runner.hasCall("systemctl", "restart", "proxy-guard") {
		t.Fatalf("expected binary atomically updated and proxy-guard restarted")
	}

	// 8. `pg un -y`: customize logrotate beforehand to verify custom admin logrotate is preserved on uninstall!
	customLogrotate := "/var/log/sing-box/*.log {\n    weekly\n    rotate 30\n}\n"
	if err := os.WriteFile(deps.LogrotatePath, []byte(customLogrotate), 0o644); err != nil {
		t.Fatalf("write custom logrotate: %v", err)
	}

	runner.resetCalls()
	if err := cli.Run(context.Background(), []string{"un", "-y"}, deps); err != nil {
		t.Fatalf("pg un -y failed: %v", err)
	}
	survivingLR, err := os.ReadFile(deps.LogrotatePath)
	if err != nil || string(survivingLR) != customLogrotate {
		t.Fatalf("expected customized admin logrotate file preserved on uninstall, err=%v content=%q", err, string(survivingLR))
	}
	if _, err := os.Stat(deps.Discover.GuardConfigOutput); !os.IsNotExist(err) {
		t.Fatalf("expected 00-pg-guard.json removed on uninstall")
	}
	if _, err := os.Stat(deps.DefaultConfig); !os.IsNotExist(err) {
		t.Fatalf("expected /etc/proxy-guard removed on uninstall")
	}
	if _, err := os.Stat(dataDir); !os.IsNotExist(err) {
		t.Fatalf("expected /var/lib/proxy-guard removed on uninstall")
	}
	if _, err := os.Stat(deps.BinaryPath); !os.IsNotExist(err) {
		t.Fatalf("expected /usr/local/bin/proxy-guard removed on uninstall")
	}
	// Crucial check: inbound JSON still retains owner, alice, bob, menu_user!
	survivingInb, err := os.ReadFile(inbPath)
	if err != nil {
		t.Fatalf("inbound file must survive uninstall: %v", err)
	}
	for _, wantUser := range []string{"owner", "alice", "bob", "menu_user"} {
		if !strings.Contains(string(survivingInb), wantUser) {
			t.Fatalf("expected inbound user %q preserved after uninstall, got:\n%s", wantUser, string(survivingInb))
		}
	}
}
