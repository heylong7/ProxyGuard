package ops

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"proxy-guard/internal/app"
	"proxy-guard/internal/blocker"
	"proxy-guard/internal/buildinfo"
	"proxy-guard/internal/config"
	"proxy-guard/internal/singbox"
	"proxy-guard/internal/store"
	"proxy-guard/internal/sys"
)

const (
	DefaultBinaryPath  = "/usr/local/bin/proxy-guard"
	DefaultSymlinkPath = "/usr/local/bin/pg"
	DefaultConfigDir   = "/etc/proxy-guard"
	maxReleaseAssetLen = 128 << 20 // 128 MiB hard cap
)

// UpdateTelegram updates Telegram bot settings in config.yaml and restarts ONLY
// proxy-guard (zero sing-box interruption).
func UpdateTelegram(ctx context.Context, configPath, botToken string, adminIDs []int64, runner sys.CommandRunner) error {
	cfg, err := config.LoadFile(configPath)
	if err != nil {
		return err
	}
	token := strings.TrimSpace(botToken)
	if token == "" {
		cfg.Telegram = config.TelegramConfig{}
	} else {
		if len(adminIDs) == 0 {
			return errors.New("telegram admin_ids must not be empty when bot_token is configured")
		}
		cfg.Telegram = config.TelegramConfig{
			BotToken: token,
			AdminIDs: append([]int64(nil), adminIDs...),
		}
	}
	if err := config.SaveFile(configPath, cfg); err != nil {
		return err
	}
	return RestartServicesMinimal(ctx, false, runner)
}

// AddTelegramAdmins appends one or more numeric Telegram admin IDs (optionally
// setting or updating botTokenOpt if non-empty), persists config.yaml, and
// restarts ONLY proxy-guard.
func AddTelegramAdmins(ctx context.Context, configPath, botTokenOpt string, addIDs []int64, runner sys.CommandRunner) ([]int64, error) {
	if len(addIDs) == 0 {
		return nil, errors.New("至少需要填写一个要添加的管理员数字 ID")
	}
	for _, id := range addIDs {
		if id <= 0 {
			return nil, fmt.Errorf("无效的管理员数字 ID %d (必须为正整数)", id)
		}
	}
	cfg, err := config.LoadFile(configPath)
	if err != nil {
		return nil, err
	}
	if tok := strings.TrimSpace(botTokenOpt); tok != "" {
		cfg.Telegram.BotToken = tok
	}
	if strings.TrimSpace(cfg.Telegram.BotToken) == "" {
		return nil, errors.New("尚未配置 Telegram Bot Token，请先设置 Bot Token")
	}
	for _, id := range addIDs {
		if !slices.Contains(cfg.Telegram.AdminIDs, id) {
			cfg.Telegram.AdminIDs = append(cfg.Telegram.AdminIDs, id)
		}
	}
	if err := config.SaveFile(configPath, cfg); err != nil {
		return nil, err
	}
	if err := RestartServicesMinimal(ctx, false, runner); err != nil {
		return nil, err
	}
	return append([]int64(nil), cfg.Telegram.AdminIDs...), nil
}

// RemoveTelegramAdmins removes one or more numeric Telegram admin IDs from
// config.yaml, ensuring at least one admin ID remains while BotToken is active,
// and restarts ONLY proxy-guard.
func RemoveTelegramAdmins(ctx context.Context, configPath string, removeIDs []int64, runner sys.CommandRunner) ([]int64, error) {
	if len(removeIDs) == 0 {
		return nil, errors.New("至少需要填写一个要删除的管理员数字 ID")
	}
	cfg, err := config.LoadFile(configPath)
	if err != nil {
		return nil, err
	}
	if len(cfg.Telegram.AdminIDs) == 0 {
		return nil, errors.New("当前未配置任何 Telegram 管理员 ID")
	}
	for _, id := range removeIDs {
		if !slices.Contains(cfg.Telegram.AdminIDs, id) {
			return nil, fmt.Errorf("管理员 ID %d 不在当前 TG 名单中 (%s)", id, FormatAdminIDs(cfg.Telegram.AdminIDs))
		}
	}
	var remaining []int64
	for _, id := range cfg.Telegram.AdminIDs {
		if !slices.Contains(removeIDs, id) {
			remaining = append(remaining, id)
		}
	}
	if strings.TrimSpace(cfg.Telegram.BotToken) != "" && len(remaining) == 0 {
		return nil, errors.New("已启用 Bot Token 时至少需要保留 1 个管理员 ID（如需停用 Telegram 推送请执行 pg tg clear）")
	}
	cfg.Telegram.AdminIDs = remaining
	if err := config.SaveFile(configPath, cfg); err != nil {
		return nil, err
	}
	if err := RestartServicesMinimal(ctx, false, runner); err != nil {
		return nil, err
	}
	return append([]int64(nil), cfg.Telegram.AdminIDs...), nil
}

// MaskBotToken returns a safe summary of a Telegram Bot Token without exposing secrets.
func MaskBotToken(token string) string {
	tok := strings.TrimSpace(token)
	if tok == "" {
		return "未配置"
	}
	if prefix, secret, ok := strings.Cut(tok, ":"); ok && prefix != "" {
		if len(secret) > 3 {
			return fmt.Sprintf("已配置 (%s:%s***)", prefix, secret[:3])
		}
		return fmt.Sprintf("已配置 (%s:***)", prefix)
	}
	if len(tok) > 6 {
		return fmt.Sprintf("已配置 (%s***)", tok[:3])
	}
	return "已配置 (***)"
}

// FormatAdminIDs renders a human-readable comma-separated list of Telegram admin IDs.
func FormatAdminIDs(ids []int64) string {
	if len(ids) == 0 {
		return "(无)"
	}
	parts := make([]string, 0, len(ids))
	for _, id := range ids {
		parts = append(parts, strconv.FormatInt(id, 10))
	}
	return strings.Join(parts, ", ")
}

type EditOptions struct {
	ConfigPath     string
	LogrotatePath  string
	NonInteractive bool
	Stdin          io.Reader
	Stdout         io.Writer
	EditorFunc     func(ctx context.Context, tempPath string) error
	Runner         sys.CommandRunner
}

type EditResult struct {
	Changed        bool
	SingBoxChanged bool
}

// EditConfig copies config.yaml to a secure 0600 temporary file, invokes the
// editor, validates syntax + sing-box guard invariants before replacing the live
// config, and triggers minimal-impact service restart.
func EditConfig(ctx context.Context, opts EditOptions) (*EditResult, error) {
	if strings.TrimSpace(opts.ConfigPath) == "" {
		opts.ConfigPath = DefaultConfigPath
	}
	if opts.Stdin == nil {
		opts.Stdin = strings.NewReader("")
	}
	if opts.Stdout == nil {
		opts.Stdout = io.Discard
	}
	if opts.Runner == nil {
		opts.Runner = sys.ExecRunner{}
	}
	if opts.EditorFunc == nil {
		opts.EditorFunc = launchSystemEditor
	}

	origRaw, err := os.ReadFile(opts.ConfigPath)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", opts.ConfigPath, err)
	}
	oldCfg, err := config.Parse(origRaw)
	if err != nil {
		return nil, fmt.Errorf("current config invalid: %w", err)
	}
	oldGuardRaw, _, _, err := singbox.GenerateGuardConfig(oldCfg)
	if err != nil {
		return nil, err
	}

	tmp, err := os.CreateTemp("", "pg-edit-*.yaml")
	if err != nil {
		return nil, fmt.Errorf("create temp edit file: %w", err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if _, err := tmp.Write(origRaw); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	_ = os.Chmod(tmpPath, 0o600)

	reader := bufio.NewReader(opts.Stdin)
	for {
		if err := opts.EditorFunc(ctx, tmpPath); err != nil {
			return nil, fmt.Errorf("editor exited with error: %w", err)
		}

		editedRaw, err := os.ReadFile(tmpPath)
		if err != nil {
			return nil, fmt.Errorf("read edited temp file: %w", err)
		}
		if bytes.Equal(bytes.TrimSpace(origRaw), bytes.TrimSpace(editedRaw)) {
			fmt.Fprintln(opts.Stdout, "配置未发生变更。")
			return &EditResult{Changed: false}, nil
		}

		newCfg, parseErr := config.Parse(editedRaw)
		if parseErr != nil {
			if opts.NonInteractive {
				return nil, parseErr
			}
			fmt.Fprintf(opts.Stdout, "! 配置校验失败: %v\n是否继续重新编辑？(选 n 将放弃本次修改，原线上配置不受影响) [Y/n]: ", parseErr)
			ans, eof := readTrimmedLine(reader)
			if eof || strings.EqualFold(ans, "n") || strings.EqualFold(ans, "no") {
				fmt.Fprintln(opts.Stdout, "已放弃修改，原配置保持不变。")
				return &EditResult{Changed: false}, nil
			}
			continue
		}

		newGuardRaw, _, _, err := singbox.GenerateGuardConfig(newCfg)
		if err != nil {
			return nil, err
		}
		guardChanged := !bytes.Equal(oldGuardRaw, newGuardRaw)
		singBoxScopeChanged := guardChanged || singBoxSettingsAffectCore(oldCfg, newCfg)
		singBoxRestartNeeded := false

		if singBoxScopeChanged {
			patchRep, patchErr := singbox.PatchAndApplyGuard(ctx, newCfg, opts.Runner)
			if patchErr != nil {
				if opts.NonInteractive {
					return nil, patchErr
				}
				fmt.Fprintf(opts.Stdout, "! sing-box 合并校验失败: %v\n是否继续重新编辑？[Y/n]: ", patchErr)
				ans, eof := readTrimmedLine(reader)
				if eof || strings.EqualFold(ans, "n") || strings.EqualFold(ans, "no") {
					fmt.Fprintln(opts.Stdout, "已放弃修改，原配置保持不变。")
					return &EditResult{Changed: false}, nil
				}
				continue
			}
			singBoxRestartNeeded = guardChanged || patchRep.SingBoxChanged
			if patchRep.SecretGenerated && newCfg.ClashAPI.Secret == "" {
				newCfg.ClashAPI.Secret = patchRep.ClashSecret
				editedRaw, err = config.Marshal(newCfg)
				if err != nil {
					return nil, err
				}
			}
			// Keep managed logrotate file aligned when singbox.log_file changes.
			lrPath := strings.TrimSpace(opts.LogrotatePath)
			if lrPath == "" {
				lrPath = DefaultLogrotatePath
			}
			if newCfg.SingBox.LogSource == config.LogSourceFile &&
				filepath.Clean(oldCfg.SingBox.LogFile) != filepath.Clean(newCfg.SingBox.LogFile) &&
				IsManagedLogrotateFile(lrPath, oldCfg.SingBox.LogFile) {
				_ = os.WriteFile(lrPath, []byte(RenderLogrotateTemplate(newCfg.SingBox.LogFile)), 0o644)
			}
		}

		// Atomically write validated bytes preserving user's YAML comments when possible.
		if err := writeValidatedRawConfig(opts.ConfigPath, editedRaw); err != nil {
			return nil, err
		}
		if err := RestartServicesMinimal(ctx, singBoxRestartNeeded, opts.Runner); err != nil {
			return nil, err
		}
		return &EditResult{
			Changed:        true,
			SingBoxChanged: singBoxRestartNeeded,
		}, nil
	}
}

func singBoxSettingsAffectCore(a, b *config.Config) bool {
	return a.SingBox.LogSource != b.SingBox.LogSource ||
		filepath.Clean(a.SingBox.LogFile) != filepath.Clean(b.SingBox.LogFile) ||
		filepath.Clean(a.SingBox.MainConfig) != filepath.Clean(b.SingBox.MainConfig) ||
		filepath.Clean(a.SingBox.ConfDir) != filepath.Clean(b.SingBox.ConfDir) ||
		filepath.Clean(a.SingBox.GuardConfigOutput) != filepath.Clean(b.SingBox.GuardConfigOutput)
}

func writeValidatedRawConfig(path string, raw []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".config-edit-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func launchSystemEditor(ctx context.Context, path string) error {
	var candidates []string
	if v := strings.TrimSpace(os.Getenv("VISUAL")); v != "" {
		candidates = append(candidates, v)
	}
	if e := strings.TrimSpace(os.Getenv("EDITOR")); e != "" {
		candidates = append(candidates, e)
	}
	candidates = append(candidates, "nano", "vi")

	var editorBin string
	for _, c := range candidates {
		if p, err := exec.LookPath(c); err == nil {
			editorBin = p
			break
		}
	}
	if editorBin == "" {
		return errors.New("no text editor found (set $EDITOR or install nano/vi)")
	}

	cmd := exec.CommandContext(ctx, editorBin, path)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

type FixOptions struct {
	ConfigPath      string
	SystemdUnitPath string
	LogrotatePath   string
	Discover        singbox.DiscoverOptions
	Stdout          io.Writer
	Stderr          io.Writer
	Runner          sys.CommandRunner
	LookPath        func(string) (string, error)
}

// RunFix re-scans sing-box inbounds/version/ports, repairs sing-box log & route
// compatibility, regenerates 00-pg-guard.json, refreshes systemd/logrotate assets,
// verifies preflight, and restarts affected services.
func RunFix(ctx context.Context, opts FixOptions) error {
	if strings.TrimSpace(opts.ConfigPath) == "" {
		opts.ConfigPath = DefaultConfigPath
	}
	if opts.Stdout == nil {
		opts.Stdout = io.Discard
	}
	if opts.Stderr == nil {
		opts.Stderr = io.Discard
	}
	if opts.Runner == nil {
		opts.Runner = sys.ExecRunner{}
	}
	if opts.LookPath == nil {
		opts.LookPath = exec.LookPath
	}

	cfg, err := config.LoadFile(opts.ConfigPath)
	if err != nil {
		return err
	}

	disc := opts.Discover
	if len(disc.CandidateBinaries) == 0 && strings.TrimSpace(cfg.SingBox.Binary) != "" {
		disc.CandidateBinaries = []string{cfg.SingBox.Binary, singbox.Default233BoyBinary}
	}
	if disc.MainConfig == "" {
		disc.MainConfig = cfg.SingBox.MainConfig
	}
	if disc.ConfDir == "" {
		disc.ConfDir = cfg.SingBox.ConfDir
	}
	if disc.GuardConfigOutput == "" {
		disc.GuardConfigOutput = cfg.SingBox.GuardConfigOutput
	}
	disc.Runner = opts.Runner
	disc.LookPath = opts.LookPath

	env, err := singbox.DiscoverEnvironment(ctx, disc)
	if err != nil {
		return err
	}
	cfg.SingBox.Binary = env.Binary
	cfg.SingBox.VersionPin = env.SingBoxVersion.String()
	cfg.ProxyPorts = mergePortsExcludingSSH(cfg.ProxyPorts, env.ProxyPorts, cfg.SSHPort)

	patchRep, err := singbox.PatchAndApplyGuard(ctx, cfg, opts.Runner)
	if err != nil {
		return err
	}
	if patchRep.SecretGenerated {
		cfg.ClashAPI.Secret = patchRep.ClashSecret
	}
	if err := config.SaveFile(opts.ConfigPath, cfg); err != nil {
		return err
	}

	if err := InstallSystemAssets(opts.ConfigPath, cfg.SingBox.LogFile, opts.SystemdUnitPath, opts.LogrotatePath); err != nil {
		return err
	}

	res, err := singbox.RunPreflight(ctx, cfg, opts.Runner, opts.LookPath)
	if err != nil {
		return err
	}
	for _, w := range res.Warnings {
		fmt.Fprintf(opts.Stderr, "warning: %s\n", w)
	}

	if _, _, err := opts.Runner.Run(ctx, "systemctl", "daemon-reload"); err != nil {
		return fmt.Errorf("systemctl daemon-reload failed: %w", err)
	}
	if err := RestartServicesMinimal(ctx, patchRep.SingBoxChanged, opts.Runner); err != nil {
		return err
	}
	fmt.Fprintf(opts.Stdout, "✓ 修复与预检通过 (sing-box v%s)\n", res.SingBoxVersion)
	return nil
}

func mergePortsExcludingSSH(a, b []config.ProxyPort, sshPort int) []config.ProxyPort {
	seen := make(map[config.ProxyPort]struct{})
	var out []config.ProxyPort
	for _, list := range [][]config.ProxyPort{a, b} {
		for _, pp := range list {
			if pp.Port == sshPort || pp.Port < 1 || pp.Port > 65535 {
				continue
			}
			if _, ok := seen[pp]; !ok {
				seen[pp] = struct{}{}
				out = append(out, pp)
			}
		}
	}
	return out
}

type UpdateOptions struct {
	Repo          string
	TargetVersion string
	APIBaseURL    string
	Arch          string
	BinaryPath    string
	SymlinkPath   string
	HTTPClient    *http.Client
	Stdout        io.Writer
	Runner        sys.CommandRunner
	SkipRestart   bool
}

type UpdateResult struct {
	PreviousVersion string
	UpdatedVersion  string
	AssetName       string
	SHA256          string
	AlreadyUpToDate bool
}

type githubRelease struct {
	TagName string `json:"tag_name"`
	Assets  []struct {
		Name               string `json:"name"`
		BrowserDownloadURL string `json:"browser_download_url"`
	} `json:"assets"`
}

// RunSelfUpdate fetches the latest (or pinned) release from GitHub Releases,
// verifies its SHA256 against checksums.txt, atomically replaces the installed
// binary, ensures the `pg` symlink, and restarts proxy-guard.service.
func RunSelfUpdate(ctx context.Context, opts UpdateOptions) (*UpdateResult, error) {
	repo := strings.TrimSpace(opts.Repo)
	if repo == "" {
		repo = buildinfo.EffectiveRepo()
	}
	apiBase := strings.TrimRight(strings.TrimSpace(opts.APIBaseURL), "/")
	if apiBase == "" {
		apiBase = "https://api.github.com"
	}
	arch := strings.TrimSpace(opts.Arch)
	if arch == "" {
		arch = runtime.GOARCH
	}
	switch arch {
	case "amd64", "arm64":
	default:
		return nil, fmt.Errorf("unsupported CPU architecture %q (supported: amd64, arm64)", arch)
	}
	binPath := strings.TrimSpace(opts.BinaryPath)
	if binPath == "" {
		binPath = DefaultBinaryPath
	}
	symPath := strings.TrimSpace(opts.SymlinkPath)
	if symPath == "" {
		symPath = DefaultSymlinkPath
	}
	if opts.Stdout == nil {
		opts.Stdout = io.Discard
	}
	if opts.Runner == nil {
		opts.Runner = sys.ExecRunner{}
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 60 * time.Second}
	}

	target := strings.TrimSpace(opts.TargetVersion)
	var relURL string
	if target == "" || strings.EqualFold(target, "latest") {
		relURL = fmt.Sprintf("%s/repos/%s/releases/latest", apiBase, repo)
	} else {
		if !strings.HasPrefix(target, "v") {
			target = "v" + target
		}
		relURL = fmt.Sprintf("%s/repos/%s/releases/tags/%s", apiBase, repo, target)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, relURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "ProxyGuard-Updater")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch release metadata: %w", err)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	_ = resp.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("read release metadata: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub release API returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var rel githubRelease
	if err := json.Unmarshal(body, &rel); err != nil {
		return nil, fmt.Errorf("parse release metadata: %w", err)
	}
	if strings.TrimSpace(rel.TagName) == "" {
		return nil, errors.New("release metadata missing tag_name")
	}

	curVer := strings.TrimSpace(buildinfo.Version)
	if opts.TargetVersion == "" && curVer != "" && curVer != "dev" && strings.TrimPrefix(curVer, "v") == strings.TrimPrefix(rel.TagName, "v") {
		fmt.Fprintf(opts.Stdout, "当前已是最新版本 (%s)。\n", rel.TagName)
		return &UpdateResult{
			PreviousVersion: curVer,
			UpdatedVersion:  rel.TagName,
			AlreadyUpToDate: true,
		}, nil
	}

	wantAsset := fmt.Sprintf("proxy-guard-linux-%s", arch)
	var binURL, checksumURL string
	for _, a := range rel.Assets {
		switch a.Name {
		case wantAsset:
			binURL = a.BrowserDownloadURL
		case "checksums.txt":
			checksumURL = a.BrowserDownloadURL
		}
	}
	if binURL == "" {
		return nil, fmt.Errorf("release %s missing binary asset %q", rel.TagName, wantAsset)
	}
	if checksumURL == "" {
		return nil, fmt.Errorf("release %s missing checksums.txt for SHA256 verification", rel.TagName)
	}

	checksumRaw, err := downloadBytes(ctx, client, checksumURL, 1<<20)
	if err != nil {
		return nil, fmt.Errorf("download checksums.txt: %w", err)
	}
	expectedHash, err := parseAssetSHA256(string(checksumRaw), wantAsset)
	if err != nil {
		return nil, err
	}

	if err := os.MkdirAll(filepath.Dir(binPath), 0o755); err != nil {
		return nil, fmt.Errorf("create binary dir: %w", err)
	}
	tmpBin, err := os.CreateTemp(filepath.Dir(binPath), ".proxy-guard-update-*.tmp")
	if err != nil {
		return nil, fmt.Errorf("create temp binary: %w", err)
	}
	tmpBinPath := tmpBin.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpBinPath)
		}
	}()

	actualHash, err := downloadAndHashToFile(ctx, client, binURL, tmpBin)
	_ = tmpBin.Close()
	if err != nil {
		return nil, fmt.Errorf("download %s: %w", wantAsset, err)
	}
	if !strings.EqualFold(actualHash, expectedHash) {
		return nil, fmt.Errorf("SHA256 verification failed for %s: expected %s, got %s", wantAsset, expectedHash, actualHash)
	}

	if err := os.Chmod(tmpBinPath, 0o755); err != nil {
		return nil, fmt.Errorf("chmod updated binary: %w", err)
	}
	if err := os.Rename(tmpBinPath, binPath); err != nil {
		return nil, fmt.Errorf("atomically replace %s: %w", binPath, err)
	}
	cleanupTmp = false

	ensureShortSymlink(binPath, symPath)

	if !opts.SkipRestart {
		if _, stderr, err := opts.Runner.Run(ctx, "systemctl", "restart", "proxy-guard"); err != nil {
			return nil, fmt.Errorf("restart proxy-guard after update: %w: %s", err, strings.TrimSpace(string(stderr)))
		}
	}

	fmt.Fprintf(opts.Stdout, "✓ 已升级到 %s (SHA256: %s)\n", rel.TagName, actualHash[:12])
	return &UpdateResult{
		PreviousVersion: curVer,
		UpdatedVersion:  rel.TagName,
		AssetName:       wantAsset,
		SHA256:          actualHash,
	}, nil
}

func downloadBytes(ctx context.Context, client *http.Client, url string, maxBytes int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxBytes))
}

func downloadAndHashToFile(ctx context.Context, client *http.Client, url string, dst *os.File) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	hasher := sha256.New()
	limited := io.LimitReader(resp.Body, maxReleaseAssetLen+1)
	written, err := io.Copy(io.MultiWriter(dst, hasher), limited)
	if err != nil {
		return "", err
	}
	if written > maxReleaseAssetLen {
		return "", fmt.Errorf("release binary exceeds %d bytes safety cap", maxReleaseAssetLen)
	}
	if written == 0 {
		return "", errors.New("downloaded binary is empty")
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

func parseAssetSHA256(checksumsContent, wantAsset string) (string, error) {
	for _, line := range strings.Split(checksumsContent, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		sum := strings.TrimSpace(fields[0])
		name := strings.TrimPrefix(strings.TrimSpace(fields[len(fields)-1]), "*")
		name = filepath.Base(name)
		if name == wantAsset {
			if len(sum) != 64 {
				return "", fmt.Errorf("invalid SHA256 digest %q for %s", sum, wantAsset)
			}
			if _, err := hex.DecodeString(sum); err != nil {
				return "", fmt.Errorf("non-hex SHA256 digest %q for %s", sum, wantAsset)
			}
			return strings.ToLower(sum), nil
		}
	}
	return "", fmt.Errorf("asset %q not found in checksums.txt", wantAsset)
}

func ensureShortSymlink(targetBin, symPath string) {
	if symPath == "" || filepath.Clean(targetBin) == filepath.Clean(symPath) {
		return
	}
	_ = os.MkdirAll(filepath.Dir(symPath), 0o755)
	if cur, err := os.Readlink(symPath); err == nil && filepath.Clean(cur) == filepath.Clean(targetBin) {
		return
	}
	tmpSym := symPath + ".tmp"
	_ = os.Remove(tmpSym)
	if err := os.Symlink(targetBin, tmpSym); err == nil {
		if err := os.Rename(tmpSym, symPath); err != nil {
			_ = os.Remove(tmpSym)
		}
	}
}

type UninstallOptions struct {
	ConfigPath      string
	ConfigDir       string
	DataDir         string
	SystemdUnitPath string
	LogrotatePath   string
	BinaryPath      string
	SymlinkPath     string
	FallbackSingBox singbox.DiscoverOptions
	AssumeYes       bool
	Stdin           io.Reader
	Stdout          io.Writer
	Runner          sys.CommandRunner
}

var ErrUninstallAborted = errors.New("uninstall canceled by user")

// RunUninstall detaches 00-pg-guard.json while preserving 100% of existing
// sing-box inbound multi-user credentials without traffic interruption, cleans
// managed UFW/TC rules, stops systemd service, and wipes ProxyGuard files.
func RunUninstall(ctx context.Context, opts UninstallOptions) error {
	if strings.TrimSpace(opts.ConfigPath) == "" {
		opts.ConfigPath = DefaultConfigPath
	}
	if strings.TrimSpace(opts.ConfigDir) == "" {
		opts.ConfigDir = filepath.Dir(opts.ConfigPath)
	}
	if strings.TrimSpace(opts.SystemdUnitPath) == "" {
		opts.SystemdUnitPath = DefaultSystemdUnitPath
	}
	if strings.TrimSpace(opts.LogrotatePath) == "" {
		opts.LogrotatePath = DefaultLogrotatePath
	}
	if strings.TrimSpace(opts.BinaryPath) == "" {
		opts.BinaryPath = DefaultBinaryPath
	}
	if strings.TrimSpace(opts.SymlinkPath) == "" {
		opts.SymlinkPath = DefaultSymlinkPath
	}
	if opts.Stdin == nil {
		opts.Stdin = strings.NewReader("")
	}
	if opts.Stdout == nil {
		opts.Stdout = io.Discard
	}
	if opts.Runner == nil {
		opts.Runner = sys.ExecRunner{}
	}

	if !opts.AssumeYes {
		fmt.Fprint(opts.Stdout, "确认彻底卸载 ProxyGuard 并删除 /etc/proxy-guard 与历史流量数据库？(现有 sing-box 入站多用户不会中断) [y/N]: ")
		r := bufio.NewReader(opts.Stdin)
		ans, _ := readTrimmedLine(r)
		if !isYesAnswer(ans) {
			fmt.Fprintln(opts.Stdout, "已取消卸载。")
			return ErrUninstallAborted
		}
	}

	cfg := loadOrSynthesizeUninstallConfig(opts)
	dataDir := strings.TrimSpace(opts.DataDir)
	if dataDir == "" {
		dataDir = cfg.DataDir
	}

	// 1. Validate & detach 00-pg-guard.json FIRST so if sing-box check fails we don't half-destroy the system.
	if _, err := os.Stat(cfg.SingBox.MainConfig); err == nil {
		if err := singbox.DetachGuardFromSingBox(ctx, cfg, opts.Runner); err != nil {
			return fmt.Errorf("detach guard from sing-box failed: %w", err)
		}
		if _, stderr, err := opts.Runner.Run(ctx, "systemctl", "restart", "sing-box"); err != nil {
			return fmt.Errorf("restart sing-box after guard detach failed: %w: %s", err, strings.TrimSpace(string(stderr)))
		}
	}

	// 2. Stop & disable proxy-guard systemd service.
	_, _, _ = opts.Runner.Run(ctx, "systemctl", "stop", "proxy-guard")
	_, _, _ = opts.Runner.Run(ctx, "systemctl", "disable", "proxy-guard")
	_ = os.Remove(opts.SystemdUnitPath)
	_, _, _ = opts.Runner.Run(ctx, "systemctl", "daemon-reload")

	// 3. Clean managed UFW (`pg-ipblock` + `pg-relay`) and ProxyGuard-owned TC qdiscs.
	_ = blocker.PurgeAllManagedUFWRules(ctx, cfg.SSHPort, opts.Runner)
	hasPGTCLimits := len(cfg.TC.Limits) > 0 || hasPersistedTCLimits(ctx, dataDir)
	blocker.ClearManagedTCQdiscs(ctx, cfg.WANInterface, cfg.TC.IFBDevice, hasPGTCLimits, opts.Runner)

	// 4. Remove logrotate config (ONLY if untouched PG template), config dir, data dir, symlink, and binary.
	if IsManagedLogrotateFile(opts.LogrotatePath, cfg.SingBox.LogFile) {
		_ = os.Remove(opts.LogrotatePath)
	}
	if strings.TrimSpace(opts.ConfigDir) != "" && opts.ConfigDir != "/" && opts.ConfigDir != "." {
		_ = os.RemoveAll(opts.ConfigDir)
	}
	if strings.TrimSpace(dataDir) != "" && dataDir != "/" && dataDir != "." {
		_ = os.RemoveAll(dataDir)
	}
	_ = os.Remove(opts.SymlinkPath)
	_ = os.Remove(opts.BinaryPath)

	fmt.Fprintln(opts.Stdout, "✓ ProxyGuard 已彻底卸载（sing-box 多用户入站已保留并继续正常转发）。")
	return nil
}

func hasPersistedTCLimits(ctx context.Context, dataDir string) bool {
	if strings.TrimSpace(dataDir) == "" {
		return false
	}
	dbPath := filepath.Join(dataDir, app.DBFileName)
	if _, err := os.Stat(dbPath); err != nil {
		return false
	}
	st, err := store.Open(dbPath)
	if err != nil {
		return false
	}
	defer st.Close()
	limits, err := st.ListTCLimits(ctx)
	return err == nil && len(limits) > 0
}

func loadOrSynthesizeUninstallConfig(opts UninstallOptions) *config.Config {
	if cfg, err := config.LoadFile(opts.ConfigPath); err == nil {
		return cfg
	}
	mainCfg := opts.FallbackSingBox.MainConfig
	if mainCfg == "" {
		mainCfg = singbox.DefaultMainConfigPath
	}
	confDir := opts.FallbackSingBox.ConfDir
	if confDir == "" {
		confDir = singbox.DefaultConfDirPath
	}
	guardOut := opts.FallbackSingBox.GuardConfigOutput
	if guardOut == "" {
		guardOut = singbox.DefaultGuardOutputPath
	}
	bin := singbox.Default233BoyBinary
	if len(opts.FallbackSingBox.CandidateBinaries) > 0 && opts.FallbackSingBox.CandidateBinaries[0] != "" {
		bin = opts.FallbackSingBox.CandidateBinaries[0]
	} else if _, err := os.Stat(bin); err != nil {
		bin = "sing-box"
	}
	dataDir := opts.DataDir
	if dataDir == "" {
		dataDir = config.DefaultDataDir
	}
	return &config.Config{
		DataDir:      dataDir,
		WANInterface: "eth0",
		SSHPort:      singbox.DetectSSHPort(opts.FallbackSingBox.Env, opts.FallbackSingBox.SSHConfigPath, opts.FallbackSingBox.SSHConfigDir),
		SingBox: config.SingBoxConfig{
			Binary:            bin,
			MainConfig:        mainCfg,
			ConfDir:           confDir,
			GuardConfigOutput: guardOut,
		},
		TC: config.TCConfig{IFBDevice: "ifb0"},
	}
}
