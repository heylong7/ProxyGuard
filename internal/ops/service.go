package ops

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"proxy-guard/deploy"
	"proxy-guard/internal/config"
	"proxy-guard/internal/sys"
)

const (
	DefaultConfigPath      = "/etc/proxy-guard/config.yaml"
	DefaultSystemdUnitPath = "/etc/systemd/system/proxy-guard.service"
	DefaultLogrotatePath   = "/etc/logrotate.d/sing-box"
)

// InstallSystemAssets writes the embedded systemd unit and sing-box logrotate
// configuration to their target paths.
func InstallSystemAssets(configPath, logFile, systemdUnitPath, logrotatePath string) error {
	if strings.TrimSpace(configPath) == "" {
		configPath = DefaultConfigPath
	}
	if strings.TrimSpace(logFile) == "" {
		logFile = config.DefaultLogFile
	}
	if strings.TrimSpace(systemdUnitPath) == "" {
		systemdUnitPath = DefaultSystemdUnitPath
	}
	if strings.TrimSpace(logrotatePath) == "" {
		logrotatePath = DefaultLogrotatePath
	}

	unitContent := string(deploy.SystemdUnit)
	if configPath != DefaultConfigPath {
		unitContent = strings.ReplaceAll(unitContent, DefaultConfigPath, configPath)
	}
	if err := os.MkdirAll(filepath.Dir(systemdUnitPath), 0o755); err != nil {
		return fmt.Errorf("create systemd unit dir: %w", err)
	}
	if err := os.WriteFile(systemdUnitPath, []byte(unitContent), 0o644); err != nil {
		return fmt.Errorf("write systemd unit %q: %w", systemdUnitPath, err)
	}

	lrContent := RenderLogrotateTemplate(logFile)
	if err := os.MkdirAll(filepath.Dir(logrotatePath), 0o755); err != nil {
		return fmt.Errorf("create logrotate dir: %w", err)
	}
	if err := os.WriteFile(logrotatePath, []byte(lrContent), 0o644); err != nil {
		return fmt.Errorf("write logrotate config %q: %w", logrotatePath, err)
	}
	return nil
}

// RenderLogrotateTemplate renders ProxyGuard's embedded sing-box logrotate template
// for the given logFile path.
func RenderLogrotateTemplate(logFile string) string {
	if strings.TrimSpace(logFile) == "" {
		logFile = config.DefaultLogFile
	}
	lrContent := string(deploy.SingBoxLogrotate)
	if logFile != config.DefaultLogFile {
		lrContent = strings.ReplaceAll(lrContent, config.DefaultLogFile, logFile)
	}
	return lrContent
}

// IsManagedLogrotateFile reports whether the file at logrotatePath matches
// ProxyGuard's generated logrotate template (so customized admin files are preserved).
func IsManagedLogrotateFile(logrotatePath, configuredLogFile string) bool {
	if strings.TrimSpace(logrotatePath) == "" {
		return false
	}
	raw, err := os.ReadFile(logrotatePath)
	if err != nil {
		return false
	}
	norm := func(s string) string {
		return strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n"))
	}
	actual := norm(string(raw))
	return actual == norm(RenderLogrotateTemplate(configuredLogFile)) ||
		actual == norm(RenderLogrotateTemplate(config.DefaultLogFile))
}

// EnableAndStartServices reloads systemd units, restarts sing-box, enables
// proxy-guard on boot, and restarts proxy-guard to load the latest config.
func EnableAndStartServices(ctx context.Context, runner sys.CommandRunner) error {
	if runner == nil {
		runner = sys.ExecRunner{}
	}
	steps := [][]string{
		{"daemon-reload"},
		{"restart", "sing-box"},
		{"enable", "proxy-guard"},
		{"restart", "proxy-guard"},
	}
	for _, args := range steps {
		if _, stderr, err := runner.Run(ctx, "systemctl", args...); err != nil {
			return fmt.Errorf("systemctl %s failed: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(stderr)))
		}
	}
	return nil
}

// RestartServicesMinimal restarts sing-box ONLY when singBoxChanged is true,
// and always restarts proxy-guard so configuration updates take effect with
// zero unnecessary connection drops.
func RestartServicesMinimal(ctx context.Context, singBoxChanged bool, runner sys.CommandRunner) error {
	if runner == nil {
		runner = sys.ExecRunner{}
	}
	if singBoxChanged {
		if _, stderr, err := runner.Run(ctx, "systemctl", "restart", "sing-box"); err != nil {
			return fmt.Errorf("systemctl restart sing-box failed: %w: %s", err, strings.TrimSpace(string(stderr)))
		}
	}
	if _, stderr, err := runner.Run(ctx, "systemctl", "restart", "proxy-guard"); err != nil {
		return fmt.Errorf("systemctl restart proxy-guard failed: %w: %s", err, strings.TrimSpace(string(stderr)))
	}
	return nil
}

// QueryServiceStatus returns the trimmed `systemctl is-active <unit>` state
// (e.g. "active", "inactive", "failed", or "unknown").
func QueryServiceStatus(ctx context.Context, unit string, runner sys.CommandRunner) string {
	if runner == nil {
		runner = sys.ExecRunner{}
	}
	stdout, _, err := runner.Run(ctx, "systemctl", "is-active", unit)
	state := strings.TrimSpace(string(stdout))
	if state == "" {
		if err != nil {
			return "inactive"
		}
		return "unknown"
	}
	return state
}
