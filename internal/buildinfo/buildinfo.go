package buildinfo

import (
	"fmt"
	"os"
	"strings"
)

const EnvRepo = "PG_REPO"

var (
	Version     = "dev"
	Commit      = "unknown"
	DefaultRepo = "heylong7/ProxyGuard"
)

// EffectiveRepo returns PG_REPO when set to a non-empty value, falling back to DefaultRepo.
func EffectiveRepo() string {
	if v := strings.TrimSpace(os.Getenv(EnvRepo)); v != "" {
		return v
	}
	return DefaultRepo
}

// Summary formats a human-readable version string.
func Summary() string {
	ver := strings.TrimSpace(Version)
	if ver == "" {
		ver = "dev"
	}
	commit := strings.TrimSpace(Commit)
	if commit == "" || commit == "unknown" {
		return fmt.Sprintf("proxy-guard %s", ver)
	}
	return fmt.Sprintf("proxy-guard %s (%s)", ver, commit)
}
