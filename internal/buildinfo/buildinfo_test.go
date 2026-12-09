package buildinfo_test

import (
	"strings"
	"testing"

	"proxy-guard/internal/buildinfo"
)

func TestEffectiveRepoUsesDefaultAndRespectsEnvOverride(t *testing.T) {
	t.Setenv(buildinfo.EnvRepo, "")
	if got := buildinfo.EffectiveRepo(); got != "heylong7/ProxyGuard" {
		t.Fatalf("expected default repo heylong7/ProxyGuard, got %q", got)
	}

	t.Setenv(buildinfo.EnvRepo, "  custom-org/CustomGuard  ")
	if got := buildinfo.EffectiveRepo(); got != "custom-org/CustomGuard" {
		t.Fatalf("expected env override custom-org/CustomGuard, got %q", got)
	}
}

func TestSummaryFormatsVersionAndCommit(t *testing.T) {
	origVer, origCommit := buildinfo.Version, buildinfo.Commit
	t.Cleanup(func() {
		buildinfo.Version = origVer
		buildinfo.Commit = origCommit
	})

	buildinfo.Version = "v0.2.0"
	buildinfo.Commit = "unknown"
	if got := buildinfo.Summary(); got != "proxy-guard v0.2.0" {
		t.Fatalf("unexpected summary without commit: %q", got)
	}

	buildinfo.Commit = "a1b2c3d"
	if got := buildinfo.Summary(); !strings.Contains(got, "v0.2.0") || !strings.Contains(got, "a1b2c3d") {
		t.Fatalf("unexpected summary with commit: %q", got)
	}
}
