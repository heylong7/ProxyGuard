package singbox

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"proxy-guard/internal/config"
	"proxy-guard/internal/sys"
)

const initialBackupDirName = "singbox-backup-initial"

type PatchReport struct {
	BackupDir       string
	BackupCreated   bool
	PatchedFiles    []string
	GuardConfigPath string
	ClashSecret     string
	SecretGenerated bool
	SingBoxChanged  bool
}

// InitialBackupDir returns the directory where the pre-ProxyGuard sing-box
// configuration snapshot is preserved.
func InitialBackupDir(dataDir string) string {
	return filepath.Join(dataDir, initialBackupDirName)
}

// PatchAndApplyGuard backs up the initial sing-box configs once, patches log,
// route ordering, and deprecated 1.13 fields in a temporary staging directory,
// validates the result with `sing-box check` and `VerifyMerged`, and atomically
// writes changed files to disk.
func PatchAndApplyGuard(ctx context.Context, cfg *config.Config, runner sys.CommandRunner) (*PatchReport, error) {
	return PatchAndApplyGuardWithOverrides(ctx, cfg, nil, runner)
}

// PatchAndApplyGuardWithOverrides behaves like PatchAndApplyGuard while applying
// optional in-memory JSON file contents (such as newly named inbound users)
// AFTER capturing the untouched initial backup and inside the validated staging
// transaction, so validation failure leaves live disk files 100% untouched.
func PatchAndApplyGuardWithOverrides(ctx context.Context, cfg *config.Config, fileOverrides map[string][]byte, runner sys.CommandRunner) (*PatchReport, error) {
	if runner == nil {
		runner = sys.ExecRunner{}
	}

	overrides := make(map[string][]byte, len(fileOverrides))
	for k, v := range fileOverrides {
		overrides[filepath.Clean(k)] = v
	}

	backupDir, backupCreated, err := ensureInitialSingBoxBackup(cfg)
	if err != nil {
		return nil, err
	}
	rollbackInitialBackup := func() {
		if backupCreated {
			_ = os.RemoveAll(backupDir)
		}
	}

	mainRaw, err := os.ReadFile(cfg.SingBox.MainConfig)
	if err != nil {
		rollbackInitialBackup()
		return nil, fmt.Errorf("read sing-box main config %q: %w", cfg.SingBox.MainConfig, err)
	}
	mainInputRaw := mainRaw
	if ov, ok := overrides[filepath.Clean(cfg.SingBox.MainConfig)]; ok {
		mainInputRaw = ov
	}
	var mainDoc map[string]any
	if err := json.Unmarshal(mainInputRaw, &mainDoc); err != nil {
		rollbackInitialBackup()
		return nil, fmt.Errorf("parse sing-box main config %q: %w", cfg.SingBox.MainConfig, err)
	}
	if mainDoc == nil {
		mainDoc = make(map[string]any)
	}

	cleanGuard := filepath.Clean(cfg.SingBox.GuardConfigOutput)
	entries, err := os.ReadDir(cfg.SingBox.ConfDir)
	if err != nil {
		rollbackInitialBackup()
		return nil, fmt.Errorf("read sing-box conf_dir %q: %w", cfg.SingBox.ConfDir, err)
	}

	type confEntry struct {
		name    string
		dstPath string
		origRaw []byte
		doc     map[string]any
	}
	var confDocs []confEntry
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		full := filepath.Join(cfg.SingBox.ConfDir, e.Name())
		cleanFull := filepath.Clean(full)
		if cleanFull == cleanGuard {
			continue
		}
		raw, err := os.ReadFile(full)
		if err != nil {
			rollbackInitialBackup()
			return nil, fmt.Errorf("read sing-box config %q: %w", full, err)
		}
		inputRaw := raw
		if ov, ok := overrides[cleanFull]; ok {
			inputRaw = ov
		}
		var doc map[string]any
		if err := json.Unmarshal(inputRaw, &doc); err != nil {
			rollbackInitialBackup()
			return nil, fmt.Errorf("parse sing-box config %q: %w", full, err)
		}
		if doc == nil {
			doc = make(map[string]any)
		}
		confDocs = append(confDocs, confEntry{
			name:    e.Name(),
			dstPath: full,
			origRaw: raw,
			doc:     doc,
		})
	}
	sort.Slice(confDocs, func(i, j int) bool { return confDocs[i].name < confDocs[j].name })

	removedOutboundTags := make(map[string]struct{})
	confHasDirect := false

	// 1. Clean deprecated 1.13 fields & deprecated special outbounds across main + conf files.
	stripDeprecatedFromDoc(mainDoc, removedOutboundTags)
	for i := range confDocs {
		stripDeprecatedFromDoc(confDocs[i].doc, removedOutboundTags)
		if docHasOutboundTag(confDocs[i].doc, DirectOutboundTag) {
			confHasDirect = true
		}
	}

	// 2. Patch main_config log section.
	patchMainLogSection(mainDoc, cfg)

	// 3. Remove route.rules from main_config so they cannot precede 00-pg-guard.json
	//    during `sing-box merge` and shadow sniff / guardrails / auth_user selectors.
	if routeMap, ok := mainDoc["route"].(map[string]any); ok {
		delete(routeMap, "rules")
		if fin, ok := routeMap["final"].(string); ok {
			if _, removed := removedOutboundTags[fin]; removed || fin != DirectOutboundTag {
				routeMap["final"] = DirectOutboundTag
			}
		}
		if len(routeMap) == 0 {
			delete(mainDoc, "route")
		}
	}

	// Filter rules in conf/*.json that referenced removed deprecated outbounds (block/dns).
	for i := range confDocs {
		pruneDanglingRouteRules(confDocs[i].doc, removedOutboundTags)
	}

	// 4. Ensure "direct" outbound exists in main_config (unless already defined in conf/*.json).
	if !confHasDirect && !docHasOutboundTag(mainDoc, DirectOutboundTag) {
		ensureDirectOutbound(mainDoc)
	}

	// 5. Stage everything into a temporary workspace and validate with sing-box check + VerifyMerged.
	stageRoot, err := os.MkdirTemp("", "pg-singbox-stage-*")
	if err != nil {
		return nil, fmt.Errorf("create sing-box staging dir: %w", err)
	}
	defer os.RemoveAll(stageRoot)

	stagedMain := filepath.Join(stageRoot, "config.json")
	stagedConfDir := filepath.Join(stageRoot, "conf")
	if err := os.MkdirAll(stagedConfDir, 0o700); err != nil {
		return nil, fmt.Errorf("create staged conf dir: %w", err)
	}
	stagedGuard := filepath.Join(stagedConfDir, filepath.Base(cfg.SingBox.GuardConfigOutput))

	newMainRaw, err := marshalIndentedJSON(mainDoc)
	if err != nil {
		return nil, fmt.Errorf("encode patched main config: %w", err)
	}
	if err := os.WriteFile(stagedMain, newMainRaw, 0o600); err != nil {
		return nil, fmt.Errorf("write staged main config: %w", err)
	}

	newConfRaws := make([][]byte, len(confDocs))
	for i, ce := range confDocs {
		encoded, err := marshalIndentedJSON(ce.doc)
		if err != nil {
			return nil, fmt.Errorf("encode patched %s: %w", ce.name, err)
		}
		newConfRaws[i] = encoded
		if err := os.WriteFile(filepath.Join(stagedConfDir, ce.name), encoded, 0o600); err != nil {
			return nil, fmt.Errorf("write staged %s: %w", ce.name, err)
		}
	}

	stagedCfg := *cfg
	stagedCfg.ApplyDefaults()
	stagedCfg.SingBox.MainConfig = stagedMain
	stagedCfg.SingBox.ConfDir = stagedConfDir
	stagedCfg.SingBox.GuardConfigOutput = stagedGuard

	guardRaw, secret, generatedSecret, err := GenerateGuardConfig(&stagedCfg)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(stagedGuard, guardRaw, 0o600); err != nil {
		return nil, fmt.Errorf("write staged guard config: %w", err)
	}

	if cfg.SingBox.LogSource == config.LogSourceFile && strings.TrimSpace(cfg.SingBox.LogFile) != "" {
		if err := os.MkdirAll(filepath.Dir(cfg.SingBox.LogFile), 0o750); err != nil {
			return nil, fmt.Errorf("create sing-box log directory: %w", err)
		}
	}

	if err := runSingBoxCheck(ctx, stagedCfg.SingBox.Binary, stagedMain, stagedConfDir, runner); err != nil {
		rollbackInitialBackup()
		return nil, err
	}
	if err := VerifyMerged(ctx, &stagedCfg, runner); err != nil {
		rollbackInitialBackup()
		return nil, err
	}

	// 6. Validation passed! Atomically commit only changed files to live paths.
	report := &PatchReport{
		BackupDir:       backupDir,
		BackupCreated:   backupCreated,
		GuardConfigPath: cfg.SingBox.GuardConfigOutput,
		ClashSecret:     secret,
		SecretGenerated: generatedSecret,
	}

	if !jsonEquivalent(mainRaw, newMainRaw) {
		if err := atomicWriteFile(cfg.SingBox.MainConfig, newMainRaw, 0o600); err != nil {
			return nil, fmt.Errorf("commit patched main config: %w", err)
		}
		report.PatchedFiles = append(report.PatchedFiles, cfg.SingBox.MainConfig)
		report.SingBoxChanged = true
	}

	for i, ce := range confDocs {
		if !jsonEquivalent(ce.origRaw, newConfRaws[i]) {
			if err := atomicWriteFile(ce.dstPath, newConfRaws[i], 0o600); err != nil {
				return nil, fmt.Errorf("commit patched %s: %w", ce.dstPath, err)
			}
			report.PatchedFiles = append(report.PatchedFiles, ce.dstPath)
			report.SingBoxChanged = true
		}
	}

	prevGuardRaw, prevErr := os.ReadFile(cfg.SingBox.GuardConfigOutput)
	if prevErr != nil || !jsonEquivalent(prevGuardRaw, guardRaw) {
		if err := os.MkdirAll(filepath.Dir(cfg.SingBox.GuardConfigOutput), 0o750); err != nil {
			return nil, fmt.Errorf("create guard config dir: %w", err)
		}
		if err := atomicWriteFile(cfg.SingBox.GuardConfigOutput, guardRaw, 0o600); err != nil {
			return nil, fmt.Errorf("commit guard config: %w", err)
		}
		report.PatchedFiles = append(report.PatchedFiles, cfg.SingBox.GuardConfigOutput)
		report.SingBoxChanged = true
	}

	return report, nil
}

// DetachGuardFromSingBox safely removes 00-pg-guard.json while preserving all
// inbound multi-user credentials intact and ensuring standalone sing-box config
// still defines a "direct" outbound and passes `sing-box check`.
func DetachGuardFromSingBox(ctx context.Context, cfg *config.Config, runner sys.CommandRunner) error {
	if runner == nil {
		runner = sys.ExecRunner{}
	}

	mainRaw, err := os.ReadFile(cfg.SingBox.MainConfig)
	if err != nil {
		return fmt.Errorf("read sing-box main config %q: %w", cfg.SingBox.MainConfig, err)
	}
	var mainDoc map[string]any
	if err := json.Unmarshal(mainRaw, &mainDoc); err != nil {
		return fmt.Errorf("parse sing-box main config %q: %w", cfg.SingBox.MainConfig, err)
	}
	if mainDoc == nil {
		mainDoc = make(map[string]any)
	}

	cleanGuard := filepath.Clean(cfg.SingBox.GuardConfigOutput)
	entries, err := os.ReadDir(cfg.SingBox.ConfDir)
	if err != nil {
		return fmt.Errorf("read sing-box conf_dir %q: %w", cfg.SingBox.ConfDir, err)
	}

	stageRoot, err := os.MkdirTemp("", "pg-singbox-detach-*")
	if err != nil {
		return fmt.Errorf("create detach staging dir: %w", err)
	}
	defer os.RemoveAll(stageRoot)

	stagedMain := filepath.Join(stageRoot, "config.json")
	stagedConfDir := filepath.Join(stageRoot, "conf")
	if err := os.MkdirAll(stagedConfDir, 0o700); err != nil {
		return fmt.Errorf("create detach staged conf dir: %w", err)
	}

	confHasDirect := false
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		full := filepath.Join(cfg.SingBox.ConfDir, e.Name())
		if filepath.Clean(full) == cleanGuard {
			continue
		}
		raw, err := os.ReadFile(full)
		if err != nil {
			return fmt.Errorf("read sing-box config %q: %w", full, err)
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			return fmt.Errorf("parse sing-box config %q: %w", full, err)
		}
		if docHasOutboundTag(doc, DirectOutboundTag) {
			confHasDirect = true
		}
		if err := os.WriteFile(filepath.Join(stagedConfDir, e.Name()), raw, 0o600); err != nil {
			return fmt.Errorf("stage %s: %w", e.Name(), err)
		}
	}

	mainModified := false
	if !confHasDirect && !docHasOutboundTag(mainDoc, DirectOutboundTag) {
		ensureDirectOutbound(mainDoc)
		mainModified = true
	}

	newMainRaw := mainRaw
	if mainModified {
		newMainRaw, err = marshalIndentedJSON(mainDoc)
		if err != nil {
			return fmt.Errorf("encode detached main config: %w", err)
		}
	}
	if err := os.WriteFile(stagedMain, newMainRaw, 0o600); err != nil {
		return fmt.Errorf("write staged detached main config: %w", err)
	}

	if err := runSingBoxCheck(ctx, cfg.SingBox.Binary, stagedMain, stagedConfDir, runner); err != nil {
		return err
	}

	if mainModified {
		if err := atomicWriteFile(cfg.SingBox.MainConfig, newMainRaw, 0o600); err != nil {
			return fmt.Errorf("commit detached main config: %w", err)
		}
	}
	if err := os.Remove(cfg.SingBox.GuardConfigOutput); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove guard config %q: %w", cfg.SingBox.GuardConfigOutput, err)
	}
	return nil
}

func ensureInitialSingBoxBackup(cfg *config.Config) (string, bool, error) {
	backupDir := InitialBackupDir(cfg.DataDir)
	marker := filepath.Join(backupDir, ".complete")
	if _, err := os.Stat(marker); err == nil {
		return backupDir, false, nil
	}

	mainDstDir := filepath.Join(backupDir, "main")
	confDstDir := filepath.Join(backupDir, "conf")
	if err := os.MkdirAll(mainDstDir, 0o700); err != nil {
		return "", false, fmt.Errorf("create sing-box backup dir: %w", err)
	}
	if err := os.MkdirAll(confDstDir, 0o700); err != nil {
		return "", false, fmt.Errorf("create sing-box conf backup dir: %w", err)
	}

	mainRaw, err := os.ReadFile(cfg.SingBox.MainConfig)
	if err != nil {
		return "", false, fmt.Errorf("read main config for backup: %w", err)
	}
	if err := atomicWriteFile(filepath.Join(mainDstDir, filepath.Base(cfg.SingBox.MainConfig)), mainRaw, 0o600); err != nil {
		return "", false, fmt.Errorf("backup main config: %w", err)
	}

	cleanGuard := filepath.Clean(cfg.SingBox.GuardConfigOutput)
	entries, err := os.ReadDir(cfg.SingBox.ConfDir)
	if err != nil {
		return "", false, fmt.Errorf("read conf_dir for backup: %w", err)
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		full := filepath.Join(cfg.SingBox.ConfDir, e.Name())
		if filepath.Clean(full) == cleanGuard {
			continue
		}
		raw, err := os.ReadFile(full)
		if err != nil {
			return "", false, fmt.Errorf("read %s for backup: %w", full, err)
		}
		if err := atomicWriteFile(filepath.Join(confDstDir, e.Name()), raw, 0o600); err != nil {
			return "", false, fmt.Errorf("backup %s: %w", e.Name(), err)
		}
	}

	if err := atomicWriteFile(marker, []byte("ok\n"), 0o600); err != nil {
		return "", false, fmt.Errorf("write backup marker: %w", err)
	}
	return backupDir, true, nil
}

func stripDeprecatedFromDoc(doc map[string]any, removedOutboundTags map[string]struct{}) {
	if inbList, ok := doc["inbounds"].([]any); ok {
		for _, item := range inbList {
			inb, ok := item.(map[string]any)
			if !ok {
				continue
			}
			for key := range inb {
				if strings.HasPrefix(key, "sniff") || key == "domain_strategy" {
					delete(inb, key)
				}
			}
		}
	}

	if obList, ok := doc["outbounds"].([]any); ok {
		kept := make([]any, 0, len(obList))
		for _, item := range obList {
			ob, ok := item.(map[string]any)
			if !ok {
				kept = append(kept, item)
				continue
			}
			obType := strings.ToLower(strings.TrimSpace(jsonString(ob["type"])))
			if obType == "block" || obType == "dns" {
				if tag := strings.TrimSpace(jsonString(ob["tag"])); tag != "" {
					removedOutboundTags[tag] = struct{}{}
				}
				continue
			}
			kept = append(kept, item)
		}
		if len(kept) == 0 {
			delete(doc, "outbounds")
		} else {
			doc["outbounds"] = kept
		}
	}
}

func pruneDanglingRouteRules(doc map[string]any, removedOutboundTags map[string]struct{}) {
	if len(removedOutboundTags) == 0 {
		return
	}
	routeMap, ok := doc["route"].(map[string]any)
	if !ok {
		return
	}
	rulesList, ok := routeMap["rules"].([]any)
	if !ok {
		return
	}
	kept := make([]any, 0, len(rulesList))
	for _, item := range rulesList {
		rule, ok := item.(map[string]any)
		if !ok {
			kept = append(kept, item)
			continue
		}
		obTag := strings.TrimSpace(jsonString(rule["outbound"]))
		if _, removed := removedOutboundTags[obTag]; removed {
			continue
		}
		kept = append(kept, item)
	}
	if len(kept) == 0 {
		delete(routeMap, "rules")
	} else {
		routeMap["rules"] = kept
	}
}

func patchMainLogSection(mainDoc map[string]any, cfg *config.Config) {
	logMap, ok := mainDoc["log"].(map[string]any)
	if !ok || logMap == nil {
		logMap = make(map[string]any)
	}
	logMap["disabled"] = false
	logMap["level"] = "info"
	switch cfg.SingBox.LogSource {
	case config.LogSourceJournald:
		delete(logMap, "output")
	default:
		logMap["output"] = cfg.SingBox.LogFile
		logMap["timestamp"] = true
	}
	mainDoc["log"] = logMap
}

func docHasOutboundTag(doc map[string]any, wantTag string) bool {
	obList, ok := doc["outbounds"].([]any)
	if !ok {
		return false
	}
	for _, item := range obList {
		ob, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if strings.TrimSpace(jsonString(ob["tag"])) == wantTag {
			return true
		}
	}
	return false
}

func ensureDirectOutbound(doc map[string]any) {
	directObj := map[string]any{
		"type": DirectOutboundTag,
		"tag":  DirectOutboundTag,
	}
	if obList, ok := doc["outbounds"].([]any); ok {
		doc["outbounds"] = append([]any{directObj}, obList...)
		return
	}
	doc["outbounds"] = []any{directObj}
}

func runSingBoxCheck(ctx context.Context, binary, mainConfig, confDir string, runner sys.CommandRunner) error {
	_, stderr, err := runner.Run(ctx, binary, "check", "-c", mainConfig, "-C", confDir)
	if err != nil {
		msg := strings.TrimSpace(string(stderr))
		if msg != "" {
			return fmt.Errorf("sing-box check failed: %w: %s", err, msg)
		}
		return fmt.Errorf("sing-box check failed: %w", err)
	}
	return nil
}

func marshalIndentedJSON(doc map[string]any) ([]byte, error) {
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

func jsonEquivalent(a, b []byte) bool {
	var va, vb any
	if err := json.Unmarshal(a, &va); err != nil {
		return bytes.Equal(bytes.TrimSpace(a), bytes.TrimSpace(b))
	}
	if err := json.Unmarshal(b, &vb); err != nil {
		return false
	}
	ca, err1 := json.Marshal(va)
	cb, err2 := json.Marshal(vb)
	if err1 != nil || err2 != nil {
		return false
	}
	return bytes.Equal(ca, cb)
}

func atomicWriteFile(path string, content []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".pg-atomic-*.tmp")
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

	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpPath, perm); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
