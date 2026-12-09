package singbox

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"

	"proxy-guard/internal/config"
	"proxy-guard/internal/sys"
)

type InboundUserEntry struct {
	InboundTag  string
	InboundType string
	Method      string
	ListenPort  int
	SourceFile  string
	InboundIdx  int
	UserIndex   int
	Name        string
	UUID        string
	Password    string
	Flow        string
}

type UserRename struct {
	InboundTag string
	UserIndex  int
	NewName    string
}

type AdoptionPlan struct {
	Renames           []UserRename
	UnmanagedInbounds []string
	AutoNameRemaining bool
}

type AdoptionResult struct {
	Users             []config.UserConfig
	UnmanagedInbounds []string
	ModifiedFiles     []string
}

type AddUsersRequest struct {
	ConfigPath     string
	UserNames      []string
	TargetInbounds []string
	CustomUUID     string
	CustomPassword string
}

type UserMutationResult struct {
	AddedUsers     []string
	RemovedUsers   []string
	TargetInbounds []string
	SingBoxChanged bool
}

// SupportsMultiUser reports whether an inbound supports sing-box per-user attribution.
func SupportsMultiUser(inb DiscoveredInbound) bool {
	switch strings.ToLower(strings.TrimSpace(inb.Type)) {
	case "vless", "vmess", "trojan", "hysteria2", "tuic":
		return true
	case "shadowsocks":
		return strings.HasPrefix(strings.ToLower(strings.TrimSpace(inb.Method)), "2022-blake3-")
	default:
		return false
	}
}

// CredentialPreview formats a short redacted identifier for interactive prompts.
func CredentialPreview(u InboundUserEntry) string {
	if u.UUID != "" {
		return "uuid:" + maskToken(u.UUID)
	}
	if u.Password != "" {
		return "pwd:" + maskToken(u.Password)
	}
	return fmt.Sprintf("user#%d", u.UserIndex+1)
}

func maskToken(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= 8 {
		return s[:min(len(s), 3)] + "***"
	}
	return s[:8] + "…"
}

// InspectInboundUsers lists all user entries across discovered proxy inbounds.
func InspectInboundUsers(mainConfig, confDir, guardOutput string) ([]DiscoveredInbound, []InboundUserEntry, error) {
	inbounds, err := ScanProxyInbounds(mainConfig, confDir, guardOutput)
	if err != nil {
		return nil, nil, err
	}
	var entries []InboundUserEntry
	for _, inb := range inbounds {
		usersRaw, _ := inb.Raw["users"].([]any)
		for uidx, item := range usersRaw {
			uMap, ok := item.(map[string]any)
			if !ok {
				continue
			}
			entries = append(entries, InboundUserEntry{
				InboundTag:  inb.Tag,
				InboundType: inb.Type,
				Method:      inb.Method,
				ListenPort:  inb.ListenPort,
				SourceFile:  inb.SourceFile,
				InboundIdx:  inb.Index,
				UserIndex:   uidx,
				Name:        strings.TrimSpace(jsonString(uMap["name"])),
				UUID:        strings.TrimSpace(jsonString(uMap["uuid"])),
				Password:    strings.TrimSpace(jsonString(uMap["password"])),
				Flow:        strings.TrimSpace(jsonString(uMap["flow"])),
			})
		}
	}
	return inbounds, entries, nil
}

// PlanExistingUsersAdoption computes user adoption and any renamed inbound JSON
// payloads purely in memory without writing to disk, so callers can back up and
// stage changes transactionally before touching live files.
func PlanExistingUsersAdoption(mainConfig, confDir, guardOutput string, plan AdoptionPlan) (*AdoptionResult, map[string][]byte, error) {
	inbounds, _, err := InspectInboundUsers(mainConfig, confDir, guardOutput)
	if err != nil {
		return nil, nil, err
	}
	if len(inbounds) == 0 {
		return nil, nil, errors.New("no proxy inbounds found to adopt")
	}

	unmanagedSet := make(map[string]struct{}, len(plan.UnmanagedInbounds))
	for _, t := range plan.UnmanagedInbounds {
		tag := strings.TrimSpace(t)
		if tag != "" {
			unmanagedSet[tag] = struct{}{}
		}
	}

	// Automatically classify unsupported single-user inbounds (e.g., legacy non-2022 SS)
	// or multi-user-capable inbounds that currently have 0 user objects as unmanaged unless
	// they are the sole inbound (in which case we create an initial user or fail clearly).
	for _, inb := range inbounds {
		if !SupportsMultiUser(inb) {
			unmanagedSet[inb.Tag] = struct{}{}
		}
	}

	renameLookup := make(map[string]string, len(plan.Renames))
	for _, r := range plan.Renames {
		newName := strings.TrimSpace(r.NewName)
		if !config.IsValidUserName(newName) {
			return nil, nil, fmt.Errorf("invalid user name %q for inbound %q user #%d", r.NewName, r.InboundTag, r.UserIndex)
		}
		key := fmt.Sprintf("%s#%d", strings.TrimSpace(r.InboundTag), r.UserIndex)
		renameLookup[key] = newName
	}

	// Group inbounds by source file so we can patch in-place without losing sibling data.
	fileDocs := make(map[string]map[string]any)
	fileOrig := make(map[string][]byte)
	var fileOrder []string
	for _, inb := range inbounds {
		if _, loaded := fileDocs[inb.SourceFile]; !loaded {
			raw, err := os.ReadFile(inb.SourceFile)
			if err != nil {
				return nil, nil, fmt.Errorf("read %s: %w", inb.SourceFile, err)
			}
			var doc map[string]any
			if err := json.Unmarshal(raw, &doc); err != nil {
				return nil, nil, fmt.Errorf("parse %s: %w", inb.SourceFile, err)
			}
			fileDocs[inb.SourceFile] = doc
			fileOrig[inb.SourceFile] = raw
			fileOrder = append(fileOrder, inb.SourceFile)
		}
	}

	// Collect all existing valid user names first so auto-generated default names never collide.
	usedGlobalNames := make(map[string]struct{})
	for _, inb := range inbounds {
		if _, skip := unmanagedSet[inb.Tag]; skip {
			continue
		}
		usersRaw, _ := inb.Raw["users"].([]any)
		for uidx, item := range usersRaw {
			uMap, ok := item.(map[string]any)
			if !ok {
				continue
			}
			key := fmt.Sprintf("%s#%d", inb.Tag, uidx)
			if renamed, ok := renameLookup[key]; ok {
				usedGlobalNames[renamed] = struct{}{}
				continue
			}
			existing := strings.TrimSpace(jsonString(uMap["name"]))
			if config.IsValidUserName(existing) {
				usedGlobalNames[existing] = struct{}{}
			}
		}
	}

	nextAutoSeq := 1
	allocAutoName := func(inbSeen map[string]struct{}) string {
		for {
			cand := fmt.Sprintf("u%d", nextAutoSeq)
			nextAutoSeq++
			if _, g := usedGlobalNames[cand]; !g {
				if _, l := inbSeen[cand]; !l {
					usedGlobalNames[cand] = struct{}{}
					return cand
				}
			}
		}
	}

	var managedInboundTags []string
	userInbounds := make(map[string][]string)
	var userOrder []string
	recordUserOnInbound := func(name, inbTag string) {
		if _, seen := userInbounds[name]; !seen {
			userOrder = append(userOrder, name)
		}
		if !slices.Contains(userInbounds[name], inbTag) {
			userInbounds[name] = append(userInbounds[name], inbTag)
		}
	}

	for _, inb := range inbounds {
		if _, skip := unmanagedSet[inb.Tag]; skip {
			continue
		}
		doc := fileDocs[inb.SourceFile]
		docInbounds, _ := doc["inbounds"].([]any)
		if inb.Index >= len(docInbounds) {
			continue
		}
		inbMap, ok := docInbounds[inb.Index].(map[string]any)
		if !ok {
			continue
		}
		usersSlice, _ := inbMap["users"].([]any)
		if len(usersSlice) == 0 {
			// If a multi-user-capable inbound has 0 users and other managed inbounds exist,
			// treat it as unmanaged; if it's the only inbound, generate one initial user u1.
			if len(inbounds) > 1 {
				unmanagedSet[inb.Tag] = struct{}{}
				continue
			}
			initialName := allocAutoName(map[string]struct{}{})
			newUserObj, err := buildNewInboundUserObject(inb, initialName, "", "")
			if err != nil {
				return nil, nil, err
			}
			inbMap["users"] = []any{newUserObj}
			managedInboundTags = append(managedInboundTags, inb.Tag)
			recordUserOnInbound(initialName, inb.Tag)
			continue
		}

		managedInboundTags = append(managedInboundTags, inb.Tag)
		seenInInbound := make(map[string]struct{}, len(usersSlice))
		for uidx, item := range usersSlice {
			uMap, ok := item.(map[string]any)
			if !ok {
				continue
			}
			key := fmt.Sprintf("%s#%d", inb.Tag, uidx)
			name := strings.TrimSpace(jsonString(uMap["name"]))
			if renamed, ok := renameLookup[key]; ok {
				name = renamed
				uMap["name"] = name
			} else if !config.IsValidUserName(name) {
				if !plan.AutoNameRemaining {
					return nil, nil, fmt.Errorf("inbound %q user #%d has missing/invalid name %q; provide a valid user name", inb.Tag, uidx, name)
				}
				name = allocAutoName(seenInInbound)
				uMap["name"] = name
			}

			if _, dup := seenInInbound[name]; dup {
				return nil, nil, fmt.Errorf("duplicate user name %q within inbound %q", name, inb.Tag)
			}
			seenInInbound[name] = struct{}{}
			recordUserOnInbound(name, inb.Tag)
		}
	}

	if len(managedInboundTags) == 0 || len(userOrder) == 0 {
		return nil, nil, errors.New("no multi-user capable sing-box inbounds with users could be adopted (note: legacy non-2022 Shadowsocks does not support multi-user attribution)")
	}

	var modifiedFiles []string
	pendingContents := make(map[string][]byte)
	for _, path := range fileOrder {
		encoded, err := marshalIndentedJSON(fileDocs[path])
		if err != nil {
			return nil, nil, fmt.Errorf("encode %s: %w", path, err)
		}
		if !jsonEquivalent(fileOrig[path], encoded) {
			pendingContents[path] = encoded
			modifiedFiles = append(modifiedFiles, path)
		}
	}

	users := make([]config.UserConfig, 0, len(userOrder))
	for _, name := range userOrder {
		assigned := userInbounds[name]
		var inbFilter []string
		if len(managedInboundTags) > 1 && len(assigned) < len(managedInboundTags) {
			inbFilter = append([]string(nil), assigned...)
		}
		users = append(users, config.UserConfig{
			Name:     name,
			Inbounds: inbFilter,
		})
	}

	unmanagedList := make([]string, 0, len(unmanagedSet))
	for tag := range unmanagedSet {
		unmanagedList = append(unmanagedList, tag)
	}
	sort.Strings(unmanagedList)

	return &AdoptionResult{
		Users:             users,
		UnmanagedInbounds: unmanagedList,
		ModifiedFiles:     modifiedFiles,
	}, pendingContents, nil
}

// AdoptExistingUsers names any unnamed existing inbound credentials (preserving
// 100% of existing UUIDs, passwords, and flow fields untouched), writes updated
// inbound files atomically when names were added, and builds the Config user list.
func AdoptExistingUsers(mainConfig, confDir, guardOutput string, plan AdoptionPlan) (*AdoptionResult, error) {
	res, pending, err := PlanExistingUsersAdoption(mainConfig, confDir, guardOutput, plan)
	if err != nil {
		return nil, err
	}
	for _, path := range res.ModifiedFiles {
		if err := atomicWriteFile(path, pending[path], 0o600); err != nil {
			return nil, fmt.Errorf("write adopted inbound %s: %w", path, err)
		}
	}
	return res, nil
}

// AddUsers transactionally adds one or more users across targeted managed sing-box
// inbounds, updates config.yaml and 00-pg-guard.json, verifies via sing-box check +
// VerifyMerged, and rolls back all modified files on failure.
func AddUsers(ctx context.Context, req AddUsersRequest, runner sys.CommandRunner) (*UserMutationResult, error) {
	if runner == nil {
		runner = sys.ExecRunner{}
	}
	if len(req.UserNames) == 0 {
		return nil, errors.New("at least one user name is required")
	}
	if len(req.UserNames) > 1 && (strings.TrimSpace(req.CustomUUID) != "" || strings.TrimSpace(req.CustomPassword) != "") {
		return nil, errors.New("custom --uuid or --password can only be used when adding a single user")
	}

	cfg, err := config.LoadFile(req.ConfigPath)
	if err != nil {
		return nil, err
	}

	existingUsers := make(map[string]struct{}, len(cfg.Users))
	for _, u := range cfg.Users {
		existingUsers[u.Name] = struct{}{}
	}
	batchSeen := make(map[string]struct{}, len(req.UserNames))
	cleanNames := make([]string, 0, len(req.UserNames))
	for _, raw := range req.UserNames {
		name := strings.TrimSpace(raw)
		if !config.IsValidUserName(name) {
			return nil, fmt.Errorf("invalid user name %q: must contain only letters, digits, '-', '_', or '.'", raw)
		}
		if _, exists := existingUsers[name]; exists {
			return nil, fmt.Errorf("user %q already exists", name)
		}
		if _, dup := batchSeen[name]; dup {
			return nil, fmt.Errorf("duplicate user %q in request", name)
		}
		batchSeen[name] = struct{}{}
		cleanNames = append(cleanNames, name)
	}

	inbounds, err := ScanProxyInbounds(cfg.SingBox.MainConfig, cfg.SingBox.ConfDir, cfg.SingBox.GuardConfigOutput)
	if err != nil {
		return nil, err
	}

	unmanagedSet := make(map[string]struct{}, len(cfg.SingBox.UnmanagedInbounds))
	for _, t := range cfg.SingBox.UnmanagedInbounds {
		unmanagedSet[t] = struct{}{}
	}

	var managedInbounds []DiscoveredInbound
	byTag := make(map[string]DiscoveredInbound, len(inbounds))
	for _, inb := range inbounds {
		byTag[inb.Tag] = inb
		if _, unmanaged := unmanagedSet[inb.Tag]; !unmanaged && SupportsMultiUser(inb) {
			managedInbounds = append(managedInbounds, inb)
		}
	}
	if len(managedInbounds) == 0 {
		return nil, errors.New("no managed multi-user inbounds available")
	}

	var targets []DiscoveredInbound
	if len(req.TargetInbounds) == 0 {
		targets = managedInbounds
	} else {
		seenTarget := make(map[string]struct{}, len(req.TargetInbounds))
		for _, rawTag := range req.TargetInbounds {
			tag := strings.TrimSpace(rawTag)
			if tag == "" {
				continue
			}
			if _, dup := seenTarget[tag]; dup {
				continue
			}
			inb, ok := byTag[tag]
			if !ok {
				return nil, fmt.Errorf("inbound %q not found", tag)
			}
			if _, unmanaged := unmanagedSet[tag]; unmanaged {
				return nil, fmt.Errorf("inbound %q is marked unmanaged in singbox.unmanaged_inbounds", tag)
			}
			if !SupportsMultiUser(inb) {
				return nil, fmt.Errorf("inbound %q (type=%s) does not support multi-user credentials", tag, inb.Type)
			}
			seenTarget[tag] = struct{}{}
			targets = append(targets, inb)
		}
		if len(targets) == 0 {
			return nil, errors.New("no valid target inbounds specified")
		}
	}

	snap, err := snapshotAllConfigFiles(req.ConfigPath, cfg)
	if err != nil {
		return nil, err
	}

	commitErr := func() error {
		fileDocs := make(map[string]map[string]any)
		var touchedFiles []string
		for _, inb := range targets {
			if _, ok := fileDocs[inb.SourceFile]; !ok {
				raw, err := os.ReadFile(inb.SourceFile)
				if err != nil {
					return err
				}
				var doc map[string]any
				if err := json.Unmarshal(raw, &doc); err != nil {
					return err
				}
				fileDocs[inb.SourceFile] = doc
				touchedFiles = append(touchedFiles, inb.SourceFile)
			}
		}

		// Pre-generate one shared UUID per new user so multi-inbound VLESS/VMess/TUIC share a consistent UUID.
		userSharedUUID := make(map[string]string, len(cleanNames))
		for _, name := range cleanNames {
			if strings.TrimSpace(req.CustomUUID) != "" {
				userSharedUUID[name] = strings.TrimSpace(req.CustomUUID)
			} else {
				u, err := generateUUIDv4()
				if err != nil {
					return err
				}
				userSharedUUID[name] = u
			}
		}

		for _, inb := range targets {
			doc := fileDocs[inb.SourceFile]
			docInbounds, _ := doc["inbounds"].([]any)
			inbMap := docInbounds[inb.Index].(map[string]any)
			usersSlice, _ := inbMap["users"].([]any)

			for _, name := range cleanNames {
				newObj, err := buildNewInboundUserObject(inb, name, userSharedUUID[name], strings.TrimSpace(req.CustomPassword))
				if err != nil {
					return err
				}
				usersSlice = append(usersSlice, newObj)
			}
			inbMap["users"] = usersSlice
		}

		for _, path := range touchedFiles {
			encoded, err := marshalIndentedJSON(fileDocs[path])
			if err != nil {
				return err
			}
			if err := atomicWriteFile(path, encoded, 0o600); err != nil {
				return err
			}
		}

		var targetTags []string
		for _, t := range targets {
			targetTags = append(targetTags, t.Tag)
		}
		var inbFilter []string
		if len(managedInbounds) > 1 && len(targetTags) < len(managedInbounds) {
			inbFilter = append([]string(nil), targetTags...)
		}
		for _, name := range cleanNames {
			cfg.Users = append(cfg.Users, config.UserConfig{
				Name:     name,
				Inbounds: inbFilter,
			})
		}

		if derivedPorts := DeriveProxyPorts(inbounds, cfg.SSHPort); len(derivedPorts) > 0 {
			cfg.ProxyPorts = mergeProxyPorts(cfg.ProxyPorts, derivedPorts, cfg.SSHPort)
		}

		patchRep, err := PatchAndApplyGuard(ctx, cfg, runner)
		if err != nil {
			return err
		}
		if patchRep.SecretGenerated {
			cfg.ClashAPI.Secret = patchRep.ClashSecret
		}
		return config.SaveFile(req.ConfigPath, cfg)
	}()

	if commitErr != nil {
		_ = snap.restore()
		return nil, commitErr
	}

	targetTags := make([]string, 0, len(targets))
	for _, t := range targets {
		targetTags = append(targetTags, t.Tag)
	}
	return &UserMutationResult{
		AddedUsers:     cleanNames,
		TargetInbounds: targetTags,
		SingBoxChanged: true,
	}, nil
}

// RemoveUsers transactionally removes one or more users from all managed sing-box
// inbounds, config.yaml, and 00-pg-guard.json, rolling back on validation failure.
func RemoveUsers(ctx context.Context, configPath string, userNames []string, runner sys.CommandRunner) (*UserMutationResult, error) {
	if runner == nil {
		runner = sys.ExecRunner{}
	}
	if len(userNames) == 0 {
		return nil, errors.New("at least one user name is required")
	}

	cfg, err := config.LoadFile(configPath)
	if err != nil {
		return nil, err
	}

	existingSet := make(map[string]struct{}, len(cfg.Users))
	for _, u := range cfg.Users {
		existingSet[u.Name] = struct{}{}
	}
	removeSet := make(map[string]struct{}, len(userNames))
	var cleanRemove []string
	for _, raw := range userNames {
		name := strings.TrimSpace(raw)
		if _, ok := existingSet[name]; !ok {
			return nil, fmt.Errorf("user %q does not exist in config", name)
		}
		if _, dup := removeSet[name]; !dup {
			removeSet[name] = struct{}{}
			cleanRemove = append(cleanRemove, name)
		}
	}
	if len(removeSet) >= len(cfg.Users) {
		return nil, errors.New("cannot delete all users; ProxyGuard requires at least one configured user")
	}

	inbounds, err := ScanProxyInbounds(cfg.SingBox.MainConfig, cfg.SingBox.ConfDir, cfg.SingBox.GuardConfigOutput)
	if err != nil {
		return nil, err
	}

	unmanagedSet := make(map[string]struct{}, len(cfg.SingBox.UnmanagedInbounds))
	for _, t := range cfg.SingBox.UnmanagedInbounds {
		unmanagedSet[t] = struct{}{}
	}

	snap, err := snapshotAllConfigFiles(configPath, cfg)
	if err != nil {
		return nil, err
	}

	var affectedInbounds []string
	commitErr := func() error {
		fileDocs := make(map[string]map[string]any)
		var touchedFiles []string

		for _, inb := range inbounds {
			if _, unmanaged := unmanagedSet[inb.Tag]; unmanaged {
				continue
			}
			if _, ok := fileDocs[inb.SourceFile]; !ok {
				raw, err := os.ReadFile(inb.SourceFile)
				if err != nil {
					return err
				}
				var doc map[string]any
				if err := json.Unmarshal(raw, &doc); err != nil {
					return err
				}
				fileDocs[inb.SourceFile] = doc
				touchedFiles = append(touchedFiles, inb.SourceFile)
			}
			doc := fileDocs[inb.SourceFile]
			docInbounds, _ := doc["inbounds"].([]any)
			inbMap := docInbounds[inb.Index].(map[string]any)
			usersSlice, _ := inbMap["users"].([]any)

			kept := make([]any, 0, len(usersSlice))
			removedHere := false
			for _, item := range usersSlice {
				uMap, ok := item.(map[string]any)
				if !ok {
					kept = append(kept, item)
					continue
				}
				name := strings.TrimSpace(jsonString(uMap["name"]))
				if _, shouldRemove := removeSet[name]; shouldRemove {
					removedHere = true
					continue
				}
				kept = append(kept, item)
			}
			inbMap["users"] = kept
			if removedHere {
				affectedInbounds = append(affectedInbounds, inb.Tag)
			}
		}

		for _, path := range touchedFiles {
			encoded, err := marshalIndentedJSON(fileDocs[path])
			if err != nil {
				return err
			}
			if err := atomicWriteFile(path, encoded, 0o600); err != nil {
				return err
			}
		}

		keptUsers := make([]config.UserConfig, 0, len(cfg.Users)-len(removeSet))
		for _, u := range cfg.Users {
			if _, shouldRemove := removeSet[u.Name]; !shouldRemove {
				keptUsers = append(keptUsers, u)
			}
		}
		cfg.Users = keptUsers

		// Also prune any user-scoped quotas targeting deleted users so Config.Validate remains clean.
		if len(cfg.Quotas) > 0 {
			keptQuotas := make([]config.QuotaConfig, 0, len(cfg.Quotas))
			for _, q := range cfg.Quotas {
				if q.Scope == config.QuotaScopeUser {
					if _, removed := removeSet[q.Target]; removed {
						continue
					}
				}
				keptQuotas = append(keptQuotas, q)
			}
			cfg.Quotas = keptQuotas
		}

		patchRep, err := PatchAndApplyGuard(ctx, cfg, runner)
		if err != nil {
			return err
		}
		if patchRep.SecretGenerated {
			cfg.ClashAPI.Secret = patchRep.ClashSecret
		}
		return config.SaveFile(configPath, cfg)
	}()

	if commitErr != nil {
		_ = snap.restore()
		return nil, commitErr
	}

	return &UserMutationResult{
		RemovedUsers:   cleanRemove,
		TargetInbounds: affectedInbounds,
		SingBoxChanged: true,
	}, nil
}

func buildNewInboundUserObject(inb DiscoveredInbound, name, customUUID, customPassword string) (map[string]any, error) {
	switch inb.Type {
	case "vless":
		u := customUUID
		if u == "" {
			var err error
			u, err = generateUUIDv4()
			if err != nil {
				return nil, err
			}
		}
		obj := map[string]any{
			"name": name,
			"uuid": u,
		}
		if flow := detectVLESSFlow(inb.Raw); flow != "" {
			obj["flow"] = flow
		}
		return obj, nil

	case "vmess":
		u := customUUID
		if u == "" {
			var err error
			u, err = generateUUIDv4()
			if err != nil {
				return nil, err
			}
		}
		return map[string]any{
			"name": name,
			"uuid": u,
		}, nil

	case "tuic":
		u := customUUID
		if u == "" {
			var err error
			u, err = generateUUIDv4()
			if err != nil {
				return nil, err
			}
		}
		pwd := customPassword
		if pwd == "" {
			var err error
			pwd, err = generateRandomHex(16)
			if err != nil {
				return nil, err
			}
		}
		return map[string]any{
			"name":     name,
			"uuid":     u,
			"password": pwd,
		}, nil

	case "trojan", "hysteria2":
		pwd := customPassword
		if pwd == "" {
			var err error
			pwd, err = generateRandomHex(16)
			if err != nil {
				return nil, err
			}
		}
		return map[string]any{
			"name":     name,
			"password": pwd,
		}, nil

	case "shadowsocks":
		method := strings.ToLower(strings.TrimSpace(inb.Method))
		if !strings.HasPrefix(method, "2022-blake3-") {
			return nil, fmt.Errorf("shadowsocks inbound %q method %q does not support multi-user", inb.Tag, inb.Method)
		}
		pwd := customPassword
		if pwd == "" {
			keyLen := 32
			if strings.Contains(method, "aes-128") {
				keyLen = 16
			}
			raw := make([]byte, keyLen)
			if _, err := rand.Read(raw); err != nil {
				return nil, err
			}
			pwd = base64.StdEncoding.EncodeToString(raw)
		}
		return map[string]any{
			"name":     name,
			"password": pwd,
		}, nil

	default:
		return nil, fmt.Errorf("inbound %q type %q does not support multi-user credentials", inb.Tag, inb.Type)
	}
}

func detectVLESSFlow(inbRaw map[string]any) string {
	if users, ok := inbRaw["users"].([]any); ok {
		for _, item := range users {
			if uMap, ok := item.(map[string]any); ok {
				if flow := strings.TrimSpace(jsonString(uMap["flow"])); flow != "" {
					return flow
				}
			}
		}
	}
	// If users[] was empty on a VLESS-REALITY inbound without stream transport, default to vision.
	if _, hasTransport := inbRaw["transport"].(map[string]any); !hasTransport {
		if tlsMap, ok := inbRaw["tls"].(map[string]any); ok {
			if realityMap, ok := tlsMap["reality"].(map[string]any); ok {
				if enabled, _ := realityMap["enabled"].(bool); enabled {
					return "xtls-rprx-vision"
				}
			}
		}
	}
	return ""
}

func generateUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate uuid: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

func generateRandomHex(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func mergeProxyPorts(existing, discovered []config.ProxyPort, sshPort int) []config.ProxyPort {
	seen := make(map[config.ProxyPort]struct{}, len(existing)+len(discovered))
	var merged []config.ProxyPort
	for _, list := range [][]config.ProxyPort{existing, discovered} {
		for _, pp := range list {
			if pp.Port == sshPort || pp.Port < 1 || pp.Port > 65535 {
				continue
			}
			if _, ok := seen[pp]; !ok {
				seen[pp] = struct{}{}
				merged = append(merged, pp)
			}
		}
	}
	sort.Slice(merged, func(i, j int) bool {
		if merged[i].Port != merged[j].Port {
			return merged[i].Port < merged[j].Port
		}
		return merged[i].Proto < merged[j].Proto
	})
	return merged
}

type fileSnapshot struct {
	existing map[string][]byte
	absent   []string
}

func snapshotAllConfigFiles(configPath string, cfg *config.Config) (*fileSnapshot, error) {
	s := &fileSnapshot{existing: make(map[string][]byte)}
	candidates := []string{configPath, cfg.SingBox.MainConfig, cfg.SingBox.GuardConfigOutput}
	if entries, err := os.ReadDir(cfg.SingBox.ConfDir); err == nil {
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
				candidates = append(candidates, fmt.Sprintf("%s%c%s", cfg.SingBox.ConfDir, os.PathSeparator, e.Name()))
			}
		}
	}
	seen := make(map[string]struct{}, len(candidates))
	for _, p := range candidates {
		if p == "" {
			continue
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		raw, err := os.ReadFile(p)
		if err != nil {
			if os.IsNotExist(err) {
				s.absent = append(s.absent, p)
				continue
			}
			return nil, err
		}
		s.existing[p] = raw
	}
	return s, nil
}

func (s *fileSnapshot) restore() error {
	var firstErr error
	for p, raw := range s.existing {
		if err := atomicWriteFile(p, raw, 0o600); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	for _, p := range s.absent {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
