package ops

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"slices"
	"strconv"
	"strings"

	"proxy-guard/internal/blocker"
	"proxy-guard/internal/config"
	"proxy-guard/internal/singbox"
	"proxy-guard/internal/sys"
)

type InstallOptions struct {
	ConfigPath      string
	DataDir         string
	LogFile         string
	SystemdUnitPath string
	LogrotatePath   string
	Discover        singbox.DiscoverOptions

	NonInteractive  bool
	BillingMode     string
	BillingResetDay int
	TGToken         string
	TGAdminIDs      []int64
	RelaySpecs      []string
	RelaySyncUFW    bool

	Stdin    io.Reader
	Stdout   io.Writer
	Stderr   io.Writer
	Runner   sys.CommandRunner
	LookPath func(string) (string, error)
}

type InstallResult struct {
	ConfigPath     string
	Config         *config.Config
	AdoptedUsers   []config.UserConfig
	BackupDir      string
	BackupCreated  bool
	RelayUFWSynced bool
}

// RunInstall executes the one-click environment discovery, minimal 3-step setup
// wizard (or -y unattended mode), lossless sing-box patching, systemd/logrotate
// installation, preflight check, and service startup.
func RunInstall(ctx context.Context, opts InstallOptions) (*InstallResult, error) {
	applyInstallOptionDefaults(&opts)

	if err := verifySystemTools(opts.LookPath); err != nil {
		return nil, err
	}

	opts.Discover.Runner = opts.Runner
	opts.Discover.LookPath = opts.LookPath
	env, err := singbox.DiscoverEnvironment(ctx, opts.Discover)
	if err != nil {
		return nil, err
	}

	fmt.Fprintln(opts.Stdout, "=== ProxyGuard 环境自动探测结果 ===")
	fmt.Fprintf(opts.Stdout, "  sing-box 内核 : %s (v%s)\n", env.Binary, env.SingBoxVersion)
	fmt.Fprintf(opts.Stdout, "  外网网卡      : %s\n", env.WANInterface)
	fmt.Fprintf(opts.Stdout, "  SSH 管理端口  : %d (已启用防火墙硬保护)\n", env.SSHPort)
	fmt.Fprintf(opts.Stdout, "  代理入站端口  : %s\n", formatPortsBrief(env.ProxyPorts))
	fmt.Fprintf(opts.Stdout, "  系统时区      : %s\n\n", env.Timezone)

	reader := bufio.NewReader(opts.Stdin)

	// Step 1: Plan inbound user adoption in memory (zero disk writes before backup & validation).
	adopted, pendingInboundFiles, err := runStepAdoptUsers(opts, env, reader)
	if err != nil {
		return nil, err
	}

	// Step 2: Traffic billing mode & monthly reset_day selection.
	billingCfg, err := runStepBilling(opts, reader)
	if err != nil {
		return nil, err
	}

	// Step 3: Telegram Bot configuration (skippable with Enter).
	tgCfg, err := runStepTelegram(opts, reader)
	if err != nil {
		return nil, err
	}

	// Step 4: Relay IP mapping & optional pg-relay UFW allow (skippable with Enter).
	relays, ufwRelayIPs, err := runStepRelays(opts, reader)
	if err != nil {
		return nil, err
	}

	// Preserve existing clash_api.secret (and advanced sections if reinstalling) when present.
	var existingSecret string
	if prevCfg, err := config.LoadFile(opts.ConfigPath); err == nil && len(prevCfg.ClashAPI.Secret) >= config.MinClashAPISecretBytes {
		existingSecret = prevCfg.ClashAPI.Secret
	}

	cfg := &config.Config{
		DataDir:      opts.DataDir,
		WANInterface: env.WANInterface,
		SSHPort:      env.SSHPort,
		ProxyPorts:   env.ProxyPorts,
		Timezone:     env.Timezone,
		Billing:      billingCfg,
		SingBox: config.SingBoxConfig{
			Binary:            env.Binary,
			MainConfig:        env.MainConfig,
			ConfDir:           env.ConfDir,
			GuardConfigOutput: env.GuardOutput,
			VersionPin:        env.SingBoxVersion.String(),
			LogSource:         config.LogSourceFile,
			LogFile:           opts.LogFile,
			UnmanagedInbounds: adopted.UnmanagedInbounds,
		},
		ClashAPI: config.ClashAPIConfig{
			ExternalController: "127.0.0.1:9090",
			Secret:             existingSecret,
		},
		Telegram: tgCfg,
		LLM:      config.LLMConfig{AllowDomains: true},
		Relays:   relays,
		Users:    adopted.Users,
	}
	cfg.ApplyDefaults()

	patchRep, err := singbox.PatchAndApplyGuardWithOverrides(ctx, cfg, pendingInboundFiles, opts.Runner)
	if err != nil {
		return nil, err
	}
	cfg.ClashAPI.Secret = patchRep.ClashSecret

	if err := config.SaveFile(opts.ConfigPath, cfg); err != nil {
		return nil, err
	}

	if err := InstallSystemAssets(opts.ConfigPath, opts.LogFile, opts.SystemdUnitPath, opts.LogrotatePath); err != nil {
		return nil, err
	}

	preflightRes, err := singbox.RunPreflight(ctx, cfg, opts.Runner, opts.LookPath)
	if err != nil {
		return nil, fmt.Errorf("post-install preflight failed: %w", err)
	}
	for _, w := range preflightRes.Warnings {
		fmt.Fprintf(opts.Stderr, "warning: %s\n", w)
	}

	ufwSynced := false
	if len(ufwRelayIPs) > 0 {
		if err := blocker.AllowRelayIPs(ctx, cfg, ufwRelayIPs, opts.Runner); err != nil {
			return nil, err
		}
		ufwSynced = true
	}

	if err := EnableAndStartServices(ctx, opts.Runner); err != nil {
		return nil, err
	}

	fmt.Fprintln(opts.Stdout, "\n✓ ProxyGuard 一键部署完成并已启动！")
	fmt.Fprintf(opts.Stdout, "  已纳管用户 (%d) : %s\n", len(cfg.Users), formatUserNames(cfg.Users))
	fmt.Fprintf(opts.Stdout, "  流量计费规则   : %s (每月 %d 日重置)\n", cfg.Billing.Mode, cfg.Billing.ResetDay)
	fmt.Fprintf(opts.Stdout, "  主配置文件     : %s (0600)\n", opts.ConfigPath)
	fmt.Fprintln(opts.Stdout, "  日常管理命令   : 输入 pg 打开交互菜单，或执行 pg help 查看快捷命令")

	return &InstallResult{
		ConfigPath:     opts.ConfigPath,
		Config:         cfg,
		AdoptedUsers:   adopted.Users,
		BackupDir:      patchRep.BackupDir,
		BackupCreated:  patchRep.BackupCreated,
		RelayUFWSynced: ufwSynced,
	}, nil
}

func applyInstallOptionDefaults(opts *InstallOptions) {
	if strings.TrimSpace(opts.ConfigPath) == "" {
		opts.ConfigPath = DefaultConfigPath
	}
	if strings.TrimSpace(opts.DataDir) == "" {
		opts.DataDir = config.DefaultDataDir
	}
	if strings.TrimSpace(opts.LogFile) == "" {
		opts.LogFile = config.DefaultLogFile
	}
	if strings.TrimSpace(opts.SystemdUnitPath) == "" {
		opts.SystemdUnitPath = DefaultSystemdUnitPath
	}
	if strings.TrimSpace(opts.LogrotatePath) == "" {
		opts.LogrotatePath = DefaultLogrotatePath
	}
	if opts.Stdin == nil {
		opts.Stdin = strings.NewReader("")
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
}

func verifySystemTools(lookPath func(string) (string, error)) error {
	required := []string{"ufw", "conntrack", "tc"}
	var missing []string
	for _, tool := range required {
		if _, err := lookPath(tool); err != nil {
			missing = append(missing, tool)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("missing required system tools: %s (run install.sh to install packages automatically)", strings.Join(missing, ", "))
	}
	return nil
}

func runStepAdoptUsers(opts InstallOptions, env *singbox.DiscoveredEnvironment, r *bufio.Reader) (*singbox.AdoptionResult, map[string][]byte, error) {
	inbounds, entries, err := singbox.InspectInboundUsers(env.MainConfig, env.ConfDir, env.GuardOutput)
	if err != nil {
		return nil, nil, err
	}

	var multiInbounds []singbox.DiscoveredInbound
	for _, inb := range inbounds {
		if singbox.SupportsMultiUser(inb) {
			multiInbounds = append(multiInbounds, inb)
		}
	}
	if len(multiInbounds) == 0 {
		return nil, nil, errors.New("no multi-user capable sing-box inbounds found (supported: vless, vmess, trojan, hysteria2, tuic, shadowsocks-2022)")
	}

	var unnamed []singbox.InboundUserEntry
	usedNames := make(map[string]struct{})
	for _, e := range entries {
		if config.IsValidUserName(e.Name) {
			usedNames[e.Name] = struct{}{}
		} else {
			unnamed = append(unnamed, e)
		}
	}

	plan := singbox.AdoptionPlan{AutoNameRemaining: true}

	if len(unnamed) == 0 {
		adopted, pending, err := singbox.PlanExistingUsersAdoption(env.MainConfig, env.ConfDir, env.GuardOutput, plan)
		if err != nil {
			return nil, nil, err
		}
		fmt.Fprintf(opts.Stdout, "[1/4] 已自动识别存量入站用户 (原凭据保留不变): %s\n", formatUserNames(adopted.Users))
		return adopted, pending, nil
	}

	if opts.NonInteractive {
		adopted, pending, err := singbox.PlanExistingUsersAdoption(env.MainConfig, env.ConfDir, env.GuardOutput, plan)
		if err != nil {
			return nil, nil, err
		}
		fmt.Fprintf(opts.Stdout, "[1/4] 静默模式自动命名存量入站用户 (原凭据保留不变): %s\n", formatUserNames(adopted.Users))
		return adopted, pending, nil
	}

	fmt.Fprintf(opts.Stdout, "[1/4] 检测到 %d 个未命名的存量入站凭据（原 UUID/密码将 100%% 保留不变）：\n", len(unnamed))
	unmanagedSet := make(map[string]struct{})
	seenPerInbound := make(map[string]map[string]struct{})
	for _, e := range entries {
		if config.IsValidUserName(e.Name) {
			if seenPerInbound[e.InboundTag] == nil {
				seenPerInbound[e.InboundTag] = make(map[string]struct{})
			}
			seenPerInbound[e.InboundTag][e.Name] = struct{}{}
		}
	}

	nextDefaultName := func(inbTag string) string {
		for seq := 1; ; seq++ {
			cand := fmt.Sprintf("u%d", seq)
			if _, g := usedNames[cand]; !g {
				if _, l := seenPerInbound[inbTag][cand]; !l {
					return cand
				}
			}
		}
	}

	for _, u := range unnamed {
		if _, skipped := unmanagedSet[u.InboundTag]; skipped {
			continue
		}
		if seenPerInbound[u.InboundTag] == nil {
			seenPerInbound[u.InboundTag] = make(map[string]struct{})
		}
		defName := nextDefaultName(u.InboundTag)
		allowSkipInbound := len(multiInbounds) > len(unmanagedSet)+1

		for {
			hint := fmt.Sprintf("默认 %s", defName)
			if allowSkipInbound {
				hint += "，输入 - 保持该入站未细分"
			}
			fmt.Fprintf(opts.Stdout, "  入站 %s (端口 %d, %s) 用户名 [%s]: ",
				u.InboundTag, u.ListenPort, singbox.CredentialPreview(u), hint)
			line, eof := readTrimmedLine(r)
			if allowSkipInbound && line == "-" {
				unmanagedSet[u.InboundTag] = struct{}{}
				plan.UnmanagedInbounds = append(plan.UnmanagedInbounds, u.InboundTag)
				break
			}
			chosen := line
			if chosen == "" {
				chosen = defName
			}
			if !config.IsValidUserName(chosen) {
				fmt.Fprintln(opts.Stdout, "  ! 用户名仅允许字母、数字、'-'、'_'、'.'，请重新输入。")
				if eof {
					chosen = defName
				} else {
					continue
				}
			}
			if _, dup := seenPerInbound[u.InboundTag][chosen]; dup {
				fmt.Fprintf(opts.Stdout, "  ! 入站 %s 中已存在用户 %q，请换一个名称。\n", u.InboundTag, chosen)
				if eof {
					chosen = nextDefaultName(u.InboundTag)
				} else {
					continue
				}
			}
			seenPerInbound[u.InboundTag][chosen] = struct{}{}
			usedNames[chosen] = struct{}{}
			plan.Renames = append(plan.Renames, singbox.UserRename{
				InboundTag: u.InboundTag,
				UserIndex:  u.UserIndex,
				NewName:    chosen,
			})
			break
		}
	}

	return singbox.PlanExistingUsersAdoption(env.MainConfig, env.ConfDir, env.GuardOutput, plan)
}

// ParseBillingMode parses a numeric shortcut ("1"/"2"/"3") or canonical billing
// mode name ("in_plus_out", "out_only", "max(in,out)").
func ParseBillingMode(raw string) (config.BillingMode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", string(config.BillingModeInPlusOut), "in+out", "both":
		return config.BillingModeInPlusOut, nil
	case "2", string(config.BillingModeOutOnly), "out":
		return config.BillingModeOutOnly, nil
	case "3", string(config.BillingModeMax), "max":
		return config.BillingModeMax, nil
	default:
		return "", fmt.Errorf("无效的流量计费方式 %q (可选: 1/in_plus_out, 2/out_only, 3/max(in,out))", raw)
	}
}

// ParseResetDay parses and validates a monthly billing reset day (1..31; short
// months automatically clamp to their last day).
func ParseResetDay(raw string) (int, error) {
	day, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || day < 1 || day > 31 {
		return 0, fmt.Errorf("无效的每月重置日 %q (必须为 1 到 31 之间的整数)", raw)
	}
	return day, nil
}

func runStepBilling(opts InstallOptions, r *bufio.Reader) (config.BillingConfig, error) {
	mode := config.BillingModeInPlusOut
	modeSet := false
	if strings.TrimSpace(opts.BillingMode) != "" {
		parsed, err := ParseBillingMode(opts.BillingMode)
		if err != nil {
			return config.BillingConfig{}, err
		}
		mode = parsed
		modeSet = true
	}

	day := 1
	daySet := false
	if opts.BillingResetDay != 0 {
		if opts.BillingResetDay < 1 || opts.BillingResetDay > 31 {
			return config.BillingConfig{}, fmt.Errorf("无效的每月重置日 %d (必须为 1 到 31 之间的整数)", opts.BillingResetDay)
		}
		day = opts.BillingResetDay
		daySet = true
	}

	if modeSet && daySet {
		return config.BillingConfig{Mode: mode, ResetDay: day}, nil
	}
	if opts.NonInteractive {
		fmt.Fprintf(opts.Stdout, "[2/4] 流量计费配置: %s (每月 %d 日重置)\n", mode, day)
		return config.BillingConfig{Mode: mode, ResetDay: day}, nil
	}

	fmt.Fprintln(opts.Stdout, "\n[2/4] 流量计费方式与每月重置日")
	if !modeSet {
		fmt.Fprintln(opts.Stdout, "  计费方式: 1) in_plus_out (双向累加: 入站+出站，默认)  2) out_only (仅计出站)  3) max(in,out) (双向取大)")
		for {
			fmt.Fprint(opts.Stdout, "  请选择流量计费方式 [1-3，默认 1]: ")
			line, eof := readTrimmedLine(r)
			if line == "" {
				mode = config.BillingModeInPlusOut
				break
			}
			parsed, err := ParseBillingMode(line)
			if err != nil {
				fmt.Fprintf(opts.Stdout, "  ! %v\n", err)
				if eof {
					mode = config.BillingModeInPlusOut
					break
				}
				continue
			}
			mode = parsed
			break
		}
	}
	if !daySet {
		for {
			fmt.Fprint(opts.Stdout, "  每月流量重置日 [1-31，默认 1，不足该天数的月份自动按月底重置]: ")
			line, eof := readTrimmedLine(r)
			if line == "" {
				day = 1
				break
			}
			parsed, err := ParseResetDay(line)
			if err != nil {
				fmt.Fprintf(opts.Stdout, "  ! %v\n", err)
				if eof {
					day = 1
					break
				}
				continue
			}
			day = parsed
			break
		}
	}
	return config.BillingConfig{Mode: mode, ResetDay: day}, nil
}

func runStepTelegram(opts InstallOptions, r *bufio.Reader) (config.TelegramConfig, error) {
	if strings.TrimSpace(opts.TGToken) != "" || len(opts.TGAdminIDs) > 0 {
		token := strings.TrimSpace(opts.TGToken)
		if token != "" && len(opts.TGAdminIDs) == 0 {
			return config.TelegramConfig{}, errors.New("--tg-admin is required when --tg-token is provided")
		}
		return config.TelegramConfig{
			BotToken: token,
			AdminIDs: append([]int64(nil), opts.TGAdminIDs...),
		}, nil
	}
	if opts.NonInteractive {
		fmt.Fprintln(opts.Stdout, "[3/4] Telegram Bot: 未传参跳过 (稍后可用 pg tg 配置)")
		return config.TelegramConfig{}, nil
	}

	fmt.Fprint(opts.Stdout, "\n[3/4] Telegram Bot Token (直接回车跳过，稍后可用 pg tg 配置): ")
	token, eof := readTrimmedLine(r)
	if token == "" {
		return config.TelegramConfig{}, nil
	}
	if eof {
		return config.TelegramConfig{}, errors.New("telegram admin ID is required when bot token is provided")
	}

	for {
		fmt.Fprint(opts.Stdout, "  Telegram 管理员数字 ID (多个用逗号分隔，直接回车取消 TG 配置): ")
		rawIDs, lineEOF := readTrimmedLine(r)
		if rawIDs == "" {
			return config.TelegramConfig{}, nil
		}
		ids, err := ParseAdminIDs(rawIDs)
		if err != nil {
			fmt.Fprintf(opts.Stdout, "  ! %v\n", err)
			if lineEOF {
				return config.TelegramConfig{}, err
			}
			continue
		}
		return config.TelegramConfig{
			BotToken: token,
			AdminIDs: ids,
		}, nil
	}
}

func runStepRelays(opts InstallOptions, r *bufio.Reader) ([]config.RelayConfig, []string, error) {
	if len(opts.RelaySpecs) > 0 {
		var relays []config.RelayConfig
		var ufwIPs []string
		for _, spec := range opts.RelaySpecs {
			rc, err := ParseRelaySpec(spec)
			if err != nil {
				return nil, nil, err
			}
			relays = append(relays, rc)
			if opts.RelaySyncUFW {
				ufwIPs = append(ufwIPs, rc.IPs...)
			}
		}
		return relays, ufwIPs, nil
	}
	if opts.NonInteractive {
		fmt.Fprintln(opts.Stdout, "[4/4] 中转机映射: 未传参跳过 (稍后可用 pg relay 配置)")
		return nil, nil, nil
	}

	fmt.Fprintln(opts.Stdout, "\n[4/4] 中转机 IP 归因映射 (直接回车跳过，稍后可用 pg relay 配置)")
	var relays []config.RelayConfig
	var ufwIPs []string
	seenNames := make(map[string]struct{})
	seenIPs := make(map[string]string)

	for {
		prompt := "  中转机名称 (如 中转A，直接回车结束): "
		if len(relays) > 0 {
			prompt = "  下一台中转机名称 (直接回车结束): "
		}
		fmt.Fprint(opts.Stdout, prompt)
		name, eof := readTrimmedLine(r)
		if name == "" {
			break
		}
		if _, dup := seenNames[name]; dup {
			fmt.Fprintf(opts.Stdout, "  ! 中转名称 %q 已存在。\n", name)
			if eof {
				break
			}
			continue
		}

		var ips []string
		for {
			fmt.Fprintf(opts.Stdout, "  %s 的源 IP (多个用逗号分隔，支持 IPv4/IPv6): ", name)
			rawIPs, ipEOF := readTrimmedLine(r)
			parsed, err := NormalizeIPList(rawIPs)
			if err != nil {
				fmt.Fprintf(opts.Stdout, "  ! %v\n", err)
				if ipEOF {
					return relays, ufwIPs, nil
				}
				continue
			}
			conflict := ""
			for _, ip := range parsed {
				if owner, exists := seenIPs[ip]; exists {
					conflict = fmt.Sprintf("IP %s 已分配给 %q", ip, owner)
					break
				}
			}
			if conflict != "" {
				fmt.Fprintf(opts.Stdout, "  ! %s\n", conflict)
				if ipEOF {
					return relays, ufwIPs, nil
				}
				continue
			}
			ips = parsed
			break
		}

		fmt.Fprintf(opts.Stdout, "  %s 是否为单人独占中转 (支持按来源 IP 一键封禁)? [y/N]: ", name)
		exclAns, _ := readTrimmedLine(r)
		exclusive := isYesAnswer(exclAns)

		fmt.Fprintf(opts.Stdout, "  是否同步添加 %s 访问代理端口的 ufw allow 白名单? [y/N]: ", name)
		ufwAns, lineEOF := readTrimmedLine(r)
		if isYesAnswer(ufwAns) {
			ufwIPs = append(ufwIPs, ips...)
		}

		seenNames[name] = struct{}{}
		for _, ip := range ips {
			seenIPs[ip] = name
		}
		relays = append(relays, config.RelayConfig{
			Name:      name,
			IPs:       ips,
			Exclusive: exclusive,
		})
		if lineEOF {
			break
		}
	}
	return relays, ufwIPs, nil
}

// ParseAdminIDs parses comma- or space-separated positive Telegram numeric user IDs.
func ParseAdminIDs(raw string) ([]int64, error) {
	cleaned := strings.ReplaceAll(raw, "，", ",")
	var ids []int64
	for _, part := range strings.FieldsFunc(cleaned, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t'
	}) {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		id, err := strconv.ParseInt(part, 10, 64)
		if err != nil || id <= 0 {
			return nil, fmt.Errorf("无效的管理员数字 ID %q (必须为正整数)", part)
		}
		if !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return nil, errors.New("至少需要填写一个管理员数字 ID")
	}
	return ids, nil
}

func readTrimmedLine(r *bufio.Reader) (string, bool) {
	line, err := r.ReadString('\n')
	return strings.TrimSpace(line), errors.Is(err, io.EOF)
}

func isYesAnswer(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "y", "yes", "1", "true":
		return true
	default:
		return false
	}
}

func formatPortsBrief(ports []config.ProxyPort) string {
	parts := make([]string, 0, len(ports))
	for _, p := range ports {
		parts = append(parts, fmt.Sprintf("%d/%s", p.Port, p.Proto))
	}
	return strings.Join(parts, ", ")
}

func formatUserNames(users []config.UserConfig) string {
	names := make([]string, 0, len(users))
	for _, u := range users {
		names = append(names, u.Name)
	}
	return strings.Join(names, ", ")
}
