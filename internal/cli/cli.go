package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"proxy-guard/internal/app"
	"proxy-guard/internal/backup"
	"proxy-guard/internal/buildinfo"
	"proxy-guard/internal/config"
	"proxy-guard/internal/ops"
	"proxy-guard/internal/singbox"
	"proxy-guard/internal/store"
	"proxy-guard/internal/sys"
)

const defaultConfigPath = ops.DefaultConfigPath

type Deps struct {
	Stdin           io.Reader
	Stdout          io.Writer
	Stderr          io.Writer
	Runner          sys.CommandRunner
	LookPath        func(string) (string, error)
	IsInteractive   func() bool
	EditorFunc      func(ctx context.Context, tempPath string) error
	PublicIPFunc    func(ctx context.Context, wanIface string) string
	HTTPClient      *http.Client
	UpdateAPIBase   string
	UpdateArch      string
	DefaultConfig   string
	BinaryPath      string
	SymlinkPath     string
	SystemdUnitPath string
	LogrotatePath   string
	Discover        singbox.DiscoverOptions
}

func (d *Deps) applyDefaults() {
	if d.Stdin == nil {
		d.Stdin = strings.NewReader("")
	}
	if d.Stdout == nil {
		d.Stdout = io.Discard
	}
	if d.Stderr == nil {
		d.Stderr = io.Discard
	}
	if d.Runner == nil {
		d.Runner = sys.ExecRunner{}
	}
	if d.LookPath == nil {
		d.LookPath = exec.LookPath
	}
	if d.DefaultConfig == "" {
		d.DefaultConfig = defaultConfigPath
	}
}

func (d Deps) interactive() bool {
	return d.IsInteractive != nil && d.IsInteractive()
}

func Run(ctx context.Context, args []string, deps Deps) error {
	deps.applyDefaults()

	if len(args) == 0 {
		if deps.interactive() {
			return runInteractiveMenu(ctx, deps)
		}
		printHelp(deps.Stdout)
		return nil
	}

	switch args[0] {
	case "menu", "m":
		return runInteractiveMenu(ctx, deps)
	case "help", "h", "-h", "--help":
		printHelp(deps.Stdout)
		return nil
	case "version", "v", "-v", "--version":
		fmt.Fprintln(deps.Stdout, buildinfo.Summary())
		return nil
	case "install":
		return runInstallCmd(ctx, args[1:], deps)
	case "add", "a":
		return runAddUserCmd(ctx, args[1:], deps)
	case "del", "d":
		return runDelUserCmd(ctx, args[1:], deps)
	case "info", "i":
		return runInfoCmd(ctx, args[1:], deps)
	case "url":
		return runURLCmd(ctx, args[1:], deps)
	case "relay", "r":
		return runRelayCmd(ctx, args[1:], deps)
	case "tg":
		return runTGCmd(ctx, args[1:], deps)
	case "edit", "e":
		return runEditCmd(ctx, args[1:], deps)
	case "status", "s":
		return runStatusCmd(ctx, args[1:], deps)
	case "restart":
		return runRestartCmd(ctx, args[1:], deps)
	case "log":
		return runLogCmd(ctx, args[1:], deps)
	case "fix":
		return runFixCmd(ctx, args[1:], deps)
	case "update", "u":
		return runUpdateCmd(ctx, args[1:], deps)
	case "uninstall", "un":
		return runUninstallCmd(ctx, args[1:], deps)

	// Existing daemon & plumbing subcommands (100% backwards-compatible)
	case "run":
		return runDaemon(ctx, args[1:], deps)
	case "preflight":
		return runPreflight(ctx, args[1:], deps)
	case "gen-config":
		return runGenConfig(args[1:], deps)
	case "verify-config":
		return runVerifyConfig(ctx, args[1:], deps)
	case "backup":
		return runBackup(ctx, args[1:], deps)
	default:
		return fmt.Errorf("unknown subcommand %q (run 'pg help' for supported commands)", args[0])
	}
}

func printHelp(w io.Writer) {
	fmt.Fprintf(w, `%s - 落地机单端代理监控与多用户风控管理工具

用法:
  pg                            打开交互式彩色数字管理菜单
  pg <子命令> [参数]             直接秒级执行对应操作

常用快捷命令 (与 233boy/sing-box 交互对齐):
  pg add   (a)  <user...>       添加入站多用户 (支持 --inbound, --uuid, --password)
  pg del   (d)  <user...>       删除指定入站多用户
  pg url        [user]          输出分享链接 URI (--json 输出 sing-box 出站片段, --host 指定地址)
  pg info  (i)  [user]          查看配置概览、用户与中转映射详情
  pg relay (r)  [list|add|del]  管理中转机 IP 归因映射及可选 ufw 代理端口白名单
  pg tg         [list|add|del]  管理 Telegram Bot Token 与管理员 ID 名单 (支持 --clear)
  pg edit  (e)                  调起编辑器修改完整 config.yaml (保存后自动强校验生效)
  pg status(s)                  查看 sing-box 与 proxy-guard 运行状态
  pg restart    [--all]         重启 proxy-guard (--all 同时重启 sing-box)
  pg log        [-n 100 | -f]   查看 proxy-guard 运行日志
  pg fix                        重新扫描端口/版本、修补 sing-box 兼容性并执行预检修复
  pg backup     [-o path]       生成 age 公钥加密的一致性备份归档
  pg update(u)  [-v version]    从 GitHub Releases 校验 SHA256 在线更新版本
  pg un                         保留现有 sing-box 多用户不断流，一键彻底卸载 ProxyGuard
  pg v                          查看当前版本

底层与守护子命令:
  proxy-guard install [-y]      首次一键初始化向导
  proxy-guard run [-c path]     启动守护进程 (由 systemd 托管)
  proxy-guard preflight         只读环境与合并配置预检
  proxy-guard gen-config        生成 00-pg-guard.json
  proxy-guard verify-config     校验 sing-box merge 规则优先级与 selector
`, buildinfo.Summary())
}

type multiStringFlag []string

func (m *multiStringFlag) String() string { return strings.Join(*m, ",") }
func (m *multiStringFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func runInstallCmd(ctx context.Context, args []string, deps Deps) error {
	boolFlags := map[string]bool{"y": true, "yes": true, "relay-ufw": true}
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cfgPath := fs.String("c", deps.DefaultConfig, "path to config.yaml")
	dataDir := fs.String("data-dir", "", "override data_dir")
	logFile := fs.String("log-file", "", "override sing-box log_file")
	yes := fs.Bool("y", false, "non-interactive mode with auto defaults")
	yesLong := fs.Bool("yes", false, "non-interactive mode with auto defaults")
	billingMode := fs.String("billing-mode", "", "billing mode (in_plus_out | out_only | max(in,out))")
	resetDay := fs.Int("reset-day", 0, "monthly billing reset day (1-31)")
	tgToken := fs.String("tg-token", "", "Telegram bot token")
	tgAdmin := fs.String("tg-admin", "", "comma-separated Telegram admin IDs")
	relayUFW := fs.Bool("relay-ufw", false, "sync pg-relay ufw allow rules for --relay IPs")
	var relays multiStringFlag
	fs.Var(&relays, "relay", "relay spec <name>=<ip1,ip2>[:exclusive] (repeatable)")

	if err := fs.Parse(reorderFlagsFirst(args, boolFlags)); err != nil {
		return err
	}

	var adminIDs []int64
	if strings.TrimSpace(*tgAdmin) != "" {
		var err error
		adminIDs, err = ops.ParseAdminIDs(*tgAdmin)
		if err != nil {
			return err
		}
	}

	_, err := ops.RunInstall(ctx, ops.InstallOptions{
		ConfigPath:      *cfgPath,
		DataDir:         *dataDir,
		LogFile:         *logFile,
		SystemdUnitPath: deps.SystemdUnitPath,
		LogrotatePath:   deps.LogrotatePath,
		Discover:        deps.Discover,
		NonInteractive:  *yes || *yesLong,
		BillingMode:     *billingMode,
		BillingResetDay: *resetDay,
		TGToken:         *tgToken,
		TGAdminIDs:      adminIDs,
		RelaySpecs:      relays,
		RelaySyncUFW:    *relayUFW,
		Stdin:           deps.Stdin,
		Stdout:          deps.Stdout,
		Stderr:          deps.Stderr,
		Runner:          deps.Runner,
		LookPath:        deps.LookPath,
	})
	return err
}

func formatExistingUsersLine(cfg *config.Config) string {
	if cfg == nil || len(cfg.Users) == 0 {
		return "当前现有用户 (0): (无)"
	}
	items := make([]string, 0, len(cfg.Users))
	for _, u := range cfg.Users {
		if len(u.Inbounds) > 0 {
			items = append(items, fmt.Sprintf("%s[%s]", u.Name, strings.Join(u.Inbounds, ",")))
		} else {
			items = append(items, u.Name)
		}
	}
	return fmt.Sprintf("当前现有用户 (%d): %s", len(cfg.Users), strings.Join(items, ", "))
}

func formatExistingTGLine(cfg *config.Config) string {
	if cfg == nil {
		return "当前 TG 状态: Bot Token 未配置 | 现有 TG 管理员名单 (0): (无)"
	}
	return fmt.Sprintf("当前 TG 状态: Bot Token %s | 现有 TG 管理员名单 (%d): %s",
		ops.MaskBotToken(cfg.Telegram.BotToken),
		len(cfg.Telegram.AdminIDs),
		ops.FormatAdminIDs(cfg.Telegram.AdminIDs))
}

func runAddUserCmd(ctx context.Context, args []string, deps Deps) error {
	boolFlags := map[string]bool{"json": true}
	fs := flag.NewFlagSet("add", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cfgPath := fs.String("c", deps.DefaultConfig, "path to config.yaml")
	inboundCSV := fs.String("inbound", "", "optional comma-separated target inbound tags")
	customUUID := fs.String("uuid", "", "optional custom UUID (single user only)")
	customPwd := fs.String("password", "", "optional custom password (single user only)")
	hostOverride := fs.String("host", "", "optional exit host IP/domain for share URL output")
	asJSON := fs.Bool("json", false, "output sing-box outbound JSON in addition to share URI")

	if err := fs.Parse(reorderFlagsFirst(args, boolFlags)); err != nil {
		return err
	}

	if beforeCfg, err := config.LoadFile(*cfgPath); err == nil {
		fmt.Fprintln(deps.Stdout, formatExistingUsersLine(beforeCfg))
	}

	names := fs.Args()
	if len(names) == 0 && deps.interactive() {
		fmt.Fprint(deps.Stdout, "请输入要添加的用户名 (多个用空格分隔): ")
		r := bufio.NewReader(deps.Stdin)
		line, _ := r.ReadString('\n')
		names = strings.Fields(strings.TrimSpace(line))
	}
	if len(names) == 0 {
		return errors.New("usage: pg add <user1> [user2...] [--inbound tag] [--uuid uuid] [--password pwd]")
	}

	var targets []string
	if strings.TrimSpace(*inboundCSV) != "" {
		for _, p := range strings.Split(*inboundCSV, ",") {
			if t := strings.TrimSpace(p); t != "" {
				targets = append(targets, t)
			}
		}
	}
	return executeAddUsers(ctx, *cfgPath, names, targets, *customUUID, *customPwd, *hostOverride, *asJSON, deps)
}

func executeAddUsers(
	ctx context.Context,
	cfgPath string,
	names []string,
	targets []string,
	customUUID string,
	customPwd string,
	hostOverride string,
	asJSON bool,
	deps Deps,
) error {
	res, err := singbox.AddUsers(ctx, singbox.AddUsersRequest{
		ConfigPath:     cfgPath,
		UserNames:      names,
		TargetInbounds: targets,
		CustomUUID:     customUUID,
		CustomPassword: customPwd,
	}, deps.Runner)
	if err != nil {
		return err
	}
	if err := ops.RestartServicesMinimal(ctx, res.SingBoxChanged, deps.Runner); err != nil {
		return err
	}

	cfg, cfgErr := config.LoadFile(cfgPath)
	if cfgErr == nil {
		fmt.Fprintf(deps.Stdout, "✓ 已添加用户: %s (入站: %s) | %s\n",
			strings.Join(res.AddedUsers, ", "), strings.Join(res.TargetInbounds, ", "), formatExistingUsersLine(cfg))
		for _, u := range res.AddedUsers {
			_ = printUserExports(ctx, cfg, u, hostOverride, asJSON, deps)
		}
	} else {
		fmt.Fprintf(deps.Stdout, "✓ 已添加用户: %s (入站: %s)，服务已重启生效。\n",
			strings.Join(res.AddedUsers, ", "), strings.Join(res.TargetInbounds, ", "))
	}
	return nil
}

func runDelUserCmd(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("del", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cfgPath := fs.String("c", deps.DefaultConfig, "path to config.yaml")
	if err := fs.Parse(reorderFlagsFirst(args, nil)); err != nil {
		return err
	}

	if beforeCfg, err := config.LoadFile(*cfgPath); err == nil {
		fmt.Fprintln(deps.Stdout, formatExistingUsersLine(beforeCfg))
	}

	names := fs.Args()
	if len(names) == 0 && deps.interactive() {
		fmt.Fprint(deps.Stdout, "请输入要删除的用户名 (多个用空格分隔): ")
		r := bufio.NewReader(deps.Stdin)
		line, _ := r.ReadString('\n')
		names = strings.Fields(strings.TrimSpace(line))
	}
	if len(names) == 0 {
		return errors.New("usage: pg del <user1> [user2...]")
	}
	return executeDelUsers(ctx, *cfgPath, names, deps)
}

func executeDelUsers(ctx context.Context, cfgPath string, names []string, deps Deps) error {
	res, err := singbox.RemoveUsers(ctx, cfgPath, names, deps.Runner)
	if err != nil {
		return err
	}
	if err := ops.RestartServicesMinimal(ctx, res.SingBoxChanged, deps.Runner); err != nil {
		return err
	}
	if cfg, err := config.LoadFile(cfgPath); err == nil {
		fmt.Fprintf(deps.Stdout, "✓ 已删除用户: %s | %s\n",
			strings.Join(res.RemovedUsers, ", "), formatExistingUsersLine(cfg))
	} else {
		fmt.Fprintf(deps.Stdout, "✓ 已删除用户: %s，服务已重启生效。\n", strings.Join(res.RemovedUsers, ", "))
	}
	return nil
}

func runURLCmd(ctx context.Context, args []string, deps Deps) error {
	boolFlags := map[string]bool{"json": true}
	fs := flag.NewFlagSet("url", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cfgPath := fs.String("c", deps.DefaultConfig, "path to config.yaml")
	hostOverride := fs.String("host", "", "override exit host IP/domain")
	asJSON := fs.Bool("json", false, "output sing-box outbound JSON snippets")
	if err := fs.Parse(reorderFlagsFirst(args, boolFlags)); err != nil {
		return err
	}

	cfg, err := config.LoadFile(*cfgPath)
	if err != nil {
		return err
	}
	userFilter := ""
	if fs.NArg() > 0 {
		userFilter = strings.TrimSpace(fs.Arg(0))
	}
	return printUserExports(ctx, cfg, userFilter, *hostOverride, *asJSON, deps)
}

func printUserExports(ctx context.Context, cfg *config.Config, userFilter, hostOverride string, asJSON bool, deps Deps) error {
	exports, err := singbox.ExportUserShares(ctx, singbox.ExportOptions{
		MainConfig:   cfg.SingBox.MainConfig,
		ConfDir:      cfg.SingBox.ConfDir,
		GuardOutput:  cfg.SingBox.GuardConfigOutput,
		UserFilter:   userFilter,
		HostOverride: hostOverride,
		WANInterface: cfg.WANInterface,
		PublicIPFunc: deps.PublicIPFunc,
	})
	if err != nil {
		return err
	}
	if asJSON {
		if len(exports) == 1 {
			fmt.Fprintln(deps.Stdout, exports[0].OutboundJSON)
			return nil
		}
		arr := make([]json.RawMessage, 0, len(exports))
		for _, e := range exports {
			arr = append(arr, json.RawMessage(e.OutboundJSON))
		}
		raw, _ := json.MarshalIndent(arr, "", "  ")
		fmt.Fprintln(deps.Stdout, string(raw))
		return nil
	}

	for _, e := range exports {
		fmt.Fprintf(deps.Stdout, "\n[%s | %s | %s:%d]\n%s\n", e.User, e.InboundTag, e.Host, e.Port, e.ShareURI)
	}
	return nil
}

func runInfoCmd(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("info", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cfgPath := fs.String("c", deps.DefaultConfig, "path to config.yaml")
	hostOverride := fs.String("host", "", "override exit host IP/domain")
	if err := fs.Parse(reorderFlagsFirst(args, nil)); err != nil {
		return err
	}

	cfg, err := config.LoadFile(*cfgPath)
	if err != nil {
		return err
	}

	userFilter := ""
	if fs.NArg() > 0 {
		userFilter = strings.TrimSpace(fs.Arg(0))
	}
	if userFilter != "" {
		return printUserExports(ctx, cfg, userFilter, *hostOverride, false, deps)
	}

	sbState := ops.QueryServiceStatus(ctx, "sing-box", deps.Runner)
	pgState := ops.QueryServiceStatus(ctx, "proxy-guard", deps.Runner)

	fmt.Fprintf(deps.Stdout, "=== %s 配置详情 ===\n", buildinfo.Summary())
	fmt.Fprintf(deps.Stdout, "服务状态   : sing-box=%s | proxy-guard=%s\n", sbState, pgState)
	fmt.Fprintf(deps.Stdout, "网卡 / 时区: %s | %s (计费: %s, 重置日: %d)\n",
		cfg.WANInterface, cfg.Timezone, cfg.Billing.Mode, cfg.Billing.ResetDay)
	fmt.Fprintf(deps.Stdout, "SSH / 代理 : SSH=%d | 代理端口=%v\n", cfg.SSHPort, cfg.ProxyPorts)

	tgStatus := "未配置"
	if cfg.Telegram.BotToken != "" {
		tgStatus = fmt.Sprintf("已配置 (管理员 ID: %v)", cfg.Telegram.AdminIDs)
	}
	fmt.Fprintf(deps.Stdout, "Telegram   : %s\n", tgStatus)

	if len(cfg.Relays) == 0 {
		fmt.Fprintln(deps.Stdout, "中转机映射 : (未配置)")
	} else {
		fmt.Fprintln(deps.Stdout, "中转机映射 :")
		for _, r := range cfg.Relays {
			mode := "共享中转"
			if r.Exclusive {
				mode = "独占中转 (可按 IP 封禁)"
			}
			fmt.Fprintf(deps.Stdout, "  - %s: %s [%s]\n", r.Name, strings.Join(r.IPs, ", "), mode)
		}
	}

	fmt.Fprintf(deps.Stdout, "已纳管用户 (%d):\n", len(cfg.Users))
	for _, u := range cfg.Users {
		scope := "全部已纳管入站"
		if len(u.Inbounds) > 0 {
			scope = strings.Join(u.Inbounds, ", ")
		}
		fmt.Fprintf(deps.Stdout, "  - %s (%s)\n", u.Name, scope)
	}
	if len(cfg.SingBox.UnmanagedInbounds) > 0 {
		fmt.Fprintf(deps.Stdout, "未细分入站 : %s\n", strings.Join(cfg.SingBox.UnmanagedInbounds, ", "))
	}
	_ = printUserExports(ctx, cfg, "", *hostOverride, false, deps)
	return nil
}

func runRelayCmd(ctx context.Context, args []string, deps Deps) error {
	sub := "list"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = strings.ToLower(args[0])
		rest = args[1:]
	}

	switch sub {
	case "list", "ls", "l":
		fs := flag.NewFlagSet("relay list", flag.ContinueOnError)
		fs.SetOutput(deps.Stderr)
		cfgPath := fs.String("c", deps.DefaultConfig, "path to config.yaml")
		if err := fs.Parse(reorderFlagsFirst(rest, nil)); err != nil {
			return err
		}
		cfg, err := config.LoadFile(*cfgPath)
		if err != nil {
			return err
		}
		if len(cfg.Relays) == 0 {
			fmt.Fprintln(deps.Stdout, "当前未配置任何中转机映射。")
			return nil
		}
		for _, r := range cfg.Relays {
			tag := "shared"
			if r.Exclusive {
				tag = "exclusive"
			}
			fmt.Fprintf(deps.Stdout, "%s\t%s\t[%s]\n", r.Name, strings.Join(r.IPs, ","), tag)
		}
		return nil

	case "add", "a", "set":
		boolFlags := map[string]bool{"exclusive": true, "ufw": true}
		fs := flag.NewFlagSet("relay add", flag.ContinueOnError)
		fs.SetOutput(deps.Stderr)
		cfgPath := fs.String("c", deps.DefaultConfig, "path to config.yaml")
		exclusive := fs.Bool("exclusive", false, "mark relay as exclusive single-user relay")
		syncUFW := fs.Bool("ufw", false, "sync pg-relay ufw allow rules on proxy_ports")
		if err := fs.Parse(reorderFlagsFirst(rest, boolFlags)); err != nil {
			return err
		}

		var relay config.RelayConfig
		if fs.NArg() == 1 && strings.Contains(fs.Arg(0), "=") {
			var err error
			relay, err = ops.ParseRelaySpec(fs.Arg(0))
			if err != nil {
				return err
			}
			if *exclusive {
				relay.Exclusive = true
			}
		} else if fs.NArg() >= 2 {
			ips, err := ops.NormalizeIPList(fs.Arg(1))
			if err != nil {
				return err
			}
			relay = config.RelayConfig{
				Name:      strings.TrimSpace(fs.Arg(0)),
				IPs:       ips,
				Exclusive: *exclusive,
			}
		} else {
			return errors.New("usage: pg relay add <name> <ip1,ip2> [--exclusive] [--ufw]")
		}

		if err := ops.UpsertRelay(ctx, *cfgPath, relay, *syncUFW, deps.Runner); err != nil {
			return err
		}
		if err := ops.RestartServicesMinimal(ctx, false, deps.Runner); err != nil {
			return err
		}
		fmt.Fprintf(deps.Stdout, "✓ 已保存中转机 %s (%s)，proxy-guard 已无感重启 (sing-box 零断连)。\n",
			relay.Name, strings.Join(relay.IPs, ", "))
		return nil

	case "del", "d", "rm":
		boolFlags := map[string]bool{"ufw": true}
		fs := flag.NewFlagSet("relay del", flag.ContinueOnError)
		fs.SetOutput(deps.Stderr)
		cfgPath := fs.String("c", deps.DefaultConfig, "path to config.yaml")
		syncUFW := fs.Bool("ufw", false, "also delete pg-relay ufw allow rules for this relay")
		if err := fs.Parse(reorderFlagsFirst(rest, boolFlags)); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return errors.New("usage: pg relay del <name> [--ufw]")
		}
		removed, err := ops.RemoveRelay(ctx, *cfgPath, fs.Arg(0), *syncUFW, deps.Runner)
		if err != nil {
			return err
		}
		if err := ops.RestartServicesMinimal(ctx, false, deps.Runner); err != nil {
			return err
		}
		fmt.Fprintf(deps.Stdout, "✓ 已删除中转机 %s，proxy-guard 已无感重启。\n", removed.Name)
		return nil

	default:
		return fmt.Errorf("unknown relay subcommand %q (supported: list, add, del)", sub)
	}
}

func runTGCmd(ctx context.Context, args []string, deps Deps) error {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub := strings.ToLower(strings.TrimSpace(args[0]))
		rest := args[1:]
		switch sub {
		case "list", "ls", "l":
			fs := flag.NewFlagSet("tg list", flag.ContinueOnError)
			fs.SetOutput(deps.Stderr)
			cfgPath := fs.String("c", deps.DefaultConfig, "path to config.yaml")
			if err := fs.Parse(reorderFlagsFirst(rest, nil)); err != nil {
				return err
			}
			cfg, err := config.LoadFile(*cfgPath)
			if err != nil {
				return err
			}
			fmt.Fprintln(deps.Stdout, formatExistingTGLine(cfg))
			return nil

		case "add", "a":
			fs := flag.NewFlagSet("tg add", flag.ContinueOnError)
			fs.SetOutput(deps.Stderr)
			cfgPath := fs.String("c", deps.DefaultConfig, "path to config.yaml")
			tokenOpt := fs.String("token", "", "optional Telegram bot token")
			if err := fs.Parse(reorderFlagsFirst(rest, nil)); err != nil {
				return err
			}
			beforeCfg, _ := config.LoadFile(*cfgPath)
			if beforeCfg != nil {
				fmt.Fprintln(deps.Stdout, formatExistingTGLine(beforeCfg))
			}

			tok := strings.TrimSpace(*tokenOpt)
			rawIDs := strings.Join(fs.Args(), ",")
			if strings.TrimSpace(rawIDs) == "" && deps.interactive() {
				r := bufio.NewReader(deps.Stdin)
				if tok == "" && (beforeCfg == nil || strings.TrimSpace(beforeCfg.Telegram.BotToken) == "") {
					fmt.Fprint(deps.Stdout, "当前尚未配置 Bot Token，请先输入 Bot Token: ")
					tLine, _ := r.ReadString('\n')
					tok = strings.TrimSpace(tLine)
				}
				fmt.Fprint(deps.Stdout, "请输入要加入的 TG 管理员数字 ID (多个用逗号或空格分隔): ")
				idLine, _ := r.ReadString('\n')
				rawIDs = strings.TrimSpace(idLine)
			}
			if strings.TrimSpace(rawIDs) == "" {
				return errors.New("usage: pg tg add <admin_id1> [admin_id2...] [--token bot_token]")
			}
			return executeTGAdd(ctx, *cfgPath, tok, rawIDs, deps)

		case "del", "d", "rm":
			fs := flag.NewFlagSet("tg del", flag.ContinueOnError)
			fs.SetOutput(deps.Stderr)
			cfgPath := fs.String("c", deps.DefaultConfig, "path to config.yaml")
			if err := fs.Parse(reorderFlagsFirst(rest, nil)); err != nil {
				return err
			}
			if beforeCfg, err := config.LoadFile(*cfgPath); err == nil {
				fmt.Fprintln(deps.Stdout, formatExistingTGLine(beforeCfg))
			}

			rawIDs := strings.Join(fs.Args(), ",")
			if strings.TrimSpace(rawIDs) == "" && deps.interactive() {
				r := bufio.NewReader(deps.Stdin)
				fmt.Fprint(deps.Stdout, "请输入要删除的 TG 管理员数字 ID (多个用逗号或空格分隔): ")
				idLine, _ := r.ReadString('\n')
				rawIDs = strings.TrimSpace(idLine)
			}
			if strings.TrimSpace(rawIDs) == "" {
				return errors.New("usage: pg tg del <admin_id1> [admin_id2...]")
			}
			return executeTGDel(ctx, *cfgPath, rawIDs, deps)

		case "clear":
			fs := flag.NewFlagSet("tg clear", flag.ContinueOnError)
			fs.SetOutput(deps.Stderr)
			cfgPath := fs.String("c", deps.DefaultConfig, "path to config.yaml")
			if err := fs.Parse(reorderFlagsFirst(rest, nil)); err != nil {
				return err
			}
			if beforeCfg, err := config.LoadFile(*cfgPath); err == nil {
				fmt.Fprintln(deps.Stdout, formatExistingTGLine(beforeCfg))
			}
			if err := ops.UpdateTelegram(ctx, *cfgPath, "", nil, deps.Runner); err != nil {
				return err
			}
			fmt.Fprintln(deps.Stdout, "✓ 已清空 Telegram 配置并无感重启 proxy-guard。")
			return nil

		case "set":
			args = rest
		default:
			return fmt.Errorf("unknown tg subcommand %q (supported: list, add, del, set, clear)", sub)
		}
	}

	boolFlags := map[string]bool{"clear": true}
	fs := flag.NewFlagSet("tg", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cfgPath := fs.String("c", deps.DefaultConfig, "path to config.yaml")
	token := fs.String("token", "", "Telegram bot token")
	admin := fs.String("admin", "", "comma-separated Telegram admin IDs")
	clearTG := fs.Bool("clear", false, "disable Telegram bot configuration")
	if err := fs.Parse(reorderFlagsFirst(args, boolFlags)); err != nil {
		return err
	}

	beforeCfg, beforeErr := config.LoadFile(*cfgPath)

	if *clearTG {
		if beforeErr == nil {
			fmt.Fprintln(deps.Stdout, formatExistingTGLine(beforeCfg))
		}
		if err := ops.UpdateTelegram(ctx, *cfgPath, "", nil, deps.Runner); err != nil {
			return err
		}
		fmt.Fprintln(deps.Stdout, "✓ 已清空 Telegram 配置并无感重启 proxy-guard。")
		return nil
	}

	tok := strings.TrimSpace(*token)
	admRaw := strings.TrimSpace(*admin)
	if tok == "" && admRaw == "" {
		if deps.interactive() {
			subDeps := deps
			subDeps.DefaultConfig = *cfgPath
			return menuTelegram(ctx, bufio.NewReader(deps.Stdin), subDeps)
		}
		if beforeErr == nil {
			fmt.Fprintln(deps.Stdout, formatExistingTGLine(beforeCfg))
			return nil
		}
		return errors.New("usage: pg tg [list|add|del|clear] or pg tg --token <bot_token> --admin <id1,id2>")
	}

	if beforeErr == nil {
		fmt.Fprintln(deps.Stdout, formatExistingTGLine(beforeCfg))
	}
	if tok == "" && beforeErr == nil && strings.TrimSpace(beforeCfg.Telegram.BotToken) != "" {
		tok = beforeCfg.Telegram.BotToken
	}
	var ids []int64
	if admRaw != "" {
		var err error
		ids, err = ops.ParseAdminIDs(admRaw)
		if err != nil {
			return err
		}
	} else if beforeErr == nil && len(beforeCfg.Telegram.AdminIDs) > 0 {
		ids = append([]int64(nil), beforeCfg.Telegram.AdminIDs...)
	}
	if err := ops.UpdateTelegram(ctx, *cfgPath, tok, ids, deps.Runner); err != nil {
		return err
	}
	fmt.Fprintf(deps.Stdout, "✓ Telegram 配置已更新 | 现有 TG 管理员名单 (%d): %s，proxy-guard 已无感重启 (sing-box 零断连)。\n",
		len(ids), ops.FormatAdminIDs(ids))
	return nil
}

func executeTGAdd(ctx context.Context, cfgPath, tokOpt, rawIDs string, deps Deps) error {
	ids, err := ops.ParseAdminIDs(rawIDs)
	if err != nil {
		return err
	}
	updated, err := ops.AddTelegramAdmins(ctx, cfgPath, tokOpt, ids, deps.Runner)
	if err != nil {
		return err
	}
	fmt.Fprintf(deps.Stdout, "✓ 已添加 TG 管理员 | 现有 TG 管理员名单 (%d): %s，proxy-guard 已无感重启 (sing-box 零断连)。\n",
		len(updated), ops.FormatAdminIDs(updated))
	return nil
}

func executeTGDel(ctx context.Context, cfgPath, rawIDs string, deps Deps) error {
	ids, err := ops.ParseAdminIDs(rawIDs)
	if err != nil {
		return err
	}
	updated, err := ops.RemoveTelegramAdmins(ctx, cfgPath, ids, deps.Runner)
	if err != nil {
		return err
	}
	fmt.Fprintf(deps.Stdout, "✓ 已删除 TG 管理员 | 现有 TG 管理员名单 (%d): %s，proxy-guard 已无感重启 (sing-box 零断连)。\n",
		len(updated), ops.FormatAdminIDs(updated))
	return nil
}

func runEditCmd(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("edit", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cfgPath := fs.String("c", deps.DefaultConfig, "path to config.yaml")
	if err := fs.Parse(reorderFlagsFirst(args, nil)); err != nil {
		return err
	}

	res, err := ops.EditConfig(ctx, ops.EditOptions{
		ConfigPath:     *cfgPath,
		LogrotatePath:  deps.LogrotatePath,
		NonInteractive: !deps.interactive(),
		Stdin:          deps.Stdin,
		Stdout:         deps.Stdout,
		EditorFunc:     deps.EditorFunc,
		Runner:         deps.Runner,
	})
	if err != nil {
		return err
	}
	if res.Changed {
		if res.SingBoxChanged {
			fmt.Fprintln(deps.Stdout, "✓ 配置校验通过，已同步更新护栏并重启 sing-box 与 proxy-guard。")
		} else {
			fmt.Fprintln(deps.Stdout, "✓ 配置校验通过，已无感重启 proxy-guard (sing-box 零断连)。")
		}
	}
	return nil
}

func runStatusCmd(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cfgPath := fs.String("c", deps.DefaultConfig, "path to config.yaml")
	if err := fs.Parse(reorderFlagsFirst(args, nil)); err != nil {
		return err
	}

	sbState := ops.QueryServiceStatus(ctx, "sing-box", deps.Runner)
	pgState := ops.QueryServiceStatus(ctx, "proxy-guard", deps.Runner)
	fmt.Fprintf(deps.Stdout, "版本       : %s\n", buildinfo.Summary())
	fmt.Fprintf(deps.Stdout, "sing-box   : %s\n", sbState)
	fmt.Fprintf(deps.Stdout, "proxy-guard: %s\n", pgState)
	if cfg, err := config.LoadFile(*cfgPath); err == nil {
		fmt.Fprintf(deps.Stdout, "配置文件   : %s (用户: %d, 中转: %d, 端口: %d)\n",
			*cfgPath, len(cfg.Users), len(cfg.Relays), len(cfg.ProxyPorts))
	}
	return nil
}

func runRestartCmd(ctx context.Context, args []string, deps Deps) error {
	boolFlags := map[string]bool{"all": true}
	fs := flag.NewFlagSet("restart", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	all := fs.Bool("all", false, "also restart sing-box")
	if err := fs.Parse(reorderFlagsFirst(args, boolFlags)); err != nil {
		return err
	}
	if err := ops.RestartServicesMinimal(ctx, *all, deps.Runner); err != nil {
		return err
	}
	if *all {
		fmt.Fprintln(deps.Stdout, "✓ 已重启 sing-box 与 proxy-guard。")
	} else {
		fmt.Fprintln(deps.Stdout, "✓ 已重启 proxy-guard。")
	}
	return nil
}

func runLogCmd(ctx context.Context, args []string, deps Deps) error {
	boolFlags := map[string]bool{"f": true, "follow": true}
	fs := flag.NewFlagSet("log", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	lines := fs.Int("n", 100, "number of recent log lines")
	follow := fs.Bool("f", false, "follow live journald output")
	followLong := fs.Bool("follow", false, "follow live journald output")
	if err := fs.Parse(reorderFlagsFirst(args, boolFlags)); err != nil {
		return err
	}

	if *follow || *followLong {
		cmd := exec.CommandContext(ctx, "journalctl", "-u", "proxy-guard", "-n", fmt.Sprintf("%d", *lines), "-f")
		cmd.Stdin = os.Stdin
		cmd.Stdout = deps.Stdout
		cmd.Stderr = deps.Stderr
		return cmd.Run()
	}

	stdout, stderr, err := deps.Runner.Run(ctx, "journalctl", "-u", "proxy-guard", "-n", fmt.Sprintf("%d", *lines), "--no-pager")
	if err != nil {
		return fmt.Errorf("journalctl failed: %w: %s", err, strings.TrimSpace(string(stderr)))
	}
	fmt.Fprint(deps.Stdout, string(stdout))
	return nil
}

func runFixCmd(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("fix", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cfgPath := fs.String("c", deps.DefaultConfig, "path to config.yaml")
	if err := fs.Parse(reorderFlagsFirst(args, nil)); err != nil {
		return err
	}
	return ops.RunFix(ctx, ops.FixOptions{
		ConfigPath:      *cfgPath,
		SystemdUnitPath: deps.SystemdUnitPath,
		LogrotatePath:   deps.LogrotatePath,
		Discover:        deps.Discover,
		Stdout:          deps.Stdout,
		Stderr:          deps.Stderr,
		Runner:          deps.Runner,
		LookPath:        deps.LookPath,
	})
}

func runUpdateCmd(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	targetVer := fs.String("v", "", "optional release tag (default latest)")
	repo := fs.String("repo", "", "override GitHub owner/repo")
	if err := fs.Parse(reorderFlagsFirst(args, nil)); err != nil {
		return err
	}
	_, err := ops.RunSelfUpdate(ctx, ops.UpdateOptions{
		Repo:          *repo,
		TargetVersion: *targetVer,
		APIBaseURL:    deps.UpdateAPIBase,
		Arch:          deps.UpdateArch,
		BinaryPath:    deps.BinaryPath,
		SymlinkPath:   deps.SymlinkPath,
		HTTPClient:    deps.HTTPClient,
		Stdout:        deps.Stdout,
		Runner:        deps.Runner,
	})
	return err
}

func runUninstallCmd(ctx context.Context, args []string, deps Deps) error {
	boolFlags := map[string]bool{"y": true, "yes": true}
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cfgPath := fs.String("c", deps.DefaultConfig, "path to config.yaml")
	yes := fs.Bool("y", false, "skip confirmation prompt")
	yesLong := fs.Bool("yes", false, "skip confirmation prompt")
	if err := fs.Parse(reorderFlagsFirst(args, boolFlags)); err != nil {
		return err
	}
	err := ops.RunUninstall(ctx, ops.UninstallOptions{
		ConfigPath:      *cfgPath,
		SystemdUnitPath: deps.SystemdUnitPath,
		LogrotatePath:   deps.LogrotatePath,
		BinaryPath:      deps.BinaryPath,
		SymlinkPath:     deps.SymlinkPath,
		FallbackSingBox: deps.Discover,
		AssumeYes:       *yes || *yesLong,
		Stdin:           deps.Stdin,
		Stdout:          deps.Stdout,
		Runner:          deps.Runner,
	})
	if errors.Is(err, ops.ErrUninstallAborted) {
		return nil
	}
	return err
}

func loadConfigFromArgs(name string, args []string, defaultCfg string, stderr io.Writer) (*config.Config, error) {
	if defaultCfg == "" {
		defaultCfg = defaultConfigPath
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("c", defaultCfg, "path to proxy-guard config.yaml")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	return config.LoadFile(*cfgPath)
}

func runDaemon(ctx context.Context, args []string, deps Deps) error {
	cfg, err := loadConfigFromArgs("run", args, deps.DefaultConfig, deps.Stderr)
	if err != nil {
		return err
	}
	sigCtx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	rt, err := app.NewRuntime(cfg, app.Options{
		Runner: deps.Runner,
		OnStartup: func(reason store.ExitReason) {
			fmt.Fprintf(deps.Stdout, "proxy-guard started (previous exit: %s)\n", reason)
		},
		OnDataSourceAlert: func(msg string) {
			fmt.Fprintf(deps.Stderr, "alert: %s\n", msg)
		},
	})
	if err != nil {
		return err
	}
	return rt.Run(sigCtx)
}

func runPreflight(ctx context.Context, args []string, deps Deps) error {
	cfg, err := loadConfigFromArgs("preflight", args, deps.DefaultConfig, deps.Stderr)
	if err != nil {
		return err
	}
	res, err := singbox.RunPreflight(ctx, cfg, deps.Runner, deps.LookPath)
	if err != nil {
		return err
	}
	for _, w := range res.Warnings {
		fmt.Fprintf(deps.Stderr, "warning: %s\n", w)
	}
	fmt.Fprintf(deps.Stdout, "preflight passed (sing-box %s)\n", res.SingBoxVersion)
	return nil
}

func runGenConfig(args []string, deps Deps) error {
	cfg, err := loadConfigFromArgs("gen-config", args, deps.DefaultConfig, deps.Stderr)
	if err != nil {
		return err
	}
	secret, generated, err := singbox.WriteGuardConfig(cfg)
	if err != nil {
		return err
	}
	fmt.Fprintf(deps.Stdout, "generated sing-box guard config: %s\n", cfg.SingBox.GuardConfigOutput)
	if generated {
		fmt.Fprintf(deps.Stdout, "generated random 32-byte clash_api.secret (save into config.yaml): %s\n", secret)
	}
	return nil
}

func runVerifyConfig(ctx context.Context, args []string, deps Deps) error {
	cfg, err := loadConfigFromArgs("verify-config", args, deps.DefaultConfig, deps.Stderr)
	if err != nil {
		return err
	}
	if err := singbox.VerifyMerged(ctx, cfg, deps.Runner); err != nil {
		return err
	}
	fmt.Fprintln(deps.Stdout, "sing-box merged config verification passed")
	return nil
}

func runBackup(ctx context.Context, args []string, deps Deps) error {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	cfgPath := fs.String("c", deps.DefaultConfig, "path to proxy-guard config.yaml")
	outPath := fs.String("o", "", "optional output file path for encrypted .tar.gz.age archive")
	if err := fs.Parse(reorderFlagsFirst(args, nil)); err != nil {
		return err
	}
	cfg, err := config.LoadFile(*cfgPath)
	if err != nil {
		return err
	}
	st, err := store.Open(filepath.Join(cfg.DataDir, app.DBFileName))
	if err != nil {
		return err
	}
	defer st.Close()

	fname, ciphertext, err := backup.CreateEncryptedArchive(ctx, cfg, st, time.Now())
	if err != nil {
		return err
	}
	dst := *outPath
	if dst == "" {
		dst = filepath.Join(cfg.DataDir, fname)
	}
	if err := os.WriteFile(dst, ciphertext, 0o600); err != nil {
		return fmt.Errorf("write encrypted backup: %w", err)
	}
	fmt.Fprintf(deps.Stdout, "encrypted backup written: %s (%d bytes)\n", dst, len(ciphertext))
	return nil
}

// reorderFlagsFirst allows users to write flags either before or after positional
// arguments (e.g. `pg url alice --json` as well as `pg url --json alice`).
func reorderFlagsFirst(args []string, boolFlags map[string]bool) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			if strings.Contains(name, "=") {
				continue
			}
			if boolFlags != nil && boolFlags[name] {
				continue
			}
			if i+1 < len(args) {
				flags = append(flags, args[i+1])
				i++
			}
			continue
		}
		pos = append(pos, a)
	}
	return append(flags, pos...)
}
