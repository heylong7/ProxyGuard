package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"proxy-guard/internal/buildinfo"
	"proxy-guard/internal/config"
	"proxy-guard/internal/ops"
	"proxy-guard/internal/singbox"
)

const (
	ansiReset  = "\033[0m"
	ansiCyan   = "\033[36m"
	ansiGreen  = "\033[32m"
	ansiYellow = "\033[33m"
	ansiRed    = "\033[31m"
	ansiBold   = "\033[1m"
)

func colorStatusBadge(state string) string {
	if strings.EqualFold(state, "active") {
		return ansiGreen + "● 运行中" + ansiReset
	}
	return ansiRed + "○ " + state + ansiReset
}

func runInteractiveMenu(ctx context.Context, deps Deps) error {
	r := bufio.NewReader(deps.Stdin)

	for {
		cfg, cfgErr := config.LoadFile(deps.DefaultConfig)
		sbState := ops.QueryServiceStatus(ctx, "sing-box", deps.Runner)
		pgState := ops.QueryServiceStatus(ctx, "proxy-guard", deps.Runner)

		fmt.Fprintf(deps.Stdout, "\n%s────────────────────────────────────────────────────────%s\n", ansiCyan, ansiReset)
		fmt.Fprintf(deps.Stdout, "  %sProxyGuard 管理面板 (pg)%s  [%s]\n", ansiBold, ansiReset, buildinfo.Version)
		fmt.Fprintf(deps.Stdout, "  sing-box    : %s\n", colorStatusBadge(sbState))
		if cfgErr == nil {
			fmt.Fprintf(deps.Stdout, "  proxy-guard : %s  | 用户: %d | 中转: %d\n",
				colorStatusBadge(pgState), len(cfg.Users), len(cfg.Relays))
		} else {
			fmt.Fprintf(deps.Stdout, "  proxy-guard : %s  | %s尚未完成初始化配置%s\n",
				colorStatusBadge(pgState), ansiYellow, ansiReset)
		}
		fmt.Fprintf(deps.Stdout, "%s────────────────────────────────────────────────────────%s\n", ansiCyan, ansiReset)
		fmt.Fprintf(deps.Stdout, "  %s1.%s 用户管理   (查看 / 添加 / 删除 / 导出链接 & 出站 JSON)\n", ansiYellow, ansiReset)
		fmt.Fprintf(deps.Stdout, "  %s2.%s 中转管理   (查看 / 添加 / 删除 / ufw 白名单同步)\n", ansiYellow, ansiReset)
		fmt.Fprintf(deps.Stdout, "  %s3.%s Telegram   (配置或修改 Bot Token 与管理员 ID)\n", ansiYellow, ansiReset)
		fmt.Fprintf(deps.Stdout, "  %s4.%s 编辑配置   (调起编辑器修改完整 config.yaml 并自动校验)\n", ansiYellow, ansiReset)
		fmt.Fprintf(deps.Stdout, "  %s5.%s 服务与维护 (状态详情 / 重启 / 日志 / 预检修复 / 加密备份)\n", ansiYellow, ansiReset)
		fmt.Fprintf(deps.Stdout, "  %s6.%s 更新与卸载 (在线更新版本 / 不断流彻底卸载)\n", ansiYellow, ansiReset)
		if cfgErr != nil {
			fmt.Fprintf(deps.Stdout, "  %s7.%s 立即运行首次初始化安装向导 (install)\n", ansiYellow, ansiReset)
		}
		fmt.Fprintf(deps.Stdout, "  %s0.%s 退出\n", ansiYellow, ansiReset)
		fmt.Fprintf(deps.Stdout, "%s────────────────────────────────────────────────────────%s\n", ansiCyan, ansiReset)
		fmt.Fprint(deps.Stdout, "请选择操作 [0-6]: ")

		choice, eof := menuReadLine(r)
		if choice == "" && eof {
			return nil
		}

		var actionErr error
		switch choice {
		case "0", "q", "quit", "exit":
			return nil
		case "1":
			actionErr = menuUsers(ctx, r, deps)
		case "2":
			actionErr = menuRelays(ctx, r, deps)
		case "3":
			actionErr = menuTelegram(ctx, r, deps)
		case "4":
			actionErr = runEditCmd(ctx, nil, deps)
		case "5":
			actionErr = menuServiceAndOps(ctx, r, deps)
		case "6":
			uninstalled, err := menuUpdateAndUninstall(ctx, r, deps)
			if uninstalled {
				return err
			}
			actionErr = err
		case "7":
			if cfgErr != nil {
				actionErr = runInstallCmd(ctx, nil, deps)
			}
		default:
			if choice != "" {
				fmt.Fprintf(deps.Stdout, "%s! 无效选项 %q%s\n", ansiRed, choice, ansiReset)
			}
		}

		if actionErr != nil {
			fmt.Fprintf(deps.Stderr, "%s! 操作失败: %v%s\n", ansiRed, actionErr, ansiReset)
		}
		if eof {
			return nil
		}
	}
}

func menuUsers(ctx context.Context, r *bufio.Reader, deps Deps) error {
	fmt.Fprintf(deps.Stdout, "\n%s[用户管理]%s\n", ansiBold, ansiReset)
	fmt.Fprintf(deps.Stdout, "  %s1.%s 查看全部用户与分享链接 (URI)\n", ansiYellow, ansiReset)
	fmt.Fprintf(deps.Stdout, "  %s2.%s 添加用户 (支持同端口多 UUID / 多入站选择)\n", ansiYellow, ansiReset)
	fmt.Fprintf(deps.Stdout, "  %s3.%s 删除用户\n", ansiYellow, ansiReset)
	fmt.Fprintf(deps.Stdout, "  %s4.%s 导出 sing-box 标准出站 JSON 片段\n", ansiYellow, ansiReset)
	fmt.Fprintf(deps.Stdout, "  %s0.%s 返回上级菜单\n", ansiYellow, ansiReset)
	fmt.Fprint(deps.Stdout, "请选择 [0-4]: ")

	sub, eof := menuReadLine(r)
	switch sub {
	case "", "0":
		return nil
	case "1":
		return runURLCmd(ctx, nil, deps)
	case "2":
		cfg, err := config.LoadFile(deps.DefaultConfig)
		if err != nil {
			return err
		}
		inbounds, err := singbox.ScanProxyInbounds(cfg.SingBox.MainConfig, cfg.SingBox.ConfDir, cfg.SingBox.GuardConfigOutput)
		if err != nil {
			return err
		}
		unmanaged := make(map[string]struct{}, len(cfg.SingBox.UnmanagedInbounds))
		for _, t := range cfg.SingBox.UnmanagedInbounds {
			unmanaged[t] = struct{}{}
		}
		var managedTags []string
		for _, inb := range inbounds {
			if _, skip := unmanaged[inb.Tag]; !skip && singbox.SupportsMultiUser(inb) {
				managedTags = append(managedTags, inb.Tag)
			}
		}

		fmt.Fprint(deps.Stdout, "请输入要添加的用户名 (多个用空格分隔): ")
		namesLine, lineEOF := menuReadLine(r)
		names := strings.Fields(namesLine)
		if len(names) == 0 {
			return nil
		}

		var targetTags []string
		if len(managedTags) > 1 && !lineEOF && !eof {
			fmt.Fprintf(deps.Stdout, "当前已纳管多用户入站: %s\n", strings.Join(managedTags, ", "))
			fmt.Fprint(deps.Stdout, "指定目标入站 tag (多个用逗号分隔，直接回车同步到全部已纳管入站): ")
			inbLine, _ := menuReadLine(r)
			if inbLine != "" {
				for _, t := range strings.Split(inbLine, ",") {
					if clean := strings.TrimSpace(t); clean != "" {
						targetTags = append(targetTags, clean)
					}
				}
			}
		}

		customUUID := ""
		if len(names) == 1 && !lineEOF && !eof {
			fmt.Fprint(deps.Stdout, "指定 UUID (直接回车自动生成): ")
			customUUID, _ = menuReadLine(r)
		}

		args := append([]string(nil), names...)
		if len(targetTags) > 0 {
			args = append(args, "--inbound", strings.Join(targetTags, ","))
		}
		if strings.TrimSpace(customUUID) != "" {
			args = append(args, "--uuid", strings.TrimSpace(customUUID))
		}
		return runAddUserCmd(ctx, args, deps)

	case "3":
		fmt.Fprint(deps.Stdout, "请输入要删除的用户名 (多个用空格分隔): ")
		namesLine, _ := menuReadLine(r)
		names := strings.Fields(namesLine)
		if len(names) == 0 {
			return nil
		}
		return runDelUserCmd(ctx, names, deps)

	case "4":
		fmt.Fprint(deps.Stdout, "指定用户名 (直接回车导出全部用户): ")
		u, _ := menuReadLine(r)
		args := []string{"--json"}
		if u != "" {
			args = append(args, u)
		}
		return runURLCmd(ctx, args, deps)

	default:
		return fmt.Errorf("无效选项 %q", sub)
	}
}

func menuRelays(ctx context.Context, r *bufio.Reader, deps Deps) error {
	fmt.Fprintf(deps.Stdout, "\n%s[中转管理]%s\n", ansiBold, ansiReset)
	fmt.Fprintf(deps.Stdout, "  %s1.%s 查看当前中转列表\n", ansiYellow, ansiReset)
	fmt.Fprintf(deps.Stdout, "  %s2.%s 添加或更新中转机\n", ansiYellow, ansiReset)
	fmt.Fprintf(deps.Stdout, "  %s3.%s 删除中转机\n", ansiYellow, ansiReset)
	fmt.Fprintf(deps.Stdout, "  %s0.%s 返回上级菜单\n", ansiYellow, ansiReset)
	fmt.Fprint(deps.Stdout, "请选择 [0-3]: ")

	sub, _ := menuReadLine(r)
	switch sub {
	case "", "0":
		return nil
	case "1":
		return runRelayCmd(ctx, []string{"list"}, deps)
	case "2":
		fmt.Fprint(deps.Stdout, "中转机名称 (例如 中转A): ")
		name, _ := menuReadLine(r)
		if name == "" {
			return nil
		}
		fmt.Fprint(deps.Stdout, "中转机源 IP (多个用逗号分隔，支持 IPv4/IPv6): ")
		ipsRaw, _ := menuReadLine(r)
		ips, err := ops.NormalizeIPList(ipsRaw)
		if err != nil {
			return err
		}
		fmt.Fprint(deps.Stdout, "是否为单人独占中转 (支持按 IP 一键封禁)? [y/N]: ")
		exclAns, _ := menuReadLine(r)
		fmt.Fprint(deps.Stdout, "是否同步添加代理端口的 ufw allow 白名单 (pg-relay)? [y/N]: ")
		ufwAns, _ := menuReadLine(r)

		relay := config.RelayConfig{
			Name:      name,
			IPs:       ips,
			Exclusive: isAffirmative(exclAns),
		}
		if err := ops.UpsertRelay(ctx, deps.DefaultConfig, relay, isAffirmative(ufwAns), deps.Runner); err != nil {
			return err
		}
		if err := ops.RestartServicesMinimal(ctx, false, deps.Runner); err != nil {
			return err
		}
		fmt.Fprintf(deps.Stdout, "✓ 已保存中转机 %s，proxy-guard 已无感重启。\n", relay.Name)
		return nil

	case "3":
		fmt.Fprint(deps.Stdout, "请输入要删除的中转机名称: ")
		name, _ := menuReadLine(r)
		if name == "" {
			return nil
		}
		fmt.Fprint(deps.Stdout, "是否同步移除该中转机的 pg-relay ufw allow 规则? [y/N]: ")
		ufwAns, _ := menuReadLine(r)
		args := []string{"del", name}
		if isAffirmative(ufwAns) {
			args = append(args, "--ufw")
		}
		return runRelayCmd(ctx, args, deps)

	default:
		return fmt.Errorf("无效选项 %q", sub)
	}
}

func menuTelegram(ctx context.Context, r *bufio.Reader, deps Deps) error {
	fmt.Fprintf(deps.Stdout, "\n%s[Telegram Bot 配置]%s\n", ansiBold, ansiReset)
	fmt.Fprint(deps.Stdout, "请输入 Bot Token (输入 clear 清空禁用，直接回车返回): ")
	tok, _ := menuReadLine(r)
	if tok == "" {
		return nil
	}
	if strings.EqualFold(tok, "clear") {
		return runTGCmd(ctx, []string{"--clear"}, deps)
	}
	fmt.Fprint(deps.Stdout, "请输入管理员数字 ID (多个用逗号分隔): ")
	adm, _ := menuReadLine(r)
	return runTGCmd(ctx, []string{"--token", tok, "--admin", adm}, deps)
}

func menuServiceAndOps(ctx context.Context, r *bufio.Reader, deps Deps) error {
	fmt.Fprintf(deps.Stdout, "\n%s[服务与维护]%s\n", ansiBold, ansiReset)
	fmt.Fprintf(deps.Stdout, "  %s1.%s 查看完整配置与状态摘要 (info)\n", ansiYellow, ansiReset)
	fmt.Fprintf(deps.Stdout, "  %s2.%s 重启 proxy-guard (不影响在线连接)\n", ansiYellow, ansiReset)
	fmt.Fprintf(deps.Stdout, "  %s3.%s 重启 sing-box 与 proxy-guard\n", ansiYellow, ansiReset)
	fmt.Fprintf(deps.Stdout, "  %s4.%s 查看近期运行日志 (最近 100 行)\n", ansiYellow, ansiReset)
	fmt.Fprintf(deps.Stdout, "  %s5.%s 一键预检与兼容修复 (fix)\n", ansiYellow, ansiReset)
	fmt.Fprintf(deps.Stdout, "  %s6.%s 生成 age 加密备份包 (backup)\n", ansiYellow, ansiReset)
	fmt.Fprintf(deps.Stdout, "  %s0.%s 返回上级菜单\n", ansiYellow, ansiReset)
	fmt.Fprint(deps.Stdout, "请选择 [0-6]: ")

	sub, _ := menuReadLine(r)
	switch sub {
	case "", "0":
		return nil
	case "1":
		return runInfoCmd(ctx, nil, deps)
	case "2":
		return runRestartCmd(ctx, nil, deps)
	case "3":
		return runRestartCmd(ctx, []string{"--all"}, deps)
	case "4":
		return runLogCmd(ctx, []string{"-n", "100"}, deps)
	case "5":
		return runFixCmd(ctx, nil, deps)
	case "6":
		return runBackup(ctx, nil, deps)
	default:
		return fmt.Errorf("无效选项 %q", sub)
	}
}

func menuUpdateAndUninstall(ctx context.Context, r *bufio.Reader, deps Deps) (bool, error) {
	fmt.Fprintf(deps.Stdout, "\n%s[更新与卸载]%s\n", ansiBold, ansiReset)
	fmt.Fprintf(deps.Stdout, "  %s1.%s 在线检查并更新到最新 Release (校验 SHA256)\n", ansiYellow, ansiReset)
	fmt.Fprintf(deps.Stdout, "  %s2.%s 彻底卸载 ProxyGuard (保留现有 sing-box 多用户不断流)\n", ansiYellow, ansiReset)
	fmt.Fprintf(deps.Stdout, "  %s0.%s 返回上级菜单\n", ansiYellow, ansiReset)
	fmt.Fprint(deps.Stdout, "请选择 [0-2]: ")

	sub, _ := menuReadLine(r)
	switch sub {
	case "", "0":
		return false, nil
	case "1":
		return false, runUpdateCmd(ctx, nil, deps)
	case "2":
		fmt.Fprint(deps.Stdout, "确认彻底卸载 ProxyGuard 并删除 /etc/proxy-guard 与历史数据库？[y/N]: ")
		ans, _ := menuReadLine(r)
		if !isAffirmative(ans) {
			fmt.Fprintln(deps.Stdout, "已取消卸载。")
			return false, nil
		}
		err := ops.RunUninstall(ctx, ops.UninstallOptions{
			ConfigPath:      deps.DefaultConfig,
			SystemdUnitPath: deps.SystemdUnitPath,
			LogrotatePath:   deps.LogrotatePath,
			BinaryPath:      deps.BinaryPath,
			SymlinkPath:     deps.SymlinkPath,
			FallbackSingBox: deps.Discover,
			AssumeYes:       true,
			Stdin:           deps.Stdin,
			Stdout:          deps.Stdout,
			Runner:          deps.Runner,
		})
		return err == nil, err
	default:
		return false, fmt.Errorf("无效选项 %q", sub)
	}
}

func menuReadLine(r *bufio.Reader) (string, bool) {
	line, err := r.ReadString('\n')
	return strings.TrimSpace(line), errors.Is(err, io.EOF)
}

func isAffirmative(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "y", "yes", "1", "true":
		return true
	default:
		return false
	}
}
