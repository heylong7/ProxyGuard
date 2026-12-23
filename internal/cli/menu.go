package cli

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"proxy-guard/internal/api"
	"proxy-guard/internal/config"
	"proxy-guard/internal/core"
	"proxy-guard/internal/store"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/huh"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/lipgloss/table"
	"github.com/mdp/qrterminal/v3"
)

const (
	backOption    = "__back__"
	addUserOption = "__add_user__"
)

var defaultFormTheme = huh.ThemeCharm()

func runForm(groups ...*huh.Group) error {
	return huh.NewForm(groups...).
		WithTheme(defaultFormTheme).
		WithProgramOptions(tea.WithOutput(os.Stderr), tea.WithFPS(20)).
		Run()
}

func runMainMenu(cfgPath string, client *api.Client) error {
	for {
		var action string
		err := huh.NewSelect[string]().
			Title("ProxyGuard 主菜单").
			Options(
				huh.NewOption("1. 基础配置", "base_menu"),
				huh.NewOption("2. 查看状态与全员列表", "status"),
				huh.NewOption("3. 用户管理", "users"),
				huh.NewOption("4. 协议管理", "protocols"),
				huh.NewOption("5. 域名黑白名单", "domains"),
				huh.NewOption("0. 退出", "exit"),
			).
			Value(&action).
			Run()
		if err != nil || action == "exit" {
			return nil
		}

		var runErr error
		switch action {
		case "base_menu":
			runErr = menuBaseConfig(client)
		case "status":
			runErr = printStatus(client, "")
		case "users":
			runErr = menuManageUser(client)
		case "protocols":
			runErr = menuProtocols(client)
		case "domains":
			runErr = menuDomainLists(client)
		}
		if runErr != nil && !errors.Is(runErr, huh.ErrUserAborted) {
			fmt.Printf("操作失败: %v\n", runErr)
		}
		fmt.Println()
	}
}

func menuBaseConfig(client *api.Client) error {
	for {
		var op string
		err := huh.NewSelect[string]().
			Title("基础配置").
			Options(
				huh.NewOption("账期与限速（公网地址 / 重置日 / 月上限 / 默认限速）", "billing"),
				huh.NewOption("Telegram 与 LLM 配置", "tg_llm"),
				huh.NewOption("订阅接口配置", "sub"),
				huh.NewOption("← 返回上一页", backOption),
			).
			Value(&op).
			Run()
		if err != nil {
			if errors.Is(err, huh.ErrUserAborted) {
				return nil
			}
			return err
		}
		if op == backOption {
			return nil
		}
		var subErr error
		switch op {
		case "billing":
			subErr = menuBaseBilling(client)
		case "tg_llm":
			subErr = menuTelegramLLM(client)
		case "sub":
			subErr = menuSubscription(client)
		}
		if subErr != nil && !errors.Is(subErr, huh.ErrUserAborted) {
			fmt.Printf("操作失败: %v\n", subErr)
		}
		fmt.Println()
	}
}

func menuAddUser(client *api.Client) error {
	var name, trafficStr, speedStr, expireStr, customUUID string
	trafficStr = "100G"
	speedStr = "30"
	expireStr = "30d"

	err := runForm(
		huh.NewGroup(
			huh.NewInput().Title("用户名").Placeholder("例如 alice").Value(&name).Validate(func(s string) error {
				if strings.TrimSpace(s) == "" {
					return fmt.Errorf("用户名不能为空")
				}
				return nil
			}),
			huh.NewInput().Title("月流量上限（0 表示不限）").Placeholder("例如 100G / 500G / 0").Value(&trafficStr),
			huh.NewInput().Title("单用户限速 Mbps（0 表示不限或用全局默认）").Placeholder("例如 30").Value(&speedStr),
			huh.NewInput().Title("有效期（如 30d / 2027-01-01 / never）").Value(&expireStr),
			huh.NewInput().Title("自定义 UUID（留空自动生成，迁移老用户时可填）").Value(&customUUID),
		),
	)
	if err != nil {
		return err
	}
	limitBytes, err := config.ParseBytes(trafficStr)
	if err != nil {
		return err
	}
	speed, err := strconv.Atoi(strings.TrimSpace(speedStr))
	if err != nil || speed < 0 {
		return fmt.Errorf("限速必须是非负整数 Mbps")
	}
	resp, err := client.AddUser(api.AddUserRequest{
		Name:              strings.TrimSpace(name),
		UUID:              strings.TrimSpace(customUUID),
		TrafficLimitBytes: limitBytes,
		SpeedLimitMbps:    speed,
		ExpireSpec:        strings.TrimSpace(expireStr),
	})
	if err != nil {
		return err
	}
	fmt.Printf("已添加用户 %s\n", resp.User.Name)
	printShareLinks(resp.Links, resp.SubURL, false)
	return nil
}

func menuManageUser(client *api.Client) error {
	for {
		users, err := client.ListUsers()
		if err != nil {
			return err
		}
		opts := make([]huh.Option[string], 0, len(users)+2)
		opts = append(opts, huh.NewOption("+ 新增拼车用户", addUserOption))
		for _, u := range users {
			label := fmt.Sprintf("%s  [%s | %s / %s | %d Mbps]",
				u.Name, u.Status, config.FormatBytes(u.UsedBytes), formatLimit(u.TrafficLimitBytes), u.SpeedLimitMbps)
			opts = append(opts, huh.NewOption(label, u.Name))
		}
		opts = append(opts, huh.NewOption("← 返回上一页", backOption))

		var name string
		err = huh.NewSelect[string]().Title("用户管理（选择新增或管理已有用户）").Options(opts...).Value(&name).Run()
		if err != nil {
			if errors.Is(err, huh.ErrUserAborted) {
				return nil
			}
			return err
		}
		if name == backOption || name == "" {
			return nil
		}
		if name == addUserOption {
			if err := menuAddUser(client); err != nil && !errors.Is(err, huh.ErrUserAborted) {
				fmt.Printf("操作失败: %v\n", err)
			}
			fmt.Println()
			continue
		}

		var op string
		err = huh.NewSelect[string]().
			Title(fmt.Sprintf("管理用户: %s", name)).
			Options(
				huh.NewOption("查看详情与近期访问域名", "detail"),
				huh.NewOption("查看分享链接", "url"),
				huh.NewOption("显示分享二维码", "qr"),
				huh.NewOption("修改限速 / 流量上限 / 有效期（即时生效）", "edit"),
				huh.NewOption("清零本周期已用流量", "reset"),
				huh.NewOption("禁用该用户（立即断流）", "disable"),
				huh.NewOption("恢复启用该用户", "enable"),
				huh.NewOption("删除该用户", "delete"),
				huh.NewOption("← 返回上一页", backOption),
			).
			Value(&op).
			Run()
		if err != nil {
			if errors.Is(err, huh.ErrUserAborted) {
				continue
			}
			return err
		}
		if op == backOption {
			continue
		}

		switch op {
		case "detail":
			return printStatus(client, name)
		case "url":
			d, err := client.GetUser(name)
			if err != nil {
				return err
			}
			printShareLinks(d.Links, d.SubURL, false)
			return nil
		case "qr":
			d, err := client.GetUser(name)
			if err != nil {
				return err
			}
			printShareLinks(d.Links, d.SubURL, true)
			return nil
		case "edit":
			return menuEditUser(client, name)
		case "reset":
			_, err = client.UpdateUser(name, api.UpdateUserRequest{ResetTraffic: true})
			if err == nil {
				fmt.Printf("已清零 %s 本周期流量\n", name)
			}
			return err
		case "disable":
			f := false
			_, err = client.UpdateUser(name, api.UpdateUserRequest{Enabled: &f})
			if err == nil {
				fmt.Printf("已禁用 %s 并断开连接\n", name)
			}
			return err
		case "enable":
			tr := true
			_, err = client.UpdateUser(name, api.UpdateUserRequest{Enabled: &tr})
			if err == nil {
				fmt.Printf("已启用 %s\n", name)
			}
			return err
		case "delete":
			var confirm bool
			if err := huh.NewConfirm().Title(fmt.Sprintf("确认永久删除用户 %s？", name)).Value(&confirm).Run(); err != nil {
				return err
			}
			if !confirm {
				return nil
			}
			if err := client.DeleteUser(name); err != nil {
				return err
			}
			fmt.Printf("已删除用户 %s\n", name)
			return nil
		}
	}
}

func menuEditUser(client *api.Client, name string) error {
	var trafficStr, speedStr, expireStr string
	err := runForm(
		huh.NewGroup(
			huh.NewInput().Title("新月流量上限（留空不改，0 不限，如 200G）").Value(&trafficStr),
			huh.NewInput().Title("新限速 Mbps（留空不改，0 不限，如 50）").Value(&speedStr),
			huh.NewInput().Title("续期或改到期（留空不改，如 +30d / 2027-06-01 / never）").Value(&expireStr),
		),
	)
	if err != nil {
		return err
	}
	var req api.UpdateUserRequest
	if s := strings.TrimSpace(trafficStr); s != "" {
		b, err := config.ParseBytes(s)
		if err != nil {
			return err
		}
		req.TrafficLimitBytes = &b
	}
	if s := strings.TrimSpace(speedStr); s != "" {
		v, err := strconv.Atoi(s)
		if err != nil || v < 0 {
			return fmt.Errorf("限速必须是非负整数")
		}
		req.SpeedLimitMbps = &v
	}
	if s := strings.TrimSpace(expireStr); s != "" {
		req.ExpireSpec = &s
	}
	u, err := client.UpdateUser(name, req)
	if err != nil {
		return err
	}
	fmt.Printf("已更新 %s（状态: %s，限速: %d Mbps）\n", u.Name, u.Status, u.SpeedLimitMbps)
	return nil
}

func formatProtocolOption(name string, enabled bool, port uint16) string {
	if enabled {
		return fmt.Sprintf("%s（当前: true，端口 %d）", name, port)
	}
	return fmt.Sprintf("%s（当前: false）", name)
}

func menuProtocols(client *api.Client) error {
	p, err := client.GetProtocols()
	if err != nil {
		return err
	}
	var target string
	err = huh.NewSelect[string]().
		Title("选择要配置的协议（启用后自动同步所有现有用户）").
		Options(
			huh.NewOption(formatProtocolOption("VLESS-Reality", p.VLESS.Enabled, p.VLESS.ListenPort), "vless"),
			huh.NewOption(formatProtocolOption("Hysteria2", p.Hysteria2.Enabled, p.Hysteria2.ListenPort), "hy2"),
			huh.NewOption(formatProtocolOption("Shadowsocks-2022", p.Shadowsocks.Enabled, p.Shadowsocks.ListenPort), "ss"),
			huh.NewOption(formatProtocolOption("Trojan", p.Trojan.Enabled, p.Trojan.ListenPort), "trojan"),
			huh.NewOption("← 返回上一页", backOption),
		).
		Value(&target).
		Run()
	if err != nil || target == backOption {
		return err
	}

	switch target {
	case "vless":
		portStr := strconv.Itoa(int(p.VLESS.ListenPort))
		err = runForm(huh.NewGroup(
			huh.NewConfirm().Title("启用 VLESS-Reality").Value(&p.VLESS.Enabled),
			huh.NewInput().Title("监听端口").Value(&portStr),
			huh.NewInput().Title("Reality 伪装域名 (SNI)").Value(&p.VLESS.RealityServer),
		))
		if err == nil {
			if port, perr := strconv.Atoi(portStr); perr == nil && port > 0 {
				p.VLESS.ListenPort = uint16(port)
			}
		}
	case "hy2":
		portStr := strconv.Itoa(int(p.Hysteria2.ListenPort))
		err = runForm(huh.NewGroup(
			huh.NewConfirm().Title("启用 Hysteria2").Value(&p.Hysteria2.Enabled),
			huh.NewInput().Title("监听端口 (UDP)").Value(&portStr),
			huh.NewInput().Title("证书域名 (SNI)").Value(&p.Hysteria2.SNI),
			huh.NewInput().Title("证书路径 (certificate_path)").Value(&p.Hysteria2.CertPath),
			huh.NewInput().Title("私钥路径 (key_path)").Value(&p.Hysteria2.KeyPath),
		))
		if err == nil {
			if port, perr := strconv.Atoi(portStr); perr == nil && port > 0 {
				p.Hysteria2.ListenPort = uint16(port)
			}
		}
	case "ss":
		portStr := strconv.Itoa(int(p.Shadowsocks.ListenPort))
		err = runForm(huh.NewGroup(
			huh.NewConfirm().Title("启用 Shadowsocks-2022").Value(&p.Shadowsocks.Enabled),
			huh.NewInput().Title("监听端口").Value(&portStr),
		))
		if err == nil {
			if port, perr := strconv.Atoi(portStr); perr == nil && port > 0 {
				p.Shadowsocks.ListenPort = uint16(port)
			}
		}
	case "trojan":
		portStr := strconv.Itoa(int(p.Trojan.ListenPort))
		err = runForm(huh.NewGroup(
			huh.NewConfirm().Title("启用 Trojan").Value(&p.Trojan.Enabled),
			huh.NewInput().Title("监听端口").Value(&portStr),
			huh.NewInput().Title("证书域名 (SNI)").Value(&p.Trojan.SNI),
			huh.NewInput().Title("证书路径 (certificate_path)").Value(&p.Trojan.CertPath),
			huh.NewInput().Title("私钥路径 (key_path)").Value(&p.Trojan.KeyPath),
		))
		if err == nil {
			if port, perr := strconv.Atoi(portStr); perr == nil && port > 0 {
				p.Trojan.ListenPort = uint16(port)
			}
		}
	}
	if err != nil {
		return err
	}
	if _, err := client.UpdateProtocols(*p); err != nil {
		return err
	}
	fmt.Println("协议配置已更新并自动同步全部用户。")
	return nil
}

func menuDomainLists(client *api.Client) error {
	for {
		var op string
		err := huh.NewSelect[string]().
			Title("域名黑白名单").
			Options(
				huh.NewOption("域名黑名单（拦截访问）", "block"),
				huh.NewOption("告警白名单（免同域名高频告警）", "whitelist"),
				huh.NewOption("← 返回上一页", backOption),
			).
			Value(&op).
			Run()
		if err != nil {
			if errors.Is(err, huh.ErrUserAborted) {
				return nil
			}
			return err
		}
		if op == backOption {
			return nil
		}
		var subErr error
		switch op {
		case "block":
			subErr = menuBlockedDomains(client)
		case "whitelist":
			subErr = menuAlertWhitelist(client)
		}
		if subErr != nil && !errors.Is(subErr, huh.ErrUserAborted) {
			fmt.Printf("操作失败: %v\n", subErr)
		}
		fmt.Println()
	}
}

func menuAlertWhitelist(client *api.Client) error {
	cur, err := client.GetSettings()
	if err != nil {
		return err
	}
	var list []string
	if cur.AlertDomainWhitelist != nil {
		list = append(list, (*cur.AlertDomainWhitelist)...)
	}
	fmt.Printf("当前告警白名单 (%d): %s\n", len(list), strings.Join(list, ", "))

	var op string
	if err := huh.NewSelect[string]().
		Title("告警白名单（免同域名高频告警）").
		Options(
			huh.NewOption("添加白名单域名或 IP", "add"),
			huh.NewOption("移除白名单项", "del"),
			huh.NewOption("← 返回上一页", backOption),
		).
		Value(&op).
		Run(); err != nil || op == backOption {
		return nil
	}

	switch op {
	case "add":
		var item string
		if err := runForm(huh.NewGroup(
			huh.NewInput().Title("输入域名或 IP（如 landing.example.com 或 1.2.3.4）").Value(&item),
		)); err != nil {
			return err
		}
		item = strings.ToLower(strings.TrimSpace(item))
		if item == "" {
			return nil
		}
		next := append(list, item)
		cur.AlertDomainWhitelist = &next
		if _, err := client.UpdateSettings(*cur); err != nil {
			return err
		}
		fmt.Printf("已加入告警白名单 %s 并实时生效\n", item)
	case "del":
		if len(list) == 0 {
			fmt.Println("当前没有告警白名单。")
			return nil
		}
		opts := make([]huh.Option[string], 0, len(list)+1)
		for _, d := range list {
			opts = append(opts, huh.NewOption(d, d))
		}
		opts = append(opts, huh.NewOption("← 返回上一页", backOption))
		var item string
		if err := huh.NewSelect[string]().Title("选择要移除的白名单项").Options(opts...).Value(&item).Run(); err != nil || item == backOption {
			return err
		}
		filtered := make([]string, 0, len(list))
		for _, d := range list {
			if !strings.EqualFold(d, item) {
				filtered = append(filtered, d)
			}
		}
		cur.AlertDomainWhitelist = &filtered
		if _, err := client.UpdateSettings(*cur); err != nil {
			return err
		}
		fmt.Printf("已从告警白名单移除 %s 并实时生效\n", item)
	}
	return nil
}

func menuBlockedDomains(client *api.Client) error {
	list, err := client.ListBlocked()
	if err != nil {
		return err
	}
	fmt.Printf("当前黑名单域名 (%d): %s\n", len(list), strings.Join(list, ", "))

	var op string
	if err := huh.NewSelect[string]().
		Title("黑名单操作").
		Options(
			huh.NewOption("添加黑名单域名", "add"),
			huh.NewOption("移除黑名单域名", "del"),
			huh.NewOption("← 返回上一页", backOption),
		).
		Value(&op).
		Run(); err != nil || op == backOption {
		return nil
	}

	switch op {
	case "add":
		var dom string
		if err := runForm(huh.NewGroup(
			huh.NewInput().Title("输入域名（例如 ping0.cc）").Value(&dom),
		)); err != nil {
			return err
		}
		_, err := client.AddBlocked(dom)
		if err == nil {
			fmt.Printf("已拉黑 %s 并生效\n", dom)
		}
		return err
	case "del":
		if len(list) == 0 {
			fmt.Println("当前没有黑名单域名。")
			return nil
		}
		opts := make([]huh.Option[string], 0, len(list)+1)
		for _, d := range list {
			opts = append(opts, huh.NewOption(d, d))
		}
		opts = append(opts, huh.NewOption("← 返回上一页", backOption))
		var dom string
		if err := huh.NewSelect[string]().Title("选择要移除的域名").Options(opts...).Value(&dom).Run(); err != nil || dom == backOption {
			return err
		}
		_, err := client.DelBlocked(dom)
		if err == nil {
			fmt.Printf("已移除 %s\n", dom)
		}
		return err
	}
	return nil
}

func menuTelegramLLM(client *api.Client) error {
	cur, err := client.GetSettings()
	if err != nil {
		return err
	}
	idParts := make([]string, 0, len(cur.Telegram.AdminIDs))
	for _, id := range cur.Telegram.AdminIDs {
		idParts = append(idParts, strconv.FormatInt(id, 10))
	}
	adminIDsStr := strings.Join(idParts, ", ")
	apiType, _ := config.NormalizeLLMAPIType(cur.LLM.APIType)

	err = runForm(huh.NewGroup(
		huh.NewInput().Title("Telegram Bot Token（留空关闭 Bot）").Value(&cur.Telegram.BotToken),
		huh.NewInput().Title("Telegram 管理员 ID（多个用逗号分隔，如 123456789）").Value(&adminIDsStr),
		huh.NewSelect[string]().Title("LLM 接口协议").Options(
			huh.NewOption("Chat Completions (/chat/completions)", config.LLMAPIChatCompletions),
			huh.NewOption("Responses API (/responses)", config.LLMAPIResponses),
		).Value(&apiType),
		huh.NewInput().Title("LLM Base URL（留空默认 OpenAI 官方，如 https://api.openai.com/v1）").Value(&cur.LLM.BaseURL),
		huh.NewInput().Title("LLM API Key").Value(&cur.LLM.APIKey),
		huh.NewInput().Title("LLM 模型名").Value(&cur.LLM.Model),
	))
	if err != nil {
		return err
	}
	cur.LLM.APIType = apiType

	var ids []int64
	for _, raw := range strings.Split(adminIDsStr, ",") {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			return fmt.Errorf("管理员 ID 格式错误: %q", raw)
		}
		ids = append(ids, v)
	}
	cur.Telegram.AdminIDs = ids

	if _, err := client.UpdateSettings(*cur); err != nil {
		return err
	}
	fmt.Println("Telegram 与 LLM 配置已保存并实时生效。")
	return nil
}

func menuSubscription(client *api.Client) error {
	cur, err := client.GetSettings()
	if err != nil {
		return err
	}
	err = runForm(huh.NewGroup(
		huh.NewInput().
			Title("订阅接口监听地址（留空关闭；跨机读取填如 :2096，本机反代填 127.0.0.1:2096）").
			Value(&cur.Subscription.Listen),
		huh.NewInput().
			Title("对外访问前缀 Base URL（可选，配了反代域名填如 https://sub.example.com，留空按公网 IP+端口拼接）").
			Value(&cur.Subscription.BaseURL),
	))
	if err != nil {
		return err
	}
	updated, err := client.UpdateSettings(*cur)
	if err != nil {
		return err
	}
	if updated.Subscription.Listen == "" {
		fmt.Println("订阅接口已关闭。")
	} else {
		fmt.Printf("订阅接口已生效（监听: %s）。可使用 pg url <用户> 查看订阅地址。\n", updated.Subscription.Listen)
	}
	return nil
}

func menuBaseBilling(client *api.Client) error {
	cur, err := client.GetSettings()
	if err != nil {
		return err
	}
	resetDayStr := strconv.Itoa(cur.Billing.ResetDay)
	limitGBStr := strconv.FormatFloat(cur.Billing.MonthlyLimitGB, 'f', -1, 64)
	defaultSpeedStr := strconv.Itoa(cur.DefaultSpeedMbps)
	stopAt95 := cur.Billing.ShouldStopAt95()

	err = runForm(huh.NewGroup(
		huh.NewInput().Title("服务器公网 IP 或域名（用于生成分享与订阅链接）").Value(&cur.PublicHost),
		huh.NewSelect[string]().Title("VPS 流量计费口径").Options(
			huh.NewOption("双向合计 (in_plus_out)", "in_plus_out"),
			huh.NewOption("仅计算流出 (out_only)", "out_only"),
			huh.NewOption("取上下行较大值 (max)", "max"),
		).Value(&cur.Billing.Mode),
		huh.NewInput().Title("每月流量重置日（1-31）").Value(&resetDayStr),
		huh.NewInput().Title("机器每月总流量上限 GB（0 不限）").Value(&limitGBStr),
		huh.NewConfirm().Title("机器月流量达 95% 自动停代理（选 No 则仅发 TG 提醒不停服）").Value(&stopAt95),
		huh.NewInput().Title("默认单用户限速 Mbps（0 不限）").Value(&defaultSpeedStr),
	))
	if err != nil {
		return err
	}

	d, err := strconv.Atoi(strings.TrimSpace(resetDayStr))
	if err != nil || d < 1 || d > 31 {
		return fmt.Errorf("重置日必须是 1-31 的整数")
	}
	g, err := strconv.ParseFloat(strings.TrimSpace(limitGBStr), 64)
	if err != nil || g < 0 {
		return fmt.Errorf("月流量上限必须是非负数字")
	}
	sp, err := strconv.Atoi(strings.TrimSpace(defaultSpeedStr))
	if err != nil || sp < 0 {
		return fmt.Errorf("默认限速必须是非负整数 Mbps")
	}
	cur.Billing.ResetDay = d
	cur.Billing.MonthlyLimitGB = g
	cur.Billing.StopAt95 = &stopAt95
	cur.DefaultSpeedMbps = sp

	if _, err := client.UpdateSettings(*cur); err != nil {
		return err
	}
	fmt.Println("基础与账期配置已保存并实时生效。")
	return nil
}

func runInitWizard(cfgPath string) error {
	cfg := config.Default()
	has233 := dirHasJSON("/etc/sing-box/conf")
	hasV01 := fileExists("/etc/proxy-guard/config.yaml")

	var doImport bool
	if has233 || hasV01 {
		prompt := "检测到已有 233boy / 旧版 ProxyGuard 配置，是否一键导入用户与协议并接管？"
		if err := huh.NewConfirm().Title(prompt).Value(&doImport).Run(); err != nil {
			return err
		}
	}

	if doImport {
		st, err := store.Open(cfg.DBPath())
		if err != nil {
			return err
		}
		rep, err := core.ImportLegacy(cfg, st, "/etc/sing-box/conf", "/etc/proxy-guard/config.yaml")
		_ = st.Close()
		if err != nil {
			return err
		}
		fmt.Printf("已导入协议: %v\n", rep.ImportedProtocols)
		if len(rep.SkippedProtocols) > 0 {
			fmt.Printf("注意：以下旧协议 v0.2 暂不支持，已跳过（请知悉）: %v\n", rep.SkippedProtocols)
		}
		fmt.Printf("已导入用户 (%d): %v\n", len(rep.ImportedUsers), rep.ImportedUsers)
	}

	host := cfg.PublicHost
	limitGB := strconv.FormatFloat(cfg.Billing.MonthlyLimitGB, 'f', -1, 64)
	defaultSpeed := strconv.Itoa(cfg.DefaultSpeedMbps)
	billingMode := cfg.Billing.Mode
	resetDay := strconv.Itoa(cfg.Billing.ResetDay)
	enableVLESS := cfg.Protocols.VLESS.Enabled || !doImport
	enableSS := cfg.Protocols.Shadowsocks.Enabled

	err := runForm(
		huh.NewGroup(
			huh.NewInput().Title("服务器公网 IP 或域名（用于生成分享链接）").Value(&host),
			huh.NewSelect[string]().Title("VPS 流量计费口径").Options(
				huh.NewOption("双向合计 (in_plus_out)", "in_plus_out"),
				huh.NewOption("仅计算流出 (out_only)", "out_only"),
				huh.NewOption("取上下行较大值 (max)", "max"),
			).Value(&billingMode),
			huh.NewInput().Title("每月流量重置日（1-31）").Value(&resetDay),
			huh.NewInput().Title("机器每月总流量上限 GB（达 95% 自动停代理，0 不限）").Value(&limitGB),
			huh.NewInput().Title("默认单用户限速 Mbps（0 不限）").Value(&defaultSpeed),
			huh.NewConfirm().Title("启用 VLESS-Reality（自动生成密钥）").Value(&enableVLESS),
			huh.NewConfirm().Title("启用 Shadowsocks-2022（自动生成主密钥）").Value(&enableSS),
		),
	)
	if err != nil {
		return err
	}

	cfg.PublicHost = strings.TrimSpace(host)
	cfg.Billing.Mode = billingMode
	if d, err := strconv.Atoi(strings.TrimSpace(resetDay)); err == nil && d >= 1 && d <= 31 {
		cfg.Billing.ResetDay = d
	}
	if g, err := strconv.ParseFloat(strings.TrimSpace(limitGB), 64); err == nil && g >= 0 {
		cfg.Billing.MonthlyLimitGB = g
	}
	if sp, err := strconv.Atoi(strings.TrimSpace(defaultSpeed)); err == nil && sp >= 0 {
		cfg.DefaultSpeedMbps = sp
	}
	cfg.Protocols.VLESS.Enabled = enableVLESS
	if enableVLESS && cfg.Protocols.VLESS.RealityPrivateKey == "" {
		priv, pub, sid, err := config.GenerateRealityKeys()
		if err != nil {
			return err
		}
		cfg.Protocols.VLESS.RealityPrivateKey = priv
		cfg.Protocols.VLESS.RealityPublicKey = pub
		cfg.Protocols.VLESS.RealityShortID = sid
	}
	cfg.Protocols.Shadowsocks.Enabled = enableSS
	if enableSS && cfg.Protocols.Shadowsocks.Password == "" {
		pw, err := config.GenerateSS2022Key(cfg.Protocols.Shadowsocks.Method)
		if err != nil {
			return err
		}
		cfg.Protocols.Shadowsocks.Password = pw
	}

	if err := config.Save(cfgPath, cfg); err != nil {
		return err
	}
	fmt.Printf("配置已写入 %s\n", cfgPath)
	return nil
}

func pickUser(client *api.Client, title string) (string, error) {
	users, err := client.ListUsers()
	if err != nil {
		return "", err
	}
	if len(users) == 0 {
		fmt.Println("当前还没有用户，请先使用 pg add 添加。")
		return "", nil
	}
	opts := make([]huh.Option[string], 0, len(users)+1)
	for _, u := range users {
		label := fmt.Sprintf("%s  [%s | %s / %s | %d Mbps]",
			u.Name, u.Status, config.FormatBytes(u.UsedBytes), formatLimit(u.TrafficLimitBytes), u.SpeedLimitMbps)
		opts = append(opts, huh.NewOption(label, u.Name))
	}
	opts = append(opts, huh.NewOption("← 返回上一页", backOption))
	var chosen string
	if err := huh.NewSelect[string]().Title(title).Options(opts...).Value(&chosen).Run(); err != nil {
		return "", err
	}
	if chosen == backOption {
		return "", nil
	}
	return chosen, nil
}

func printStatus(client *api.Client, user string) error {
	if user != "" {
		d, err := client.GetUser(user)
		if err != nil {
			return err
		}
		u := d.User
		fmt.Printf("用户: %s  状态: %s\n", u.Name, u.Status)
		fmt.Printf("流量: %s / %s  限速: %s  到期: %s\n",
			config.FormatBytes(u.UsedBytes), formatLimit(u.TrafficLimitBytes), formatSpeed(u.SpeedLimitMbps), formatExpire(u.ExpireAt))
		fmt.Printf("当前连接数: %d  近10分钟来源IP: %s\n", u.ActiveConns, strings.Join(u.OnlineIPs, ", "))
		if len(d.TopDomains) > 0 {
			rows := make([][]string, 0, len(d.TopDomains))
			for _, dm := range d.TopDomains {
				rows = append(rows, []string{dm.Domain, strconv.FormatInt(dm.Conns, 10), strconv.FormatInt(dm.BlockedHits, 10)})
			}
			t := table.New().Border(lipgloss.NormalBorder()).Headers("近24小时 Top 域名", "连接数", "被拦截").Rows(rows...)
			fmt.Println(t)
		}
		return nil
	}

	st, err := client.Status()
	if err != nil {
		return err
	}
	h := st.Host
	guardState := "正常"
	if h.Stopped95 {
		guardState = "已达 95% 停服保护"
	}
	fmt.Printf("机器负载: CPU %.1f%% | 内存 %.1f%% (%d/%d MB) | 网卡: %s\n",
		h.CPUPercent, h.MemPercent, h.MemUsedMB, h.MemTotalMB, h.WANInterface)
	fmt.Printf("本月总流量 (%s): %s / %s | 状态: %s\n",
		h.CycleKey, config.FormatBytes(h.CycleBytes), formatLimit(h.LimitBytes), guardState)
	fmt.Printf("已启用协议: %s\n\n", strings.Join(st.EnabledProtocols, ", "))

	if len(st.Users) == 0 {
		fmt.Println("暂无用户（运行 pg add 添加拼车用户）。")
		return nil
	}
	rows := make([][]string, 0, len(st.Users))
	for _, u := range st.Users {
		rows = append(rows, []string{
			u.Name,
			u.Status,
			fmt.Sprintf("%s / %s", config.FormatBytes(u.UsedBytes), formatLimit(u.TrafficLimitBytes)),
			formatSpeed(u.SpeedLimitMbps),
			formatExpire(u.ExpireAt),
			fmt.Sprintf("%d IP / %d 连接", len(u.OnlineIPs), u.ActiveConns),
		})
	}
	t := table.New().
		Border(lipgloss.NormalBorder()).
		Headers("用户", "状态", "流量 (已用/上限)", "限速", "到期", "在线情况").
		Rows(rows...)
	fmt.Println(t)
	return nil
}

func printShareLinks(links []core.ShareLink, subURL string, withQR bool) {
	if subURL != "" {
		fmt.Printf("\n[订阅地址]\n%s\n", subURL)
		if withQR {
			qrterminal.GenerateHalfBlock(subURL, qrterminal.L, os.Stdout)
		}
	}
	if len(links) == 0 {
		fmt.Println("当前未启用任何代理协议。")
		return
	}
	for _, l := range links {
		fmt.Printf("\n[%s]\n%s\n", strings.ToUpper(l.Protocol), l.URI)
		if withQR {
			qrterminal.GenerateHalfBlock(l.URI, qrterminal.L, os.Stdout)
		}
	}
}

func formatLimit(b int64) string {
	if b <= 0 {
		return "不限"
	}
	return config.FormatBytes(b)
}

func formatSpeed(mbps int) string {
	if mbps <= 0 {
		return "不限"
	}
	return fmt.Sprintf("%d Mbps", mbps)
}

func formatExpire(ts int64) string {
	if ts <= 0 {
		return "永久"
	}
	return time.Unix(ts, 0).Format("2006-01-02")
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

func dirHasJSON(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") && e.Name() != "00-pg-guard.json" {
			return true
		}
	}
	return false
}
