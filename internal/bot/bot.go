package bot

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"proxy-guard/internal/config"
	"proxy-guard/internal/core"
	"proxy-guard/internal/guard"
	"proxy-guard/internal/llm"
	"proxy-guard/internal/store"

	tele "gopkg.in/telebot.v4"
)

type Bot struct {
	tb         *tele.Bot
	store      *store.Store
	engine     *core.Engine
	host       *guard.HostGuard
	ai         *llm.Investigator
	backupFunc func(outPath string) (string, error)
	admins     map[int64]bool
}

// New initializes the Telegram bot (getMe + handlers + commands) without starting polling yet.
// Call Run() to begin long polling after the caller confirms this instance is active.
func New(cfg *config.Config, st *store.Store, eng *core.Engine, host *guard.HostGuard, ai *llm.Investigator, backupFn func(string) (string, error)) (*Bot, error) {
	if strings.TrimSpace(cfg.Telegram.BotToken) == "" || len(cfg.Telegram.AdminIDs) == 0 {
		return nil, nil
	}
	tb, err := tele.NewBot(tele.Settings{
		Token:  cfg.Telegram.BotToken,
		Poller: &tele.LongPoller{Timeout: 15 * time.Second},
	})
	if err != nil {
		return nil, fmt.Errorf("init telegram bot: %w", err)
	}
	admins := make(map[int64]bool, len(cfg.Telegram.AdminIDs))
	for _, id := range cfg.Telegram.AdminIDs {
		admins[id] = true
	}

	b := &Bot{
		tb:         tb,
		store:      st,
		engine:     eng,
		host:       host,
		ai:         ai,
		backupFunc: backupFn,
		admins:     admins,
	}
	b.registerHandlers()
	if err := tb.SetCommands([]tele.Command{
		{Text: "status", Description: "查看机器负载与本月总流量"},
		{Text: "users", Description: "查看所有用户状态与用量"},
		{Text: "renew", Description: "续期用户，如 /renew alice +30d"},
		{Text: "limit", Description: "调整单用户限速，如 /limit alice 50"},
		{Text: "ban", Description: "禁用用户并立即断流"},
		{Text: "unban", Description: "恢复启用用户"},
		{Text: "backup", Description: "立即生成并发送加密备份"},
		{Text: "clear", Description: "清空上下文"},
	}); err != nil {
		log.Printf("telegram set commands failed: %v", err)
	}
	return b, nil
}

func (b *Bot) Run() {
	if b != nil && b.tb != nil {
		go b.tb.Start()
	}
}

func (b *Bot) Stop() {
	if b != nil && b.tb != nil {
		b.tb.Stop()
	}
}

func (b *Bot) isAdminPrivate(c tele.Context) bool {
	if c.Chat() == nil || c.Chat().Type != tele.ChatPrivate || c.Sender() == nil {
		return false
	}
	return b.admins[c.Sender().ID]
}

func (b *Bot) NotifyAlert(a store.Alert) {
	if b == nil || b.tb == nil {
		return
	}
	text := fmt.Sprintf("⚠️ [%s] %s", a.AlertType, a.Summary)
	var opts []any
	if a.User != "" && a.User != "system" {
		menu := &tele.ReplyMarkup{}
		if a.AlertType == "user_expiring" || a.AlertType == "user_expired" {
			btn1m := menu.Data("续 1 个月", "quick_renew30", a.User)
			btn3m := menu.Data("续 3 个月", "quick_renew90", a.User)
			menu.Inline(menu.Row(btn1m, btn3m))
		} else {
			btnLimit := menu.Data("限速 10 Mbps", "quick_limit10", a.User)
			btnBan := menu.Data("立即禁用", "quick_ban", a.User)
			menu.Inline(menu.Row(btnLimit, btnBan))
		}
		opts = append(opts, menu)
	}
	for id := range b.admins {
		if _, err := b.tb.Send(tele.ChatID(id), text, opts...); err != nil {
			log.Printf("telegram send alert to %d failed: %v", id, err)
		}
	}
}

func (b *Bot) registerHandlers() {
	b.tb.Handle("/start", func(c tele.Context) error {
		if !b.isAdminPrivate(c) {
			return nil
		}
		return c.Send("ProxyGuard 运维助手已就绪。\n可用指令：/status /users /renew /limit /ban /unban /backup /clear\n直接发自然语言即可让 AI 免登录 SSH 查案。")
	})

	b.tb.Handle("/status", func(c tele.Context) error {
		if !b.isAdminPrivate(c) {
			return nil
		}
		m := b.host.Metrics()
		limitStr := "不限"
		if m.LimitBytes > 0 {
			limitStr = config.FormatBytes(m.LimitBytes)
		}
		state := "运行中"
		if m.Stopped95 {
			state = "已达 95% 停服保护"
		}
		msg := fmt.Sprintf(
			"机器负载\nCPU: %.1f%%\n内存: %.1f%% (%d/%d MB)\n本月总流量 (%s): %s / %s\n代理状态: %s",
			m.CPUPercent, m.MemPercent, m.MemUsedMB, m.MemTotalMB,
			m.CycleKey, config.FormatBytes(m.CycleBytes), limitStr, state,
		)
		return c.Send(msg)
	})

	b.tb.Handle("/users", func(c tele.Context) error {
		if !b.isAdminPrivate(c) {
			return nil
		}
		users, err := b.store.ListUsers()
		if err != nil {
			return c.Send("查询失败: " + err.Error())
		}
		if len(users) == 0 {
			return c.Send("当前没有用户。")
		}
		snaps := b.engine.Tracker().SnapshotWindows(nil)
		snapMap := make(map[string]core.UserWindowSnapshot, len(snaps))
		for _, s := range snaps {
			snapMap[s.User] = s
		}
		now := time.Now().Unix()
		var sb strings.Builder
		for _, u := range users {
			sn := snapMap[u.Name]
			lim := "不限"
			if u.TrafficLimitBytes > 0 {
				lim = config.FormatBytes(u.TrafficLimitBytes)
			}
			sp := "不限"
			if u.SpeedLimitMbps > 0 {
				sp = fmt.Sprintf("%dM", u.SpeedLimitMbps)
			}
			exp := "永久"
			if u.ExpireAt > 0 {
				exp = time.Unix(u.ExpireAt, 0).Format("2006-01-02")
			}
			fmt.Fprintf(&sb, "• %s [%s] %s/%s | 限速:%s | 到期:%s | %d IP / %d 活跃连接\n",
				u.Name, u.StatusText(now), config.FormatBytes(u.UsedBytes), lim, sp, exp, len(sn.SourceIPs10m), sn.ActiveConns)
		}
		return c.Send(sb.String())
	})

	b.tb.Handle("/renew", func(c tele.Context) error {
		if !b.isAdminPrivate(c) {
			return nil
		}
		args := c.Args()
		if len(args) < 1 || len(args) > 2 {
			return c.Send("用法: /renew <用户名> [天数或日期，默认 +30d，如 30d / +90d / 2027-06-01 / never]")
		}
		spec := "+30d"
		if len(args) == 2 {
			spec = args[1]
		}
		expStr, err := b.renewUser(args[0], spec)
		if err != nil {
			return c.Send("续期失败: " + err.Error())
		}
		return c.Send(fmt.Sprintf("已为 %s 续期，新到期时间：%s（即时生效）", args[0], expStr))
	})

	b.tb.Handle("/limit", func(c tele.Context) error {
		if !b.isAdminPrivate(c) {
			return nil
		}
		args := c.Args()
		if len(args) != 2 {
			return c.Send("用法: /limit <用户名> <Mbps>")
		}
		mbps, err := strconv.Atoi(args[1])
		if err != nil || mbps < 0 {
			return c.Send("限速必须是非负整数 Mbps")
		}
		if err := b.setUserSpeed(args[0], mbps); err != nil {
			return c.Send("设置失败: " + err.Error())
		}
		return c.Send(fmt.Sprintf("已将 %s 限速调整为 %d Mbps（即时生效）", args[0], mbps))
	})

	b.tb.Handle("/ban", func(c tele.Context) error {
		if !b.isAdminPrivate(c) {
			return nil
		}
		args := c.Args()
		if len(args) != 1 {
			return c.Send("用法: /ban <用户名>")
		}
		if err := b.setUserEnabled(args[0], false); err != nil {
			return c.Send("禁用失败: " + err.Error())
		}
		return c.Send(fmt.Sprintf("已禁用 %s 并立即断开其连接", args[0]))
	})

	b.tb.Handle("/unban", func(c tele.Context) error {
		if !b.isAdminPrivate(c) {
			return nil
		}
		args := c.Args()
		if len(args) != 1 {
			return c.Send("用法: /unban <用户名>")
		}
		if err := b.setUserEnabled(args[0], true); err != nil {
			return c.Send("解封失败: " + err.Error())
		}
		return c.Send(fmt.Sprintf("已恢复启用 %s", args[0]))
	})

	b.tb.Handle("/backup", func(c tele.Context) error {
		if !b.isAdminPrivate(c) {
			return nil
		}
		if b.backupFunc == nil {
			return c.Send("备份功能未启用。")
		}
		path, err := b.backupFunc("")
		if err != nil {
			return c.Send("备份失败: " + err.Error())
		}
		defer os.Remove(path)
		return c.Send(&tele.Document{
			File:     tele.FromDisk(path),
			FileName: filepath.Base(path),
		})
	})

	b.tb.Handle("/clear", func(c tele.Context) error {
		if !b.isAdminPrivate(c) {
			return nil
		}
		if b.ai != nil {
			b.ai.Clear(c.Chat().ID)
		}
		return c.Send("已清空上下文。")
	})

	b.tb.Handle(&tele.InlineButton{Unique: "quick_renew30"}, func(c tele.Context) error {
		return b.handleQuickRenew(c, "+30d", "已续 1 个月")
	})

	b.tb.Handle(&tele.InlineButton{Unique: "quick_renew90"}, func(c tele.Context) error {
		return b.handleQuickRenew(c, "+90d", "已续 3 个月")
	})

	b.tb.Handle(&tele.InlineButton{Unique: "quick_limit10"}, func(c tele.Context) error {
		if !b.isAdminPrivate(c) {
			return c.Respond()
		}
		user := strings.TrimSpace(c.Data())
		if err := b.setUserSpeed(user, 10); err != nil {
			return c.Respond(&tele.CallbackResponse{Text: "失败: " + err.Error()})
		}
		_ = c.Respond(&tele.CallbackResponse{Text: "已限速 10 Mbps"})
		return c.Send(fmt.Sprintf("已快捷将 %s 限速为 10 Mbps", user))
	})

	b.tb.Handle(&tele.InlineButton{Unique: "quick_ban"}, func(c tele.Context) error {
		if !b.isAdminPrivate(c) {
			return c.Respond()
		}
		user := strings.TrimSpace(c.Data())
		if err := b.setUserEnabled(user, false); err != nil {
			return c.Respond(&tele.CallbackResponse{Text: "失败: " + err.Error()})
		}
		_ = c.Respond(&tele.CallbackResponse{Text: "已禁用并断流"})
		return c.Send(fmt.Sprintf("已快捷禁用 %s 并断开连接", user))
	})

	b.tb.Handle(tele.OnText, func(c tele.Context) error {
		if !b.isAdminPrivate(c) {
			return nil
		}
		text := strings.TrimSpace(c.Text())
		if text == "" || strings.HasPrefix(text, "/") {
			return nil
		}
		if b.ai == nil {
			return c.Send("未配置 AI 查案（在 config.yaml 填入 llm.base_url / api_key / model 后重启即可使用）。")
		}
		go func(chatID int64, q string) {
			_ = b.tb.Notify(tele.ChatID(chatID), tele.Typing)
			placeholder, _ := b.tb.Send(tele.ChatID(chatID), "正在查询分析中...")
			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			defer cancel()
			reply, err := b.ai.Ask(ctx, chatID, q)
			if err != nil {
				reply = "AI 查案失败: " + err.Error()
			}
			if placeholder != nil {
				if _, editErr := b.tb.Edit(placeholder, reply); editErr == nil {
					return
				}
			}
			_, _ = b.tb.Send(tele.ChatID(chatID), reply)
		}(c.Chat().ID, text)
		return nil
	})
}

func (b *Bot) handleQuickRenew(c tele.Context, spec, toast string) error {
	if !b.isAdminPrivate(c) {
		return c.Respond()
	}
	user := strings.TrimSpace(c.Data())
	expStr, err := b.renewUser(user, spec)
	if err != nil {
		return c.Respond(&tele.CallbackResponse{Text: "续期失败: " + err.Error()})
	}
	_ = c.Respond(&tele.CallbackResponse{Text: toast})
	return c.Send(fmt.Sprintf("已为 %s 续期（%s），新到期时间：%s", user, spec, expStr))
}

func (b *Bot) renewUser(name, spec string) (string, error) {
	u, err := b.store.GetUser(name)
	if err != nil {
		return "", err
	}
	expAt, err := guard.ParseExpireSpec(spec, u.ExpireAt, time.Now(), b.host.Location())
	if err != nil {
		return "", err
	}
	u.ExpireAt = expAt
	if err := b.store.SaveUser(u); err != nil {
		return "", err
	}
	if users, err := b.store.ListUsers(); err == nil {
		b.engine.Tracker().SyncUsers(users, b.engine.Tracker().DefaultSpeedMbps(), time.Now().Unix())
	}
	if expAt == 0 {
		return "永久", nil
	}
	return time.Unix(expAt, 0).In(b.host.Location()).Format("2006-01-02"), nil
}

func (b *Bot) setUserSpeed(name string, mbps int) error {
	u, err := b.store.GetUser(name)
	if err != nil {
		return err
	}
	u.SpeedLimitMbps = mbps
	if err := b.store.SaveUser(u); err != nil {
		return err
	}
	b.engine.Tracker().SetUserSpeed(name, mbps)
	return nil
}

func (b *Bot) setUserEnabled(name string, enabled bool) error {
	u, err := b.store.GetUser(name)
	if err != nil {
		return err
	}
	u.Enabled = enabled
	if err := b.store.SaveUser(u); err != nil {
		return err
	}
	users, err := b.store.ListUsers()
	if err == nil {
		b.engine.Tracker().SyncUsers(users, b.engine.Tracker().DefaultSpeedMbps(), time.Now().Unix())
	}
	return nil
}
