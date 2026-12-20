package llm

import (
	"context"
	"encoding/json"
	"sort"
	"sync"
	"time"

	"proxy-guard/internal/config"
	"proxy-guard/internal/core"
	"proxy-guard/internal/guard"
	"proxy-guard/internal/store"

	openai "github.com/sashabaranov/go-openai"
)

const systemPrompt = `你是 ProxyGuard 拼车代理运维查案助手，运行在 Telegram 私聊中。
你的职责是帮管理员免登录 SSH 调查告警和用户近期活动：
1. 只能调用只读查询工具获取客观数据，绝不猜测，也绝不声称已执行封禁或限速。
2. 回答使用简洁大白话中文，先给结论，再列关键证据（如来源 IP 数、Top 域名、拦截命中、24 小时活跃分布）。
3. 如需管理员处置，直接在结尾建议可用指令（如 /limit <用户名> <Mbps> 或 /ban <用户名>）。`

type Investigator struct {
	client  *openai.Client
	model   string
	store   *store.Store
	tracker *core.Tracker
	host    *guard.HostGuard

	mu      sync.Mutex
	history map[int64][]openai.ChatCompletionMessage
}

func NewInvestigator(cfg config.LLMConfig, st *store.Store, tr *core.Tracker, host *guard.HostGuard) *Investigator {
	if cfg.APIKey == "" || cfg.Model == "" {
		return nil
	}
	ocfg := openai.DefaultConfig(cfg.APIKey)
	if cfg.BaseURL != "" {
		ocfg.BaseURL = cfg.BaseURL
	}
	return &Investigator{
		client:  openai.NewClientWithConfig(ocfg),
		model:   cfg.Model,
		store:   st,
		tracker: tr,
		host:    host,
		history: make(map[int64][]openai.ChatCompletionMessage),
	}
}

func (in *Investigator) Clear(chatID int64) {
	in.mu.Lock()
	delete(in.history, chatID)
	in.mu.Unlock()
}

func (in *Investigator) Ask(ctx context.Context, chatID int64, question string) (string, error) {
	in.mu.Lock()
	hist := append([]openai.ChatCompletionMessage(nil), in.history[chatID]...)
	in.mu.Unlock()

	msgs := make([]openai.ChatCompletionMessage, 0, len(hist)+2)
	msgs = append(msgs, openai.ChatCompletionMessage{Role: openai.ChatMessageRoleSystem, Content: systemPrompt})
	msgs = append(msgs, hist...)
	msgs = append(msgs, openai.ChatCompletionMessage{Role: openai.ChatMessageRoleUser, Content: question})

	tools := in.toolDefs()
	var finalReply string

	for range 4 {
		resp, err := in.client.CreateChatCompletion(ctx, openai.ChatCompletionRequest{
			Model:    in.model,
			Messages: msgs,
			Tools:    tools,
		})
		if err != nil {
			return "", err
		}
		if len(resp.Choices) == 0 {
			return "模型未返回内容。", nil
		}
		msg := resp.Choices[0].Message
		msgs = append(msgs, msg)

		if len(msg.ToolCalls) == 0 {
			finalReply = msg.Content
			break
		}
		for _, tc := range msg.ToolCalls {
			out := in.execTool(tc.Function.Name, tc.Function.Arguments)
			msgs = append(msgs, openai.ChatCompletionMessage{
				Role:       openai.ChatMessageRoleTool,
				ToolCallID: tc.ID,
				Content:    out,
			})
		}
	}
	if finalReply == "" {
		finalReply = "已查询完毕，但未生成总结，请换个方式再问一次。"
	}

	// Keep last 6 turns (12 messages) in memory.
	hist = append(hist,
		openai.ChatCompletionMessage{Role: openai.ChatMessageRoleUser, Content: question},
		openai.ChatCompletionMessage{Role: openai.ChatMessageRoleAssistant, Content: finalReply},
	)
	if len(hist) > 12 {
		hist = hist[len(hist)-12:]
	}
	in.mu.Lock()
	in.history[chatID] = hist
	in.mu.Unlock()

	return finalReply, nil
}

func (in *Investigator) toolDefs() []openai.Tool {
	return []openai.Tool{
		{
			Type: openai.ToolTypeFunction,
			Function: &openai.FunctionDefinition{
				Name:        "get_user_activity",
				Description: "查询某个用户最近 N 小时的 Top 访问域名、连接数、拦截命中、来源 IP 列表和 24 小时活跃分布",
				Parameters:  json.RawMessage(`{"type":"object","properties":{"user":{"type":"string"},"hours":{"type":"integer"}},"required":["user"]}`),
			},
		},
		{
			Type: openai.ToolTypeFunction,
			Function: &openai.FunctionDefinition{
				Name:        "get_recent_alerts",
				Description: "查询最近触发的异常告警记录，可按用户名筛选",
				Parameters:  json.RawMessage(`{"type":"object","properties":{"user":{"type":"string"},"limit":{"type":"integer"}}}`),
			},
		},
		{
			Type: openai.ToolTypeFunction,
			Function: &openai.FunctionDefinition{
				Name:        "get_user_overview",
				Description: "查询某个用户（或留空查全部用户）的已用流量、流量上限、限速、到期时间和当前连接数",
				Parameters:  json.RawMessage(`{"type":"object","properties":{"user":{"type":"string"}}}`),
			},
		},
		{
			Type: openai.ToolTypeFunction,
			Function: &openai.FunctionDefinition{
				Name:        "get_host_status",
				Description: "查询 VPS 机器的 CPU、内存、本月总流量与 95% 停服保护状态",
				Parameters:  json.RawMessage(`{"type":"object","properties":{}}`),
			},
		},
	}
}

func (in *Investigator) execTool(name, rawArgs string) string {
	switch name {
	case "get_user_activity":
		var args struct {
			User  string `json:"user"`
			Hours int    `json:"hours"`
		}
		_ = json.Unmarshal([]byte(rawArgs), &args)
		if args.Hours <= 0 || args.Hours > 168 {
			args.Hours = 24
		}
		return in.toolUserActivity(args.User, args.Hours)
	case "get_recent_alerts":
		var args struct {
			User  string `json:"user"`
			Limit int    `json:"limit"`
		}
		_ = json.Unmarshal([]byte(rawArgs), &args)
		if args.Limit <= 0 || args.Limit > 30 {
			args.Limit = 10
		}
		alerts, _ := in.store.RecentAlerts(args.User, args.Limit)
		b, _ := json.Marshal(alerts)
		return string(b)
	case "get_user_overview":
		var args struct {
			User string `json:"user"`
		}
		_ = json.Unmarshal([]byte(rawArgs), &args)
		return in.toolUserOverview(args.User)
	case "get_host_status":
		b, _ := json.Marshal(in.host.Metrics())
		return string(b)
	default:
		return `{"error":"unknown tool"}`
	}
}

func (in *Investigator) toolUserActivity(user string, hours int) string {
	since := time.Now().Add(-time.Duration(hours) * time.Hour).Unix()
	var rows []store.AuditMinute
	_ = in.store.DB.Where("user = ? AND minute_ts >= ?", user, since).Find(&rows).Error

	type domAgg struct {
		Domain      string `json:"domain"`
		Conns       int64  `json:"conns"`
		Bytes       int64  `json:"bytes"`
		BlockedHits int64  `json:"blocked_hits"`
		Rules       string `json:"rules,omitempty"`
	}
	doms := make(map[string]*domAgg)
	ipSet := make(map[string]struct{})
	for _, r := range rows {
		if r.SourceIP != "" {
			ipSet[r.SourceIP] = struct{}{}
		}
		if r.Domain == "" {
			continue
		}
		d, ok := doms[r.Domain]
		if !ok {
			d = &domAgg{Domain: r.Domain}
			doms[r.Domain] = d
		}
		d.Conns += r.Conns
		d.Bytes += r.Bytes
		if r.BlockedRule != "" {
			d.BlockedHits += r.Conns
			d.Rules = r.BlockedRule
		}
	}
	top := make([]domAgg, 0, len(doms))
	for _, d := range doms {
		top = append(top, *d)
	}
	sort.Slice(top, func(i, j int) bool { return top[i].Conns > top[j].Conns })
	if len(top) > 30 {
		top = top[:30]
	}

	ips := make([]string, 0, len(ipSet))
	for ip := range ipSet {
		ips = append(ips, ip)
	}
	sort.Strings(ips)

	var activeHours int
	var liveConns int
	nowHour := time.Now().Unix() / 3600
	for _, sn := range in.tracker.SnapshotWindows(nil) {
		if sn.User == user {
			liveConns = sn.ActiveConns
			for _, b := range sn.Hours24 {
				if b.HourKey > nowHour-24 && b.HourKey <= nowHour && b.Conns > 0 {
					activeHours++
				}
			}
			break
		}
	}

	res := map[string]any{
		"user":               user,
		"window_hours":       hours,
		"live_conns":         liveConns,
		"active_hours_24h":   activeHours,
		"source_ip_count":    len(ips),
		"source_ips":         ips,
		"top_domains":        top,
		"audit_record_count": len(rows),
	}
	b, _ := json.Marshal(res)
	return string(b)
}

func (in *Investigator) toolUserOverview(user string) string {
	snaps := in.tracker.SnapshotWindows(nil)
	snapMap := make(map[string]core.UserWindowSnapshot, len(snaps))
	for _, s := range snaps {
		snapMap[s.User] = s
	}
	now := time.Now().Unix()

	var users []store.User
	if user != "" {
		if u, err := in.store.GetUser(user); err == nil {
			users = []store.User{*u}
		}
	} else {
		users, _ = in.store.ListUsers()
	}

	out := make([]map[string]any, 0, len(users))
	for _, u := range users {
		sn := snapMap[u.Name]
		exp := "永久"
		if u.ExpireAt > 0 {
			exp = time.Unix(u.ExpireAt, 0).Format("2006-01-02")
		}
		out = append(out, map[string]any{
			"name":            u.Name,
			"status":          u.StatusText(now),
			"used":            config.FormatBytes(u.UsedBytes),
			"traffic_limit":   config.FormatBytes(u.TrafficLimitBytes),
			"speed_mbps":      u.SpeedLimitMbps,
			"expire":          exp,
			"active_conns":    sn.ActiveConns,
			"online_ips_10m":  sn.SourceIPs10m,
			"conns_5m":        sn.Conns5m,
			"distinct_dst_5m": sn.DistinctDsts5m,
		})
	}
	b, _ := json.Marshal(out)
	return string(b)
}
