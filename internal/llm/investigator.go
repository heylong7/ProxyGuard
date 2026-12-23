package llm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"proxy-guard/internal/config"
	"proxy-guard/internal/core"
	"proxy-guard/internal/guard"
	"proxy-guard/internal/store"

	openai "github.com/openai/openai-go/v4"
	"github.com/openai/openai-go/v4/option"
	"github.com/openai/openai-go/v4/responses"
	"github.com/openai/openai-go/v4/shared"
)

const systemPrompt = `你是 ProxyGuard 拼车运维排查助手。你只拥有只读查询工具，禁止编造数据，禁止声称已执行封禁或修改操作。
请先调用工具查询真实统计、Top 域名、来源 IP 和告警记录，再用简洁中文向管理员汇报发现和建议操作（例如是否建议在 TG 执行 /limit 或 /ban）。
若用户 Top 域名中大量出现国内常见域名（如 weixin.qq.com、163.com、digicert.cn、alipay.com、.cn 等），优先提示管理员对方可能误开启了全局代理，建议切回规则分流以节省节点流量。`

type chatTurn struct {
	role    string // "user" | "assistant"
	content string
}

type toolSpec struct {
	name        string
	description string
	parameters  map[string]any
}

type Investigator struct {
	client  openai.Client
	model   string
	apiType string
	store   *store.Store
	tracker *core.Tracker
	host    *guard.HostGuard

	mu      sync.Mutex
	history map[int64][]chatTurn
}

func NewInvestigator(cfg config.LLMConfig, st *store.Store, tr *core.Tracker, host *guard.HostGuard) *Investigator {
	if cfg.APIKey == "" || cfg.Model == "" {
		return nil
	}
	apiType, err := config.NormalizeLLMAPIType(cfg.APIType)
	if err != nil {
		apiType = config.LLMAPIChatCompletions
	}
	opts := []option.RequestOption{
		option.WithAPIKey(cfg.APIKey),
	}
	if baseURL := strings.TrimSpace(cfg.BaseURL); baseURL != "" {
		opts = append(opts, option.WithBaseURL(baseURL))
		if strings.HasPrefix(strings.ToLower(baseURL), "http://") {
			opts = append(opts, option.WithUnsafeAllowHTTP())
		}
	}
	return &Investigator{
		client:  openai.NewClient(opts...),
		model:   cfg.Model,
		apiType: apiType,
		store:   st,
		tracker: tr,
		host:    host,
		history: make(map[int64][]chatTurn),
	}
}

func (in *Investigator) Clear(chatID int64) {
	in.mu.Lock()
	delete(in.history, chatID)
	in.mu.Unlock()
}

func (in *Investigator) Ask(ctx context.Context, chatID int64, question string) (string, error) {
	in.mu.Lock()
	hist := append([]chatTurn(nil), in.history[chatID]...)
	in.mu.Unlock()

	var (
		finalReply string
		err        error
	)
	if in.apiType == config.LLMAPIResponses {
		finalReply, err = in.askResponses(ctx, hist, question)
	} else {
		finalReply, err = in.askChatCompletions(ctx, hist, question)
	}
	if err != nil {
		return "", formatOpenAIError(err)
	}
	if strings.TrimSpace(finalReply) == "" {
		finalReply = "已查询完毕，但未生成总结，请换个方式再问一次。"
	}

	// Keep last 6 turns (12 messages) in memory.
	hist = append(hist,
		chatTurn{role: "user", content: question},
		chatTurn{role: "assistant", content: finalReply},
	)
	if len(hist) > 12 {
		hist = hist[len(hist)-12:]
	}
	in.mu.Lock()
	in.history[chatID] = hist
	in.mu.Unlock()

	return finalReply, nil
}

func (in *Investigator) askChatCompletions(ctx context.Context, hist []chatTurn, question string) (string, error) {
	msgs := make([]openai.ChatCompletionMessageParamUnion, 0, len(hist)+2)
	msgs = append(msgs, openai.SystemMessage(systemPrompt))
	for _, h := range hist {
		if h.role == "assistant" {
			msgs = append(msgs, openai.AssistantMessage(h.content))
		} else {
			msgs = append(msgs, openai.UserMessage(h.content))
		}
	}
	msgs = append(msgs, openai.UserMessage(question))

	tools := chatToolDefs()
	for range 4 {
		resp, err := in.client.Chat.Completions.New(ctx, openai.ChatCompletionNewParams{
			Model:    shared.ChatModel(in.model),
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
		msgs = append(msgs, msg.ToParam())

		if len(msg.ToolCalls) == 0 {
			return msg.Content, nil
		}
		for _, tc := range msg.ToolCalls {
			out := in.execTool(tc.Function.Name, tc.Function.Arguments)
			msgs = append(msgs, openai.ToolMessage(out, tc.ID))
		}
	}
	return "", nil
}

func (in *Investigator) askResponses(ctx context.Context, hist []chatTurn, question string) (string, error) {
	input := make(responses.ResponseInputParam, 0, len(hist)+1)
	for _, h := range hist {
		role := responses.EasyInputMessageRoleUser
		if h.role == "assistant" {
			role = responses.EasyInputMessageRoleAssistant
		}
		input = append(input, responses.ResponseInputItemParamOfMessage(h.content, role))
	}
	input = append(input, responses.ResponseInputItemParamOfMessage(question, responses.EasyInputMessageRoleUser))

	tools := responseToolDefs()
	for range 4 {
		resp, err := in.client.Responses.New(ctx, responses.ResponseNewParams{
			Model:        shared.ResponsesModel(in.model),
			Instructions: openai.String(systemPrompt),
			Input: responses.ResponseNewParamsInputUnion{
				OfInputItemList: input,
			},
			Tools: tools,
		})
		if err != nil {
			return "", err
		}

		var calls []responses.ResponseFunctionToolCall
		for _, item := range resp.Output {
			if item.Type == "function_call" {
				calls = append(calls, item.AsFunctionCall())
			}
		}
		if len(calls) == 0 {
			if txt := resp.OutputText(); txt != "" {
				return txt, nil
			}
			return "模型未返回内容。", nil
		}
		for _, fc := range calls {
			input = append(input, responses.ResponseInputItemParamOfFunctionCall(fc.Arguments, fc.CallID, fc.Name))
			out := in.execTool(fc.Name, fc.Arguments)
			input = append(input, responses.ResponseInputItemUnionParam{
				OfFunctionCallOutput: &responses.ResponseInputItemFunctionCallOutputParam{
					CallID: openai.String(fc.CallID),
					Output: responses.ResponseInputItemFunctionCallOutputOutputUnionParam{
						OfString: openai.String(out),
					},
				},
			})
		}
	}
	return "", nil
}

func toolSpecs() []toolSpec {
	return []toolSpec{
		{
			name:        "get_user_activity",
			description: "查询某个用户最近 N 小时的 Top 访问域名、连接数、拦截命中、来源 IP 列表和 24 小时活跃分布",
			parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"user":  map[string]any{"type": "string"},
					"hours": map[string]any{"type": "integer"},
				},
				"required": []string{"user"},
			},
		},
		{
			name:        "get_recent_alerts",
			description: "查询最近触发的异常告警记录，可按用户名筛选",
			parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"user":  map[string]any{"type": "string"},
					"limit": map[string]any{"type": "integer"},
				},
			},
		},
		{
			name:        "get_user_overview",
			description: "查询某个用户（或留空查全部用户）的已用流量、流量上限、限速、到期时间和当前连接数",
			parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"user": map[string]any{"type": "string"},
				},
			},
		},
		{
			name:        "get_host_status",
			description: "查询 VPS 机器的 CPU、内存、本月总流量与 95% 停服保护状态",
			parameters: map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
		},
	}
}

func chatToolDefs() []openai.ChatCompletionToolUnionParam {
	specs := toolSpecs()
	out := make([]openai.ChatCompletionToolUnionParam, 0, len(specs))
	for _, s := range specs {
		out = append(out, openai.ChatCompletionFunctionTool(shared.FunctionDefinitionParam{
			Name:        s.name,
			Description: openai.String(s.description),
			Parameters:  shared.FunctionParameters(s.parameters),
		}))
	}
	return out
}

func responseToolDefs() []responses.ToolUnionParam {
	specs := toolSpecs()
	out := make([]responses.ToolUnionParam, 0, len(specs))
	for _, s := range specs {
		tool := responses.ToolParamOfFunction(s.name, s.parameters, false)
		tool.OfFunction.Description = openai.String(s.description)
		out = append(out, tool)
	}
	return out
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
		loc := in.location()
		for i := range alerts {
			alerts[i].CreatedAt = alerts[i].CreatedAt.In(loc)
		}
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

	type hourItem struct {
		Hour  string `json:"hour"`
		Conns int64  `json:"conns"`
		Bytes int64  `json:"bytes"`
	}
	var activeHours int
	var liveConns int
	var rawHours []core.HourBucket
	nowHour := time.Now().Unix() / 3600
	loc := in.location()
	for _, sn := range in.tracker.SnapshotWindows(nil) {
		if sn.User == user {
			liveConns = sn.ActiveConns
			for _, b := range sn.Hours24 {
				if b.HourKey > nowHour-24 && b.HourKey <= nowHour {
					if b.Active() {
						activeHours++
					}
					if b.Conns > 0 || b.Bytes > 0 {
						rawHours = append(rawHours, b)
					}
				}
			}
			break
		}
	}
	sort.Slice(rawHours, func(i, j int) bool { return rawHours[i].HourKey < rawHours[j].HourKey })
	hourly := make([]hourItem, 0, len(rawHours))
	for _, b := range rawHours {
		hourly = append(hourly, hourItem{
			Hour:  time.Unix(b.HourKey*3600, 0).In(loc).Format("01-02 15:04"),
			Conns: b.Conns,
			Bytes: b.Bytes,
		})
	}

	res := map[string]any{
		"user":               user,
		"window_hours":       hours,
		"live_conns":         liveConns,
		"active_hours_24h":   activeHours,
		"hourly_24h":         hourly,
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
			exp = time.Unix(u.ExpireAt, 0).In(in.location()).Format("2006-01-02")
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

func (in *Investigator) location() *time.Location {
	if in.host != nil {
		return in.host.Location()
	}
	return time.Local
}

func formatOpenAIError(err error) error {
	var apiErr *openai.Error
	if !errors.As(err, &apiErr) {
		return err
	}
	var details []string
	if code := strings.TrimSpace(apiErr.Code); code != "" {
		details = append(details, code)
	}
	if msg := strings.TrimSpace(apiErr.Message); msg != "" {
		details = append(details, msg)
	}
	if len(details) == 0 {
		return err
	}
	return fmt.Errorf("%s (%s)", apiErr.Error(), strings.Join(details, ": "))
}
