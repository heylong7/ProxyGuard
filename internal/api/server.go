package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"proxy-guard/internal/config"
	"proxy-guard/internal/core"
	"proxy-guard/internal/guard"
	"proxy-guard/internal/store"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

type UserView struct {
	store.User
	Status      string   `json:"status"`
	ActiveConns int      `json:"active_conns"`
	OnlineIPs   []string `json:"online_ips"`
}

type DomainSummary struct {
	Domain      string `json:"domain"`
	Conns       int64  `json:"conns"`
	Bytes       int64  `json:"bytes"`
	BlockedHits int64  `json:"blocked_hits"`
}

type StatusResponse struct {
	Host             guard.HostMetrics `json:"host"`
	EngineRunning    bool              `json:"engine_running"`
	EnabledProtocols []string          `json:"enabled_protocols"`
	BlockedDomains   []string          `json:"blocked_domains"`
	Users            []UserView        `json:"users"`
}

type UserDetailResponse struct {
	User       UserView         `json:"user"`
	Links      []core.ShareLink `json:"links"`
	SubURL     string           `json:"sub_url,omitempty"`
	TopDomains []DomainSummary  `json:"top_domains"`
}

type AddUserRequest struct {
	Name              string `json:"name"`
	UUID              string `json:"uuid,omitempty"`
	TrafficLimitBytes int64  `json:"traffic_limit_bytes"`
	SpeedLimitMbps    int    `json:"speed_limit_mbps"`
	ExpireSpec        string `json:"expire_spec,omitempty"`
	ResetDay          int    `json:"reset_day,omitempty"`
}

type AddUserResponse struct {
	User   UserView         `json:"user"`
	Links  []core.ShareLink `json:"links"`
	SubURL string           `json:"sub_url,omitempty"`
}

type UpdateUserRequest struct {
	TrafficLimitBytes *int64  `json:"traffic_limit_bytes,omitempty"`
	SpeedLimitMbps    *int    `json:"speed_limit_mbps,omitempty"`
	ExpireSpec        *string `json:"expire_spec,omitempty"`
	ResetDay          *int    `json:"reset_day,omitempty"`
	Enabled           *bool   `json:"enabled,omitempty"`
	ResetTraffic      bool    `json:"reset_traffic,omitempty"`
}

type BlockedRequest struct {
	Domain string `json:"domain"`
}

type BackupRequest struct {
	OutPath string `json:"out_path,omitempty"`
}

type BackupResponse struct {
	Path string `json:"path"`
}

type SettingsPayload struct {
	PublicHost           string                    `json:"public_host"`
	DefaultSpeedMbps     int                       `json:"default_speed_mbps"`
	Billing              config.BillingConfig      `json:"billing"`
	Telegram             config.TelegramConfig     `json:"telegram"`
	LLM                  config.LLMConfig          `json:"llm"`
	Subscription         config.SubscriptionConfig `json:"subscription"`
	AlertDomainWhitelist *[]string                 `json:"alert_domain_whitelist,omitempty"`
}

type Server struct {
	mu               sync.Mutex
	cfgPath          string
	cfg              *config.Config
	store            *store.Store
	engine           *core.Engine
	host             *guard.HostGuard
	detector         *guard.Detector
	backupFunc       func(outPath string) (string, error)
	onSettingsChange func(*config.Config) error
	subSrv           *SubServer
	srv              *http.Server
	ln               net.Listener
}

func NewServer(cfgPath string, cfg *config.Config, st *store.Store, eng *core.Engine, host *guard.HostGuard, backupFn func(outPath string) (string, error)) *Server {
	s := &Server{
		cfgPath:    cfgPath,
		cfg:        cfg,
		store:      st,
		engine:     eng,
		host:       host,
		backupFunc: backupFn,
		subSrv:     NewSubServer(cfg, st),
	}
	if eng != nil {
		s.subSrv.SetTracker(eng.Tracker())
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", s.handleStatus)
	mux.HandleFunc("GET /users", s.handleListUsers)
	mux.HandleFunc("POST /users", s.handleAddUser)
	mux.HandleFunc("GET /users/{name}", s.handleGetUser)
	mux.HandleFunc("PATCH /users/{name}", s.handleUpdateUser)
	mux.HandleFunc("DELETE /users/{name}", s.handleDeleteUser)
	mux.HandleFunc("GET /blocked", s.handleGetBlocked)
	mux.HandleFunc("POST /blocked", s.handleAddBlocked)
	mux.HandleFunc("DELETE /blocked", s.handleDelBlocked)
	mux.HandleFunc("GET /protocols", s.handleGetProtocols)
	mux.HandleFunc("POST /protocols", s.handleUpdateProtocols)
	mux.HandleFunc("GET /settings", s.handleGetSettings)
	mux.HandleFunc("POST /settings", s.handleUpdateSettings)
	mux.HandleFunc("POST /backup", s.handleBackup)
	s.srv = &http.Server{Handler: mux}
	return s
}

func (s *Server) SetOnSettingsChange(fn func(*config.Config) error) {
	s.mu.Lock()
	s.onSettingsChange = fn
	s.mu.Unlock()
}

func (s *Server) SetDetector(d *guard.Detector) {
	s.mu.Lock()
	s.detector = d
	s.mu.Unlock()
}

func (s *Server) Start() error {
	sock := s.cfg.SocketPath
	if err := os.MkdirAll(filepath.Dir(sock), 0o755); err != nil {
		return err
	}
	_ = os.Remove(sock)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		return fmt.Errorf("listen unix %s: %w", sock, err)
	}
	_ = os.Chmod(sock, 0o600)
	s.ln = ln
	go func() {
		_ = s.srv.Serve(ln)
	}()
	if err := s.subSrv.Reload(s.cfg); err != nil {
		log.Printf("订阅接口启动失败（不影响代理主服务）: %v", err)
	}
	return nil
}

func (s *Server) Close() error {
	if s.subSrv != nil {
		s.subSrv.Close()
	}
	if s.srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = s.srv.Shutdown(ctx)
	}
	if s.cfg.SocketPath != "" {
		_ = os.Remove(s.cfg.SocketPath)
	}
	return nil
}

func (s *Server) enabledProtocols() []string {
	var out []string
	if s.cfg.Protocols.VLESS.Enabled {
		out = append(out, fmt.Sprintf("vless:%d", s.cfg.Protocols.VLESS.ListenPort))
	}
	if s.cfg.Protocols.Hysteria2.Enabled {
		out = append(out, fmt.Sprintf("hysteria2:%d", s.cfg.Protocols.Hysteria2.ListenPort))
	}
	if s.cfg.Protocols.Shadowsocks.Enabled {
		out = append(out, fmt.Sprintf("shadowsocks:%d", s.cfg.Protocols.Shadowsocks.ListenPort))
	}
	if s.cfg.Protocols.Trojan.Enabled {
		out = append(out, fmt.Sprintf("trojan:%d", s.cfg.Protocols.Trojan.ListenPort))
	}
	return out
}

func (s *Server) buildUserViews() ([]UserView, error) {
	users, err := s.store.ListUsers()
	if err != nil {
		return nil, err
	}
	snaps := s.engine.Tracker().SnapshotWindows(nil)
	snapMap := make(map[string]core.UserWindowSnapshot, len(snaps))
	for _, sn := range snaps {
		snapMap[sn.User] = sn
	}
	now := time.Now().Unix()
	out := make([]UserView, 0, len(users))
	for _, u := range users {
		sn := snapMap[u.Name]
		out = append(out, UserView{
			User:        u,
			Status:      u.StatusText(now),
			ActiveConns: sn.ActiveConns,
			OnlineIPs:   sn.SourceIPs10m,
		})
	}
	return out, nil
}

func (s *Server) handleStatus(w http.ResponseWriter, _ *http.Request) {
	users, err := s.buildUserViews()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	s.mu.Lock()
	resp := StatusResponse{
		Host:             s.host.Metrics(),
		EngineRunning:    s.engine.Running(),
		EnabledProtocols: s.enabledProtocols(),
		BlockedDomains:   append([]string(nil), s.cfg.BlockedDomains...),
		Users:            users,
	}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleListUsers(w http.ResponseWriter, _ *http.Request) {
	users, err := s.buildUserViews()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, users)
}

func (s *Server) handleGetUser(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	u, err := s.store.GetUser(name)
	if err != nil {
		code := http.StatusInternalServerError
		if errors.Is(err, gorm.ErrRecordNotFound) {
			code = http.StatusNotFound
		}
		writeErr(w, code, err)
		return
	}
	snaps := s.engine.Tracker().SnapshotWindows(nil)
	var activeConns int
	var ips []string
	for _, sn := range snaps {
		if sn.User == name {
			activeConns = sn.ActiveConns
			ips = sn.SourceIPs10m
			break
		}
	}
	since := time.Now().Add(-24 * time.Hour).Unix()
	var rows []store.AuditMinute
	_ = s.store.DB.Where("user = ? AND minute_ts >= ?", name, since).Find(&rows).Error
	domMap := make(map[string]*DomainSummary)
	for _, row := range rows {
		if row.Domain == "" {
			continue
		}
		ds, ok := domMap[row.Domain]
		if !ok {
			ds = &DomainSummary{Domain: row.Domain}
			domMap[row.Domain] = ds
		}
		ds.Conns += row.Conns
		ds.Bytes += row.Bytes
		if row.BlockedRule != "" {
			ds.BlockedHits += row.Conns
		}
	}
	top := make([]DomainSummary, 0, len(domMap))
	for _, ds := range domMap {
		top = append(top, *ds)
	}
	sort.Slice(top, func(i, j int) bool { return top[i].Conns > top[j].Conns })
	if len(top) > 15 {
		top = top[:15]
	}

	s.mu.Lock()
	links := core.BuildShareLinks(s.cfg, *u)
	subURL := ""
	if s.subSrv != nil && s.subSrv.Running() {
		subURL = core.BuildSubURL(s.cfg, *u)
	}
	s.mu.Unlock()

	writeJSON(w, http.StatusOK, UserDetailResponse{
		User: UserView{
			User:        *u,
			Status:      u.StatusText(time.Now().Unix()),
			ActiveConns: activeConns,
			OnlineIPs:   ips,
		},
		Links:      links,
		SubURL:     subURL,
		TopDomains: top,
	})
}

func (s *Server) handleAddUser(w http.ResponseWriter, r *http.Request) {
	var req AddUserRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		writeErr(w, http.StatusBadRequest, errors.New("用户名不能为空"))
		return
	}
	uid := strings.TrimSpace(req.UUID)
	if uid == "" {
		uid = uuid.NewString()
	}
	s.mu.Lock()
	ssKey, err := config.GenerateSS2022Key(s.cfg.Protocols.Shadowsocks.Method)
	s.mu.Unlock()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	expAt, err := guard.ParseExpireSpec(req.ExpireSpec, 0, time.Now(), s.host.Location())
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if req.ResetDay < 0 || req.ResetDay > 31 {
		writeErr(w, http.StatusBadRequest, errors.New("reset_day 必须在 0-31 之间（0 表示沿用全局）"))
		return
	}
	effectiveResetDay := req.ResetDay
	if effectiveResetDay <= 0 {
		effectiveResetDay = s.cfg.Billing.ResetDay
	}
	u := &store.User{
		Name:              req.Name,
		UUID:              uid,
		SSKey:             ssKey,
		Enabled:           true,
		TrafficLimitBytes: req.TrafficLimitBytes,
		SpeedLimitMbps:    req.SpeedLimitMbps,
		ExpireAt:          expAt,
		ResetDay:          req.ResetDay,
		LastResetCycle:    guard.BillingCycleKey(time.Now(), effectiveResetDay, s.host.Location()),
	}
	if err := s.store.CreateUser(u); err != nil {
		writeErr(w, http.StatusConflict, fmt.Errorf("创建用户失败: %w", err))
		return
	}

	if err := s.reloadEngine(); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}

	s.mu.Lock()
	links := core.BuildShareLinks(s.cfg, *u)
	subURL := ""
	if s.subSrv != nil && s.subSrv.Running() {
		subURL = core.BuildSubURL(s.cfg, *u)
	}
	s.mu.Unlock()
	writeJSON(w, http.StatusCreated, AddUserResponse{
		User:   UserView{User: *u, Status: u.StatusText(time.Now().Unix())},
		Links:  links,
		SubURL: subURL,
	})
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	u, err := s.store.GetUser(name)
	if err != nil {
		code := http.StatusInternalServerError
		if errors.Is(err, gorm.ErrRecordNotFound) {
			code = http.StatusNotFound
		}
		writeErr(w, code, err)
		return
	}
	var req UpdateUserRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if req.TrafficLimitBytes != nil {
		u.TrafficLimitBytes = *req.TrafficLimitBytes
	}
	if req.SpeedLimitMbps != nil {
		u.SpeedLimitMbps = *req.SpeedLimitMbps
	}
	if req.Enabled != nil {
		u.Enabled = *req.Enabled
	}
	if req.ResetTraffic {
		u.UsedBytes = 0
	}
	if req.ResetDay != nil {
		if *req.ResetDay < 0 || *req.ResetDay > 31 {
			writeErr(w, http.StatusBadRequest, errors.New("reset_day 必须在 0-31 之间（0 表示沿用全局）"))
			return
		}
		u.ResetDay = *req.ResetDay
	}
	if req.ExpireSpec != nil {
		exp, err := guard.ParseExpireSpec(*req.ExpireSpec, u.ExpireAt, time.Now(), s.host.Location())
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		u.ExpireAt = exp
	}
	if err := s.store.SaveUser(u); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	// Hot-apply in tracker memory without restarting sing-box.
	if users, err := s.store.ListUsers(); err == nil {
		s.engine.Tracker().SyncUsers(users, s.cfg.DefaultSpeedMbps, time.Now().Unix())
	}
	writeJSON(w, http.StatusOK, UserView{User: *u, Status: u.StatusText(time.Now().Unix())})
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if err := s.store.DeleteUser(name); err != nil {
		code := http.StatusInternalServerError
		if errors.Is(err, gorm.ErrRecordNotFound) {
			code = http.StatusNotFound
		}
		writeErr(w, code, err)
		return
	}
	s.engine.Tracker().SetUserActive(name, false)
	if err := s.reloadEngine(); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"deleted": name})
}

func (s *Server) handleGetBlocked(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	list := append([]string(nil), s.cfg.BlockedDomains...)
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleAddBlocked(w http.ResponseWriter, r *http.Request) {
	var req BlockedRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	dom := strings.ToLower(strings.TrimSpace(req.Domain))
	if dom == "" {
		writeErr(w, http.StatusBadRequest, errors.New("域名不能为空"))
		return
	}
	s.mu.Lock()
	exists := false
	for _, d := range s.cfg.BlockedDomains {
		if strings.EqualFold(d, dom) {
			exists = true
			break
		}
	}
	if exists {
		list := append([]string(nil), s.cfg.BlockedDomains...)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, list)
		return
	}
	prevCfg := *s.cfg
	prevCfg.BlockedDomains = append([]string(nil), s.cfg.BlockedDomains...)
	nextCfg := prevCfg
	nextCfg.BlockedDomains = append(append([]string(nil), prevCfg.BlockedDomains...), dom)
	sort.Strings(nextCfg.BlockedDomains)
	if err := config.Save(s.cfgPath, &nextCfg); err != nil {
		s.mu.Unlock()
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	*s.cfg = nextCfg
	list := append([]string(nil), s.cfg.BlockedDomains...)
	s.mu.Unlock()

	if err := s.reloadEngine(); err != nil {
		s.mu.Lock()
		*s.cfg = prevCfg
		_ = config.Save(s.cfgPath, s.cfg)
		s.mu.Unlock()
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleDelBlocked(w http.ResponseWriter, r *http.Request) {
	var req BlockedRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	dom := strings.ToLower(strings.TrimSpace(req.Domain))
	s.mu.Lock()
	filtered := make([]string, 0, len(s.cfg.BlockedDomains))
	removed := false
	for _, d := range s.cfg.BlockedDomains {
		if strings.EqualFold(d, dom) {
			removed = true
			continue
		}
		filtered = append(filtered, d)
	}
	if !removed {
		list := append([]string(nil), s.cfg.BlockedDomains...)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, list)
		return
	}
	prevCfg := *s.cfg
	prevCfg.BlockedDomains = append([]string(nil), s.cfg.BlockedDomains...)
	nextCfg := prevCfg
	nextCfg.BlockedDomains = filtered
	if err := config.Save(s.cfgPath, &nextCfg); err != nil {
		s.mu.Unlock()
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	*s.cfg = nextCfg
	list := append([]string(nil), s.cfg.BlockedDomains...)
	s.mu.Unlock()

	if err := s.reloadEngine(); err != nil {
		s.mu.Lock()
		*s.cfg = prevCfg
		_ = config.Save(s.cfgPath, s.cfg)
		s.mu.Unlock()
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleGetProtocols(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	p := s.cfg.Protocols
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) handleUpdateProtocols(w http.ResponseWriter, r *http.Request) {
	var p config.ProtocolsConfig
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	// Auto-generate missing keys when enabling VLESS Reality or Shadowsocks-2022.
	if p.VLESS.Enabled && p.VLESS.RealityPrivateKey == "" {
		priv, pub, sid, err := config.GenerateRealityKeys()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		p.VLESS.RealityPrivateKey = priv
		p.VLESS.RealityPublicKey = pub
		p.VLESS.RealityShortID = sid
	}
	if p.Shadowsocks.Enabled && p.Shadowsocks.Password == "" {
		if p.Shadowsocks.Method == "" {
			p.Shadowsocks.Method = "2022-blake3-aes-128-gcm"
		}
		pw, err := config.GenerateSS2022Key(p.Shadowsocks.Method)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		p.Shadowsocks.Password = pw
	}

	s.mu.Lock()
	prevCfg := *s.cfg
	nextCfg := prevCfg
	nextCfg.Protocols = p
	nextCfg.ApplyDefaults()
	if err := config.Save(s.cfgPath, &nextCfg); err != nil {
		s.mu.Unlock()
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	*s.cfg = nextCfg
	s.mu.Unlock()

	// Reloading engine automatically syncs ALL existing SQLite users into newly enabled protocols.
	if err := s.reloadEngine(); err != nil {
		s.mu.Lock()
		*s.cfg = prevCfg
		_ = config.Save(s.cfgPath, s.cfg)
		s.mu.Unlock()
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	s.subSrv.UpdateConfig(&nextCfg)
	writeJSON(w, http.StatusOK, nextCfg.Protocols)
}

func (s *Server) handleGetSettings(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	wl := append([]string{}, s.cfg.Alerts.DomainWhitelist...)
	resp := SettingsPayload{
		PublicHost:           s.cfg.PublicHost,
		DefaultSpeedMbps:     s.cfg.DefaultSpeedMbps,
		Billing:              s.cfg.Billing,
		Telegram:             s.cfg.Telegram,
		LLM:                  s.cfg.LLM,
		Subscription:         s.cfg.Subscription,
		AlertDomainWhitelist: &wl,
	}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	var req SettingsPayload
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	req.PublicHost = strings.TrimSpace(req.PublicHost)
	req.Billing.Mode = strings.TrimSpace(req.Billing.Mode)
	req.Telegram.BotToken = strings.TrimSpace(req.Telegram.BotToken)
	req.LLM.BaseURL = strings.TrimSpace(req.LLM.BaseURL)
	req.LLM.APIKey = strings.TrimSpace(req.LLM.APIKey)
	req.LLM.Model = strings.TrimSpace(req.LLM.Model)
	if apiType, err := config.NormalizeLLMAPIType(req.LLM.APIType); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	} else {
		req.LLM.APIType = apiType
	}
	req.Subscription.Listen = strings.TrimSpace(req.Subscription.Listen)
	req.Subscription.BaseURL = strings.TrimSpace(req.Subscription.BaseURL)

	if req.DefaultSpeedMbps < 0 {
		writeErr(w, http.StatusBadRequest, errors.New("默认限速必须是非负整数 Mbps"))
		return
	}
	if req.Billing.ResetDay < 1 || req.Billing.ResetDay > 31 {
		writeErr(w, http.StatusBadRequest, errors.New("每月流量重置日必须在 1-31 之间"))
		return
	}
	if req.Billing.MonthlyLimitGB < 0 {
		writeErr(w, http.StatusBadRequest, errors.New("机器月流量上限不能为负数"))
		return
	}

	s.mu.Lock()
	prevCfg := *s.cfg
	prevCfg.Alerts.DomainWhitelist = append([]string(nil), s.cfg.Alerts.DomainWhitelist...)
	nextCfg := prevCfg
	nextCfg.PublicHost = req.PublicHost
	nextCfg.DefaultSpeedMbps = req.DefaultSpeedMbps
	nextCfg.Billing = req.Billing
	nextCfg.Telegram = req.Telegram
	nextCfg.LLM = req.LLM
	nextCfg.Subscription = req.Subscription
	if req.AlertDomainWhitelist != nil {
		wl := make([]string, 0, len(*req.AlertDomainWhitelist))
		seen := make(map[string]struct{}, len(*req.AlertDomainWhitelist))
		for _, raw := range *req.AlertDomainWhitelist {
			d := strings.ToLower(strings.TrimSpace(raw))
			if d == "" {
				continue
			}
			if _, ok := seen[d]; ok {
				continue
			}
			seen[d] = struct{}{}
			wl = append(wl, d)
		}
		sort.Strings(wl)
		nextCfg.Alerts.DomainWhitelist = wl
	}
	nextCfg.ApplyDefaults()
	if err := config.Save(s.cfgPath, &nextCfg); err != nil {
		s.mu.Unlock()
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	*s.cfg = nextCfg
	cb := s.onSettingsChange
	det := s.detector
	s.mu.Unlock()

	if err := s.subSrv.Reload(&nextCfg); err != nil {
		s.mu.Lock()
		*s.cfg = prevCfg
		_ = config.Save(s.cfgPath, s.cfg)
		s.mu.Unlock()
		_ = s.subSrv.Reload(&prevCfg)
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if cb != nil && (!equalTelegram(prevCfg.Telegram, nextCfg.Telegram) || prevCfg.LLM != nextCfg.LLM) {
		if err := cb(&nextCfg); err != nil {
			s.mu.Lock()
			*s.cfg = prevCfg
			_ = config.Save(s.cfgPath, s.cfg)
			s.mu.Unlock()
			_ = s.subSrv.Reload(&prevCfg)
			_ = cb(&prevCfg)
			writeErr(w, http.StatusBadRequest, err)
			return
		}
	}
	if s.host != nil {
		s.host.UpdateBilling(nextCfg.Billing)
	}
	if det != nil {
		det.UpdateAlerts(nextCfg.Alerts)
	}
	if nextCfg.DefaultSpeedMbps != prevCfg.DefaultSpeedMbps && s.engine != nil {
		if users, err := s.store.ListUsers(); err == nil {
			s.engine.Tracker().SyncUsers(users, nextCfg.DefaultSpeedMbps, time.Now().Unix())
		}
	}
	wl := append([]string{}, nextCfg.Alerts.DomainWhitelist...)
	writeJSON(w, http.StatusOK, SettingsPayload{
		PublicHost:           nextCfg.PublicHost,
		DefaultSpeedMbps:     nextCfg.DefaultSpeedMbps,
		Billing:              nextCfg.Billing,
		Telegram:             nextCfg.Telegram,
		LLM:                  nextCfg.LLM,
		Subscription:         nextCfg.Subscription,
		AlertDomainWhitelist: &wl,
	})
}

func equalTelegram(a, b config.TelegramConfig) bool {
	if a.BotToken != b.BotToken || len(a.AdminIDs) != len(b.AdminIDs) {
		return false
	}
	for i := range a.AdminIDs {
		if a.AdminIDs[i] != b.AdminIDs[i] {
			return false
		}
	}
	return true
}

func (s *Server) handleBackup(w http.ResponseWriter, r *http.Request) {
	if s.backupFunc == nil {
		writeErr(w, http.StatusNotImplemented, errors.New("备份模块未启用"))
		return
	}
	var req BackupRequest
	_ = json.NewDecoder(r.Body).Decode(&req)
	outPath, err := s.backupFunc(req.OutPath)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, BackupResponse{Path: outPath})
}

func (s *Server) reloadEngine() error {
	hs, err := s.store.GetHostState()
	if err != nil {
		return err
	}
	users, err := s.store.ListUsers()
	if err != nil {
		return err
	}
	s.mu.Lock()
	cfgCopy := *s.cfg
	s.mu.Unlock()
	return s.engine.Reload(&cfgCopy, users, hs.Stopped95)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]string{"error": err.Error()})
}
