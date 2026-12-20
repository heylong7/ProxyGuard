package core

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"proxy-guard/internal/config"
	"proxy-guard/internal/store"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter/certificate"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/adapter/service"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport/local"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/block"
	"github.com/sagernet/sing-box/protocol/direct"
	"github.com/sagernet/sing-box/protocol/shadowsocks"
	"github.com/sagernet/sing-box/protocol/trojan"
	"github.com/sagernet/sing-box/protocol/vless"
	sjson "github.com/sagernet/sing/common/json"
)

var geoLocationDomains = []string{
	"location.googleapis.com",
	"geolocation.googleapis.com",
	"gs-loc.apple.com",
	"gs-loc-cn.apple.com",
	"ls.apple.com",
	"location.services.mozilla.com",
}

type Engine struct {
	mu          sync.Mutex
	inst        *box.Box
	tracker     *Tracker
	lastCfg     *config.Config
	lastUsers   []store.User
	lastStopped bool
}

func NewEngine(tracker *Tracker) *Engine {
	return &Engine{tracker: tracker}
}

func (e *Engine) Tracker() *Tracker {
	return e.tracker
}

func (e *Engine) Running() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.inst != nil
}

func minimalBoxContext(ctx context.Context) context.Context {
	inReg := inbound.NewRegistry()
	vless.RegisterInbound(inReg)
	shadowsocks.RegisterInbound(inReg)
	trojan.RegisterInbound(inReg)
	registerHysteria2Inbound(inReg)

	outReg := outbound.NewRegistry()
	direct.RegisterOutbound(outReg)
	block.RegisterOutbound(outReg)

	dnsReg := dns.NewTransportRegistry()
	local.RegisterTransport(dnsReg)

	return box.Context(
		ctx,
		inReg,
		outReg,
		endpoint.NewRegistry(),
		dnsReg,
		service.NewRegistry(),
		certificate.NewRegistry(),
	)
}

func BuildOptions(ctx context.Context, cfg *config.Config, users []store.User, proxyStopped bool) (option.Options, error) {
	inbounds := make([]map[string]any, 0, 4)

	if !proxyStopped {
		if cfg.Protocols.VLESS.Enabled {
			vUsers := make([]map[string]any, 0, len(users))
			for _, u := range users {
				vUsers = append(vUsers, map[string]any{
					"name": u.Name,
					"uuid": u.UUID,
					"flow": "xtls-rprx-vision",
				})
			}
			inb := map[string]any{
				"type":        "vless",
				"tag":         "vless-in",
				"listen":      "::",
				"listen_port": cfg.Protocols.VLESS.ListenPort,
				"users":       vUsers,
			}
			if cfg.Protocols.VLESS.RealityPrivateKey != "" {
				inb["tls"] = map[string]any{
					"enabled":     true,
					"server_name": cfg.Protocols.VLESS.RealityServer,
					"reality": map[string]any{
						"enabled": true,
						"handshake": map[string]any{
							"server":      cfg.Protocols.VLESS.RealityServer,
							"server_port": cfg.Protocols.VLESS.RealityServerPort,
						},
						"private_key": cfg.Protocols.VLESS.RealityPrivateKey,
						"short_id":    []string{cfg.Protocols.VLESS.RealityShortID},
					},
				}
			}
			inbounds = append(inbounds, inb)
		}

		if cfg.Protocols.Hysteria2.Enabled {
			hUsers := make([]map[string]any, 0, len(users))
			for _, u := range users {
				hUsers = append(hUsers, map[string]any{
					"name":     u.Name,
					"password": u.UUID,
				})
			}
			inb := map[string]any{
				"type":        "hysteria2",
				"tag":         "hysteria2-in",
				"listen":      "::",
				"listen_port": cfg.Protocols.Hysteria2.ListenPort,
				"users":       hUsers,
				"tls": map[string]any{
					"enabled":          true,
					"server_name":      cfg.Protocols.Hysteria2.SNI,
					"certificate_path": cfg.Protocols.Hysteria2.CertPath,
					"key_path":         cfg.Protocols.Hysteria2.KeyPath,
				},
			}
			inbounds = append(inbounds, inb)
		}

		if cfg.Protocols.Shadowsocks.Enabled {
			sUsers := make([]map[string]any, 0, len(users))
			for _, u := range users {
				sUsers = append(sUsers, map[string]any{
					"name":     u.Name,
					"password": u.SSKey,
				})
			}
			inbounds = append(inbounds, map[string]any{
				"type":        "shadowsocks",
				"tag":         "shadowsocks-in",
				"listen":      "::",
				"listen_port": cfg.Protocols.Shadowsocks.ListenPort,
				"method":      cfg.Protocols.Shadowsocks.Method,
				"password":    cfg.Protocols.Shadowsocks.Password,
				"users":       sUsers,
			})
		}

		if cfg.Protocols.Trojan.Enabled {
			tUsers := make([]map[string]any, 0, len(users))
			for _, u := range users {
				tUsers = append(tUsers, map[string]any{
					"name":     u.Name,
					"password": u.UUID,
				})
			}
			inbounds = append(inbounds, map[string]any{
				"type":        "trojan",
				"tag":         "trojan-in",
				"listen":      "::",
				"listen_port": cfg.Protocols.Trojan.ListenPort,
				"users":       tUsers,
				"tls": map[string]any{
					"enabled":          true,
					"server_name":      cfg.Protocols.Trojan.SNI,
					"certificate_path": cfg.Protocols.Trojan.CertPath,
					"key_path":         cfg.Protocols.Trojan.KeyPath,
				},
			})
		}
	}

	outbounds := []map[string]any{
		{"type": "direct", "tag": "direct"},
		{"type": "block", "tag": "block-bt"},
		{"type": "block", "tag": "block-private"},
		{"type": "block", "tag": "block-smtp"},
		{"type": "block", "tag": "block-geo"},
		{"type": "block", "tag": "block-domain"},
		{"type": "block", "tag": "block-ruleset"},
	}

	rules := []map[string]any{
		{"action": "sniff"},
		{"protocol": []string{"bittorrent"}, "outbound": "block-bt"},
		{"ip_is_private": true, "outbound": "block-private"},
		{"port": []int{25}, "outbound": "block-smtp"},
		{"domain_suffix": geoLocationDomains, "outbound": "block-geo"},
	}

	if len(cfg.BlockedDomains) > 0 {
		rules = append(rules, map[string]any{
			"domain_suffix": cfg.BlockedDomains,
			"outbound":      "block-domain",
		})
	}

	var ruleSets []map[string]any
	if len(cfg.RuleSets) > 0 {
		tags := make([]string, 0, len(cfg.RuleSets))
		for _, rs := range cfg.RuleSets {
			if rs.Tag == "" || rs.URL == "" {
				continue
			}
			tags = append(tags, rs.Tag)
			ruleSets = append(ruleSets, map[string]any{
				"tag":             rs.Tag,
				"type":            "remote",
				"format":          "binary",
				"url":             rs.URL,
				"download_detour": "direct",
			})
		}
		if len(tags) > 0 {
			rules = append(rules, map[string]any{
				"rule_set": tags,
				"outbound": "block-ruleset",
			})
		}
	}

	routeObj := map[string]any{
		"rules": rules,
		"final": "direct",
	}
	if len(ruleSets) > 0 {
		routeObj["rule_set"] = ruleSets
	}

	rawCfg := map[string]any{
		"log": map[string]any{
			"level": "warn",
		},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"route":     routeObj,
	}

	rawBytes, err := json.Marshal(rawCfg)
	if err != nil {
		return option.Options{}, fmt.Errorf("marshal sing-box options: %w", err)
	}
	return sjson.UnmarshalExtendedContext[option.Options](ctx, rawBytes)
}

func (e *Engine) Start(cfg *config.Config, users []store.User, proxyStopped bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.startLocked(cfg, users, proxyStopped)
}

func (e *Engine) Reload(cfg *config.Config, users []store.User, proxyStopped bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if proxyStopped {
		if e.inst != nil {
			_ = e.inst.Close()
			e.inst = nil
		}
		return e.startLocked(cfg, users, true)
	}

	// Validate & construct the new instance BEFORE stopping the running one.
	ctx := minimalBoxContext(context.Background())
	opts, err := BuildOptions(ctx, cfg, users, false)
	if err != nil {
		return err
	}
	var newInst *box.Box
	if len(opts.Inbounds) > 0 {
		newInst, err = box.New(box.Options{
			Context: ctx,
			Options: opts,
		})
		if err != nil {
			return fmt.Errorf("init sing-box: %w", err)
		}
		newInst.Router().AppendTracker(e.tracker)
	}

	prevCfg, prevUsers, prevStopped := e.lastCfg, e.lastUsers, e.lastStopped
	if e.inst != nil {
		_ = e.inst.Close()
		e.inst = nil
	}

	e.tracker.SetIPLimit(cfg.Alerts.MaxSourceIPs10m, cfg.Alerts.EnforceMaxIPs)
	e.tracker.SyncUsers(users, cfg.DefaultSpeedMbps, time.Now().Unix())

	if newInst != nil {
		if err := newInst.Start(); err != nil {
			_ = newInst.Close()
			if prevCfg != nil {
				_ = e.startLocked(prevCfg, prevUsers, prevStopped)
			}
			return fmt.Errorf("start sing-box: %w", err)
		}
		e.inst = newInst
	}
	cfgCopy := *cfg
	e.lastCfg = &cfgCopy
	e.lastUsers = append([]store.User(nil), users...)
	e.lastStopped = false
	return nil
}

func (e *Engine) Stop() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.tracker.KickAll()
	if e.inst != nil {
		err := e.inst.Close()
		e.inst = nil
		return err
	}
	return nil
}

func (e *Engine) startLocked(cfg *config.Config, users []store.User, proxyStopped bool) error {
	e.tracker.SetIPLimit(cfg.Alerts.MaxSourceIPs10m, cfg.Alerts.EnforceMaxIPs)
	e.tracker.SyncUsers(users, cfg.DefaultSpeedMbps, time.Now().Unix())

	if proxyStopped {
		e.tracker.KickAll()
		cfgCopy := *cfg
		e.lastCfg = &cfgCopy
		e.lastUsers = append([]store.User(nil), users...)
		e.lastStopped = true
		return nil
	}

	ctx := minimalBoxContext(context.Background())
	opts, err := BuildOptions(ctx, cfg, users, false)
	if err != nil {
		return err
	}
	if len(opts.Inbounds) == 0 {
		cfgCopy := *cfg
		e.lastCfg = &cfgCopy
		e.lastUsers = append([]store.User(nil), users...)
		e.lastStopped = false
		return nil
	}

	inst, err := box.New(box.Options{
		Context: ctx,
		Options: opts,
	})
	if err != nil {
		return fmt.Errorf("init sing-box: %w", err)
	}
	inst.Router().AppendTracker(e.tracker)
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		return fmt.Errorf("start sing-box: %w", err)
	}
	e.inst = inst
	cfgCopy := *cfg
	e.lastCfg = &cfgCopy
	e.lastUsers = append([]store.User(nil), users...)
	e.lastStopped = false
	return nil
}
