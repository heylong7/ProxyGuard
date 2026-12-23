package guard

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"proxy-guard/internal/config"
	"proxy-guard/internal/core"
	"proxy-guard/internal/store"
)

type Detector struct {
	mu           sync.Mutex
	alerts       config.AlertConfig
	store        *store.Store
	onAlert      func(store.Alert)
	lastAlert    map[string]time.Time
	sustainedMin map[string]int
}

func cloneAlertConfig(ac config.AlertConfig) config.AlertConfig {
	ac.DomainWhitelist = append([]string(nil), ac.DomainWhitelist...)
	return ac
}

func NewDetector(cfg *config.Config, st *store.Store, onAlert func(store.Alert)) *Detector {
	return &Detector{
		alerts:       cloneAlertConfig(cfg.Alerts),
		store:        st,
		onAlert:      onAlert,
		lastAlert:    make(map[string]time.Time),
		sustainedMin: make(map[string]int),
	}
}

func (d *Detector) UpdateAlerts(ac config.AlertConfig) {
	d.mu.Lock()
	d.alerts = cloneAlertConfig(ac)
	d.mu.Unlock()
}

func (d *Detector) getAlerts() config.AlertConfig {
	d.mu.Lock()
	ac := d.alerts
	d.mu.Unlock()
	return ac
}

func (d *Detector) SetOnAlert(fn func(store.Alert)) {
	d.mu.Lock()
	d.onAlert = fn
	d.mu.Unlock()
}

// HandleBlocked processes real-time hits on sing-box block-* outbounds.
func (d *Detector) HandleBlocked(ev core.BlockedEvent) {
	var alertType, summary string
	switch ev.RuleTag {
	case "block-geo":
		alertType = "geo_leak"
		summary = fmt.Sprintf("用户 %s 触发 Google 定位上报域名 %s（已拦截），请提醒关闭 Google 定位权限防送中", ev.User, ev.Domain)
	case "block-bt":
		alertType = "abuse_bt"
		summary = fmt.Sprintf("用户 %s 触发 BT 流量拦截（目标 %s:%d）", ev.User, ev.Domain, ev.DstPort)
	case "block-smtp":
		alertType = "abuse_smtp"
		summary = fmt.Sprintf("用户 %s 尝试连接 SMTP 25 端口（目标 %s，已拦截）", ev.User, ev.Domain)
	case "block-private":
		alertType = "abuse_private"
		summary = fmt.Sprintf("用户 %s 尝试访问内网地址 %s:%d（已拦截）", ev.User, ev.Domain, ev.DstPort)
	case "block-domain":
		alertType = "blocked_domain"
		summary = fmt.Sprintf("用户 %s 访问黑名单域名 %s（已拦截）", ev.User, ev.Domain)
	case "block-ruleset":
		alertType = "abuse_ruleset"
		summary = fmt.Sprintf("用户 %s 命中风险规则集（目标 %s，已拦截）", ev.User, ev.Domain)
	default:
		return
	}
	d.emit(ev.User, alertType, summary, ev.Time)
}

// Evaluate runs 1-minute heuristic checks across all active user snapshots.
func (d *Detector) Evaluate(snaps []core.UserWindowSnapshot, now time.Time) []store.Alert {
	ac := d.getAlerts()
	medianConns := medianActiveConns(snaps)
	var emitted []store.Alert

	for _, s := range snaps {
		// 1. 多人共享：10 分钟多源 IP
		if len(s.SourceIPs10m) >= ac.MaxSourceIPs10m {
			msg := fmt.Sprintf("用户 %s 近 10 分钟出现 %d 个不同来源 IP（%s），疑似多人共享或中转",
				s.User, len(s.SourceIPs10m), strings.Join(s.SourceIPs10m, ", "))
			if a, ok := d.emit(s.User, "multi_ip", msg, now); ok {
				emitted = append(emitted, a)
			}
		}

		// 2. 多人共享 / 反代：并发连接暴增（达到门槛，且多用户时超过中位数 N 倍）
		highConnThreshold := ac.MinHighConns
		if len(snaps) >= 3 && medianConns > 0 {
			rel := medianConns * ac.ConnMedianMultiplier
			if rel > highConnThreshold {
				highConnThreshold = rel
			}
		}
		if s.ActiveConns >= highConnThreshold {
			msg := fmt.Sprintf("用户 %s 当前活跃连接数达 %d（门限 %d），疑似多人共享或高并发反代",
				s.User, s.ActiveConns, highConnThreshold)
			if a, ok := d.emit(s.User, "high_conns", msg, now); ok {
				emitted = append(emitted, a)
			}
		}

		// 3. 违法/扫描启发式：5 分钟内扫大量不同目标 IP:Port，或明显 PT tracker 特征
		if s.DistinctDsts5m >= ac.PortScan5m {
			msg := fmt.Sprintf("用户 %s 近 5 分钟连接 %d 个不同目标地址/端口，疑似扫描或异常探测",
				s.User, s.DistinctDsts5m)
			if len(s.TopScanDsts5m) > 0 {
				msg += fmt.Sprintf("（Top 目标: %s）", strings.Join(s.TopScanDsts5m, ", "))
			}
			if a, ok := d.emit(s.User, "port_scan", msg, now); ok {
				emitted = append(emitted, a)
			}
		}

		// 4. 薅羊毛：5 分钟同一非白名单域名高频新建连接 / PT tracker 域名
		for dom, cnt := range s.DomainConns5m {
			if strings.HasPrefix(dom, "tracker.") && cnt >= 10 {
				msg := fmt.Sprintf("用户 %s 近 5 分钟高频访问疑似 PT Tracker 域名 %s（%d 次）", s.User, dom, cnt)
				if a, ok := d.emit(s.User, "abuse_pt", msg, now); ok {
					emitted = append(emitted, a)
				}
				break
			}
			if cnt >= ac.SameDomain5m && !isWhitelistedDomain(dom, ac.DomainWhitelist) {
				msg := fmt.Sprintf("用户 %s 近 5 分钟向域名 %s 发起 %d 次连接，疑似批量注册/脚本/高频薅羊毛",
					s.User, dom, cnt)
				if a, ok := d.emit(s.User, "same_domain", msg, now); ok {
					emitted = append(emitted, a)
				}
				break
			}
		}

		// 5. 长期跑满带宽：连续 N 分钟平均速率达到限速 80%（或无单用户限速时 >= SustainedBWMbps）
		rateMbps := float64(s.RecentBytesDelta) * 8 / 60.0 / 1_000_000.0
		bwThreshold := float64(ac.SustainedBWMbps)
		if s.SpeedLimitMbps > 0 {
			bwThreshold = float64(s.SpeedLimitMbps) * 0.8
		}
		d.mu.Lock()
		if bwThreshold > 0 && rateMbps >= bwThreshold {
			d.sustainedMin[s.User]++
		} else {
			d.sustainedMin[s.User] = 0
		}
		mins := d.sustainedMin[s.User]
		d.mu.Unlock()
		if mins >= ac.SustainedBWMinutes {
			msg := fmt.Sprintf("用户 %s 已连续 %d 分钟高速占用带宽（近 1 分钟均值 %.1f Mbps）",
				s.User, mins, rateMbps)
			if a, ok := d.emit(s.User, "sustained_bw", msg, now); ok {
				emitted = append(emitted, a)
			}
		}

		// 6. 24 小时自动化 / 爬虫：近 24 小时活跃小时数 >= 22h 且达到最低连接门槛
		nowHour := now.Unix() / 3600
		activeHours := 0
		var conns24 int64
		for _, b := range s.Hours24 {
			if b.HourKey > nowHour-24 && b.HourKey <= nowHour {
				conns24 += b.Conns
				if b.Active() {
					activeHours++
				}
			}
		}
		if activeHours >= ac.Auto24hActiveHours && conns24 >= int64(ac.Auto24hMinConns) {
			msg := fmt.Sprintf("用户 %s 近 24 小时有 %d 个小时持续活跃（累计 %d 次连接），疑似 24 小时自动化/爬虫",
				s.User, activeHours, conns24)
			if a, ok := d.emit(s.User, "auto_24h", msg, now); ok {
				emitted = append(emitted, a)
			}
		}
	}

	return emitted
}

func (d *Detector) EmitCustom(user, alertType, summary string, now time.Time) (store.Alert, bool) {
	return d.emit(user, alertType, summary, now)
}

func (d *Detector) emit(user, alertType, summary string, now time.Time) (store.Alert, bool) {
	key := user + "|" + alertType

	d.mu.Lock()
	cooldown := time.Duration(d.alerts.CooldownMinutes) * time.Minute
	if alertType == "auto_24h" && cooldown < 24*time.Hour {
		cooldown = 24 * time.Hour
	}
	if last, ok := d.lastAlert[key]; ok && now.Sub(last) < cooldown {
		d.mu.Unlock()
		return store.Alert{}, false
	}
	d.lastAlert[key] = now
	cb := d.onAlert
	d.mu.Unlock()

	a := store.Alert{
		User:      user,
		AlertType: alertType,
		Summary:   summary,
		CreatedAt: now,
	}
	if d.store != nil {
		_ = d.store.InsertAlert(&a)
	}
	if cb != nil {
		cb(a)
	}
	return a, true
}

func isWhitelistedDomain(dom string, whitelist []string) bool {
	dom = strings.ToLower(strings.TrimSpace(dom))
	for _, w := range whitelist {
		w = strings.ToLower(strings.TrimSpace(w))
		if w == "" {
			continue
		}
		if dom == w || strings.HasSuffix(dom, "."+w) {
			return true
		}
	}
	return false
}

func medianActiveConns(snaps []core.UserWindowSnapshot) int {
	if len(snaps) == 0 {
		return 0
	}
	vals := make([]int, len(snaps))
	for i, s := range snaps {
		vals[i] = s.ActiveConns
	}
	sort.Ints(vals)
	return vals[len(vals)/2]
}
