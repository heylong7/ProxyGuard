package guard

import (
	"fmt"
	"log"
	"time"

	"proxy-guard/internal/config"
	"proxy-guard/internal/core"
	"proxy-guard/internal/store"

	"github.com/robfig/cron/v3"
)

type Scheduler struct {
	cfg      *config.Config
	store    *store.Store
	engine   *core.Engine
	host     *HostGuard
	detector *Detector
	cron     *cron.Cron
}

func NewScheduler(cfg *config.Config, st *store.Store, eng *core.Engine, host *HostGuard, det *Detector) *Scheduler {
	return &Scheduler{
		cfg:      cfg,
		store:    st,
		engine:   eng,
		host:     host,
		detector: det,
		cron:     cron.New(cron.WithLocation(host.Location())),
	}
}

func (s *Scheduler) Start() error {
	if _, err := s.cron.AddFunc("@every 1m", func() {
		s.RunMinuteTick(time.Now())
	}); err != nil {
		return err
	}
	if _, err := s.cron.AddFunc("30 3 * * *", func() {
		if err := s.store.PruneOldData(time.Now(), 200000); err != nil {
			log.Printf("prune old data: %v", err)
		}
	}); err != nil {
		return err
	}
	s.cron.Start()
	return nil
}

func (s *Scheduler) Stop() {
	ctx := s.cron.Stop()
	<-ctx.Done()
}

func (s *Scheduler) RunMinuteTick(now time.Time) {
	tr := s.engine.Tracker()

	// 1. Drain per-user traffic bytes and audit rows.
	deltas := tr.FlushTraffic()
	if err := s.store.AddUserBytes(deltas); err != nil {
		log.Printf("flush user bytes: %v", err)
	}
	minuteTS := now.Truncate(time.Minute).Unix()
	if rows := tr.FlushAudit(minuteTS); len(rows) > 0 {
		if err := s.store.InsertAuditRows(rows); err != nil {
			log.Printf("flush audit rows: %v", err)
		}
	}

	// 2. Check monthly user resets, expiry, and over-traffic; sync tracker in memory.
	users, err := s.store.ListUsers()
	if err == nil {
		nowUnix := now.Unix()
		for i := range users {
			u := &users[i]
			resetDay := u.ResetDay
			if resetDay <= 0 {
				resetDay = s.host.Billing().ResetDay
			}
			cycle := BillingCycleKey(now, resetDay, s.host.Location())
			if u.LastResetCycle == "" {
				u.LastResetCycle = cycle
				_ = s.store.SaveUser(u)
			} else if u.LastResetCycle != cycle {
				u.UsedBytes = 0
				u.LastResetCycle = cycle
				_ = s.store.SaveUser(u)
			}

			// Notify when user hits traffic limit.
			if u.Enabled && u.TrafficLimitBytes > 0 && u.UsedBytes >= u.TrafficLimitBytes {
				s.detector.EmitCustom(u.Name, "user_over_traffic",
					fmt.Sprintf("用户 %s 本周期流量已达上限（%s / %s），已自动断流停用",
						u.Name, config.FormatBytes(u.UsedBytes), config.FormatBytes(u.TrafficLimitBytes)), now)
			}

			// Notify once 3 days before expiry and once on/after expiry (resets automatically after renewal).
			if u.Enabled && u.ExpireAt > 0 {
				expDate := time.Unix(u.ExpireAt, 0).In(s.host.Location()).Format("2006-01-02")
				if nowUnix >= u.ExpireAt {
					if u.ExpiredNotifiedFor != u.ExpireAt {
						u.ExpiredNotifiedFor = u.ExpireAt
						_ = s.store.SaveUser(u)
						s.detector.EmitCustom(u.Name, "user_expired",
							fmt.Sprintf("用户 %s 账号已于 %s 到期，已自动断流停用", u.Name, expDate), now)
					}
				} else if rem := u.ExpireAt - nowUnix; rem <= 3*86400 && u.ExpireWarnedFor != u.ExpireAt {
					daysLeft := int((rem + 86399) / 86400)
					u.ExpireWarnedFor = u.ExpireAt
					_ = s.store.SaveUser(u)
					s.detector.EmitCustom(u.Name, "user_expiring",
						fmt.Sprintf("用户 %s 将于 %s 到期（剩余约 %d 天）", u.Name, expDate, daysLeft), now)
				}
			}
		}
		tr.SyncUsers(users, tr.DefaultSpeedMbps(), nowUnix)
	}

	// 3. Evaluate 6 heuristic risk detectors.
	snaps := tr.SnapshotWindows(deltas)
	s.detector.Evaluate(snaps, now)

	// 4. Host monthly traffic check (85% warn, 95% auto-stop proxy, next cycle auto-recover).
	hres, err := s.host.Tick(now)
	if err != nil {
		log.Printf("host tick: %v", err)
		return
	}
	if hres.Warn85Triggered {
		s.detector.EmitCustom("system", "host_traffic_85",
			fmt.Sprintf("本月机器总流量已达 85%%（%s / %s），请注意控制用量",
				config.FormatBytes(hres.CycleBytes), config.FormatBytes(hres.LimitBytes)), now)
	}
	if hres.Warn95Triggered {
		s.detector.EmitCustom("system", "host_traffic_95_warn",
			fmt.Sprintf("本月机器总流量已达 95%%（%s / %s），当前配置为仅提醒不停服（stop_at_95=false）",
				config.FormatBytes(hres.CycleBytes), config.FormatBytes(hres.LimitBytes)), now)
	}
	if hres.Stop95Triggered {
		_ = s.engine.Stop()
		s.detector.EmitCustom("system", "host_traffic_95",
			fmt.Sprintf("本月机器总流量已达 95%%（%s / %s），已自动停止代理入站保护（SSH 和 TG 保持可用），下个账期自动恢复",
				config.FormatBytes(hres.CycleBytes), config.FormatBytes(hres.LimitBytes)), now)
	}
	if hres.Recovered {
		if users, err := s.store.ListUsers(); err == nil {
			_ = s.engine.Reload(s.cfg, users, false)
		}
		s.detector.EmitCustom("system", "host_traffic_recovered",
			"已进入新流量账期，代理服务已自动恢复运行", now)
	}
}
