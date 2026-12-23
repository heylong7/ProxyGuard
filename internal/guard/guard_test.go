package guard

import (
	"strings"
	"testing"
	"time"

	"proxy-guard/internal/config"
	"proxy-guard/internal/core"
	"proxy-guard/internal/store"
)

func TestUserIsActiveAndExpireSpec(t *testing.T) {
	loc := time.FixedZone("CST", 8*3600)
	now := time.Date(2026, 6, 15, 10, 0, 0, 0, loc)

	u := store.User{Name: "alice", Enabled: true, TrafficLimitBytes: 1000, UsedBytes: 500, ExpireAt: now.Add(time.Hour).Unix()}
	if !u.IsActive(now.Unix()) {
		t.Fatal("expected active user")
	}
	u.UsedBytes = 1000
	if u.IsActive(now.Unix()) {
		t.Fatal("expected over-traffic user inactive")
	}
	u.UsedBytes = 500
	u.ExpireAt = now.Unix()
	if u.IsActive(now.Unix()) {
		t.Fatal("expected expired user inactive")
	}

	// Extending unexpired user adds from existing expire time; expired adds from now.
	future := now.AddDate(0, 0, 10).Unix()
	got, err := ParseExpireSpec("+30d", future, now, loc)
	if err != nil {
		t.Fatal(err)
	}
	want := now.AddDate(0, 0, 40).Unix()
	if got != want {
		t.Fatalf("expected +30d from future=%d, got %d", want, got)
	}
	gotNever, err := ParseExpireSpec("never", future, now, loc)
	if err != nil || gotNever != 0 {
		t.Fatalf("expected never=0, got %d err=%v", gotNever, err)
	}
}

func TestBillingCycleShortMonthAndModes(t *testing.T) {
	loc := time.UTC
	// Feb 2026 has 28 days; resetDay=31 should roll on Feb 28.
	feb27 := time.Date(2026, 2, 27, 12, 0, 0, 0, loc)
	feb28 := time.Date(2026, 2, 28, 0, 1, 0, 0, loc)
	if got := BillingCycleKey(feb27, 31, loc); got != "2026-01" {
		t.Fatalf("expected 2026-01 before Feb 28 reset, got %s", got)
	}
	if got := BillingCycleKey(feb28, 31, loc); got != "2026-02" {
		t.Fatalf("expected 2026-02 on Feb 28 reset, got %s", got)
	}

	if BilledBytes("in_plus_out", 100, 300) != 400 {
		t.Fatal("in_plus_out mismatch")
	}
	if BilledBytes("out_only", 100, 300) != 300 {
		t.Fatal("out_only mismatch")
	}
	if BilledBytes("max", 100, 300) != 300 || BilledBytes("max(in,out)", 500, 300) != 500 {
		t.Fatal("max mode mismatch")
	}
}

func TestDetectorHeuristicsWhitelistAndCooldown(t *testing.T) {
	cfg := config.Default()
	cfg.Alerts.CooldownMinutes = 15
	cfg.Alerts.SustainedBWMinutes = 2

	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	det := NewDetector(cfg, st, nil)
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	nowHour := now.Unix() / 3600

	var hours [24]core.HourBucket
	for i := 0; i < 23; i++ {
		hk := nowHour - int64(i)
		hours[int(hk%24)] = core.HourBucket{HourKey: hk, Conns: 100}
	}

	snaps := []core.UserWindowSnapshot{
		{
			User:             "alice",
			ActiveConns:      350,
			SourceIPs10m:     []string{"1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4"},
			DomainConns5m:    map[string]int{"googlevideo.com": 500, "promo.example.com": 550},
			DistinctDsts5m:   250,
			TopScanDsts5m:    []string{"203.0.113.1:22", "203.0.113.2:3389"},
			RecentBytesDelta: 150 * 1024 * 1024, // ~20 Mbps over 1 min
			SpeedLimitMbps:   20,                // >= 80% of 20 Mbps
			Hours24:          hours,
		},
		{User: "bob", ActiveConns: 10},
		{User: "carol", ActiveConns: 12},
	}

	alerts1 := det.Evaluate(snaps, now)
	seen := make(map[string]bool)
	for _, a := range alerts1 {
		seen[a.AlertType] = true
		if a.AlertType == "port_scan" && !strings.Contains(a.Summary, "203.0.113.1:22") {
			t.Fatalf("expected port_scan summary to contain top targets, got %q", a.Summary)
		}
	}
	for _, want := range []string{"multi_ip", "high_conns", "port_scan", "same_domain", "auto_24h"} {
		if !seen[want] {
			t.Fatalf("expected alert %s in first evaluation, got %v", want, seen)
		}
	}
	if seen["sustained_bw"] {
		t.Fatal("sustained_bw should not trigger after only 1 minute")
	}

	// Second minute: cooldown deduplicates previous alerts, sustained_bw triggers on minute 2.
	alerts2 := det.Evaluate(snaps, now.Add(time.Minute))
	if len(alerts2) != 1 || alerts2[0].AlertType != "sustained_bw" {
		t.Fatalf("expected only sustained_bw on minute 2, got %+v", alerts2)
	}

	// Whitelisted domain alone must not trigger same_domain.
	alerts3 := det.Evaluate([]core.UserWindowSnapshot{
		{User: "dave", DomainConns5m: map[string]int{"rr1.googlevideo.com": 999}},
	}, now.Add(2*time.Minute))
	if len(alerts3) != 0 {
		t.Fatalf("expected whitelisted domain to produce 0 alerts, got %+v", alerts3)
	}

	// auto_24h: low-volume keepalive hours (<20 conns and <1MB) should not trigger,
	// and real auto_24h alerts should respect 24h cooldown instead of 15m.
	var heartbeat [24]core.HourBucket
	for i := 0; i < 23; i++ {
		hk := nowHour - int64(i)
		heartbeat[int(hk%24)] = core.HourBucket{HourKey: hk, Conns: 5, Bytes: 64 * 1024}
	}
	if got := det.Evaluate([]core.UserWindowSnapshot{{User: "idle", Hours24: heartbeat}}, now); len(got) != 0 {
		t.Fatalf("expected heartbeat-only hours to produce 0 alerts, got %+v", got)
	}
	// alice triggered auto_24h at `now`; 1h later (>15m cooldown) it must still be suppressed.
	if got := det.Evaluate([]core.UserWindowSnapshot{{User: "alice", Hours24: hours}}, now.Add(time.Hour)); len(got) != 0 {
		t.Fatalf("expected auto_24h to stay suppressed within 24h, got %+v", got)
	}
}

func TestSchedulerExpiryRemindersOncePerCycle(t *testing.T) {
	cfg := config.Default()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	expAt := now.Add(2 * 24 * time.Hour).Unix()
	if err := st.CreateUser(&store.User{
		Name:     "alice",
		UUID:     "u1",
		SSKey:    "k1",
		Enabled:  true,
		ExpireAt: expAt,
	}); err != nil {
		t.Fatal(err)
	}

	var got []string
	det := NewDetector(cfg, st, func(a store.Alert) {
		got = append(got, a.AlertType)
	})
	eng := core.NewEngine(core.NewTracker(0))
	host := NewHostGuard(cfg, st)
	sched := NewScheduler(cfg, st, eng, host, det)

	// 2 days before expiry: notifies user_expiring once, not twice.
	sched.RunMinuteTick(now)
	sched.RunMinuteTick(now.Add(time.Hour))
	if len(got) != 1 || got[0] != "user_expiring" {
		t.Fatalf("expected single user_expiring, got %v", got)
	}

	// On expiry: notifies user_expired once, not twice.
	sched.RunMinuteTick(time.Unix(expAt, 0))
	sched.RunMinuteTick(time.Unix(expAt, 0).Add(time.Hour))
	if len(got) != 2 || got[1] != "user_expired" {
		t.Fatalf("expected single user_expired, got %v", got)
	}
}

func TestHostGuardAlertOnlyAt95(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	stopFalse := false
	cfg := config.Default()
	cfg.Billing.MonthlyLimitGB = 100
	cfg.Billing.ResetDay = 1
	cfg.Billing.StopAt95 = &stopFalse

	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	hs, err := st.GetHostState()
	if err != nil {
		t.Fatal(err)
	}
	hs.CycleKey = BillingCycleKey(now, 1, time.UTC)
	hs.CycleRxBytes = 96 * 1024 * 1024 * 1024
	if err := st.SaveHostState(hs); err != nil {
		t.Fatal(err)
	}

	hg := NewHostGuard(cfg, st)
	res1, err := hg.Tick(now)
	if err != nil {
		t.Fatal(err)
	}
	if !res1.Warn95Triggered || res1.Stop95Triggered {
		t.Fatalf("expected alert-only 95%% warning without stop, got %+v", res1)
	}
	hsAfter, _ := st.GetHostState()
	if hsAfter.Stopped95 {
		t.Fatal("expected Stopped95 to remain false when stop_at_95=false")
	}
	// Second tick should not repeat 95% alert.
	res2, err := hg.Tick(now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if res2.Warn95Triggered {
		t.Fatal("expected 95%% alert not to repeat in same cycle")
	}
}
