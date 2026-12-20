package guard

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"

	"proxy-guard/internal/config"
	"proxy-guard/internal/store"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/mem"
	gnet "github.com/shirou/gopsutil/v4/net"
)

type HostMetrics struct {
	CPUPercent   float64 `json:"cpu_percent"`
	MemPercent   float64 `json:"mem_percent"`
	MemUsedMB    uint64  `json:"mem_used_mb"`
	MemTotalMB   uint64  `json:"mem_total_mb"`
	WANInterface string  `json:"wan_interface"`
	CycleKey     string  `json:"cycle_key"`
	CycleBytes   int64   `json:"cycle_bytes"`
	LimitBytes   int64   `json:"limit_bytes"`
	Stopped95    bool    `json:"stopped_95"`
}

// BillingCycleKey returns the YYYY-MM billing cycle key for now given resetDay (1-31).
// For short months (e.g. Feb with resetDay=31), reset happens on the last day of that month.
func BillingCycleKey(now time.Time, resetDay int, loc *time.Location) string {
	if loc == nil {
		loc = time.Local
	}
	t := now.In(loc)
	if resetDay < 1 {
		resetDay = 1
	}
	if resetDay > 31 {
		resetDay = 31
	}
	effDay := clampDay(t.Year(), t.Month(), resetDay)
	if t.Day() >= effDay {
		return fmt.Sprintf("%04d-%02d", t.Year(), int(t.Month()))
	}
	prev := time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, loc).AddDate(0, -1, 0)
	return fmt.Sprintf("%04d-%02d", prev.Year(), int(prev.Month()))
}

func clampDay(year int, month time.Month, day int) int {
	last := time.Date(year, month+1, 0, 0, 0, 0, 0, time.UTC).Day()
	if day > last {
		return last
	}
	return day
}

// BilledBytes computes billable traffic under the VPS provider's billing mode.
func BilledBytes(mode string, rx, tx int64) int64 {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "out_only":
		return tx
	case "max", "max(in,out)":
		if tx > rx {
			return tx
		}
		return rx
	default: // in_plus_out
		return rx + tx
	}
}

// ParseExpireSpec parses "never", "0", "+30d", "30d", or "YYYY-MM-DD".
func ParseExpireSpec(spec string, baseUnix int64, now time.Time, loc *time.Location) (int64, error) {
	if loc == nil {
		loc = time.Local
	}
	s := strings.TrimSpace(strings.ToLower(spec))
	if s == "" || s == "never" || s == "0" {
		return 0, nil
	}
	if strings.HasSuffix(s, "d") {
		raw := strings.TrimPrefix(strings.TrimSuffix(s, "d"), "+")
		days, err := strconv.Atoi(raw)
		if err != nil || days <= 0 {
			return 0, fmt.Errorf("invalid duration: %q", spec)
		}
		base := now.In(loc)
		if baseUnix > now.Unix() {
			base = time.Unix(baseUnix, 0).In(loc)
		}
		return base.AddDate(0, 0, days).Unix(), nil
	}
	t, err := time.ParseInLocation("2006-01-02", s, loc)
	if err != nil {
		return 0, fmt.Errorf("invalid expire date %q (use +30d, 30d, YYYY-MM-DD, or never)", spec)
	}
	return t.Unix(), nil
}

type HostGuard struct {
	mu           sync.RWMutex
	billing      config.BillingConfig
	wanInterface string
	store        *store.Store
	loc          *time.Location
}

func NewHostGuard(cfg *config.Config, st *store.Store) *HostGuard {
	loc, err := time.LoadLocation(cfg.Timezone)
	if err != nil {
		loc = time.Local
	}
	return &HostGuard{
		billing:      cfg.Billing,
		wanInterface: cfg.WANInterface,
		store:        st,
		loc:          loc,
	}
}

func (h *HostGuard) Location() *time.Location {
	return h.loc
}

func (h *HostGuard) Billing() config.BillingConfig {
	h.mu.RLock()
	b := h.billing
	h.mu.RUnlock()
	return b
}

func (h *HostGuard) UpdateBilling(b config.BillingConfig) {
	h.mu.Lock()
	h.billing = b
	h.mu.Unlock()
}

type HostTickResult struct {
	Warn85Triggered bool
	Warn95Triggered bool
	Stop95Triggered bool
	Recovered       bool
	CycleBytes      int64
	LimitBytes      int64
}

func (h *HostGuard) Tick(now time.Time) (HostTickResult, error) {
	var res HostTickResult
	hs, err := h.store.GetHostState()
	if err != nil {
		return res, err
	}

	billing := h.Billing()
	cycleKey := BillingCycleKey(now, billing.ResetDay, h.loc)
	rx, tx, _ := h.readWAN()

	if hs.CycleKey == "" {
		hs.CycleKey = cycleKey
		hs.LastNetRx = rx
		hs.LastNetTx = tx
	} else if hs.CycleKey != cycleKey {
		wasStopped := hs.Stopped95
		hs.CycleKey = cycleKey
		hs.CycleRxBytes = 0
		hs.CycleTxBytes = 0
		hs.LastNetRx = rx
		hs.LastNetTx = tx
		hs.Warn85Sent = false
		hs.Warn95Sent = false
		hs.Stopped95 = false
		if wasStopped {
			res.Recovered = true
		}
	} else {
		if rx >= hs.LastNetRx {
			hs.CycleRxBytes += int64(rx - hs.LastNetRx)
		} else {
			// Reboot or counter reset.
			hs.CycleRxBytes += int64(rx)
		}
		if tx >= hs.LastNetTx {
			hs.CycleTxBytes += int64(tx - hs.LastNetTx)
		} else {
			hs.CycleTxBytes += int64(tx)
		}
		hs.LastNetRx = rx
		hs.LastNetTx = tx
	}

	billed := BilledBytes(billing.Mode, hs.CycleRxBytes, hs.CycleTxBytes)
	limitBytes := int64(math.Round(billing.MonthlyLimitGB * 1024 * 1024 * 1024))
	res.CycleBytes = billed
	res.LimitBytes = limitBytes

	if hs.Stopped95 && (!billing.ShouldStopAt95() || limitBytes == 0 || float64(billed)/float64(limitBytes) < 0.95) {
		hs.Stopped95 = false
		res.Recovered = true
	}

	if limitBytes > 0 {
		ratio := float64(billed) / float64(limitBytes)
		if ratio >= 0.95 {
			if billing.ShouldStopAt95() {
				if !hs.Stopped95 {
					hs.Stopped95 = true
					hs.Warn85Sent = true
					hs.Warn95Sent = true
					res.Stop95Triggered = true
				}
			} else if !hs.Warn95Sent {
				hs.Warn85Sent = true
				hs.Warn95Sent = true
				res.Warn95Triggered = true
			}
		} else if ratio >= 0.85 && !hs.Warn85Sent {
			hs.Warn85Sent = true
			res.Warn85Triggered = true
		}
	}

	hs.UpdatedAt = now
	return res, h.store.SaveHostState(hs)
}

func (h *HostGuard) Metrics() HostMetrics {
	billing := h.Billing()
	m := HostMetrics{
		WANInterface: h.wanInterface,
		LimitBytes:   int64(math.Round(billing.MonthlyLimitGB * 1024 * 1024 * 1024)),
	}
	if pcts, err := cpu.Percent(0, false); err == nil && len(pcts) > 0 {
		m.CPUPercent = math.Round(pcts[0]*10) / 10
	}
	if vm, err := mem.VirtualMemory(); err == nil && vm != nil {
		m.MemPercent = math.Round(vm.UsedPercent*10) / 10
		m.MemUsedMB = vm.Used / (1024 * 1024)
		m.MemTotalMB = vm.Total / (1024 * 1024)
	}
	if _, _, iface := h.readWAN(); iface != "" {
		m.WANInterface = iface
	}
	if hs, err := h.store.GetHostState(); err == nil {
		m.CycleKey = hs.CycleKey
		m.CycleBytes = BilledBytes(billing.Mode, hs.CycleRxBytes, hs.CycleTxBytes)
		m.Stopped95 = hs.Stopped95
	}
	return m
}

func (h *HostGuard) readWAN() (rx, tx uint64, iface string) {
	counters, err := gnet.IOCounters(true)
	if err != nil || len(counters) == 0 {
		return 0, 0, h.wanInterface
	}
	if h.wanInterface != "" {
		for _, c := range counters {
			if c.Name == h.wanInterface {
				return c.BytesRecv, c.BytesSent, c.Name
			}
		}
	}
	// Auto-select the busiest non-loopback interface.
	var best gnet.IOCountersStat
	for _, c := range counters {
		name := strings.ToLower(c.Name)
		if name == "lo" || strings.HasPrefix(name, "docker") || strings.HasPrefix(name, "veth") || strings.HasPrefix(name, "br-") {
			continue
		}
		if c.BytesRecv+c.BytesSent >= best.BytesRecv+best.BytesSent {
			best = c
		}
	}
	return best.BytesRecv, best.BytesSent, best.Name
}
