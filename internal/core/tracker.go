package core

import (
	"context"
	"io"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"proxy-guard/internal/store"

	"github.com/sagernet/sing-box/adapter"
	singatomic "github.com/sagernet/sing/common/atomic"
	"github.com/sagernet/sing/common/bufio"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing-tun"
	"golang.org/x/time/rate"
)

type BlockedEvent struct {
	User     string
	RuleTag  string
	Domain   string
	DstPort  uint16
	SourceIP string
	Time     time.Time
}

type HourBucket struct {
	HourKey int64
	Conns   int64
	Bytes   int64
}

func (b HourBucket) Active() bool {
	return b.Conns >= 20 || b.Bytes >= 1<<20
}

type UserWindowSnapshot struct {
	User             string
	ActiveConns      int
	Conns5m          int
	SourceIPs10m     []string
	DomainConns5m    map[string]int
	DistinctDsts5m   int
	TopScanDsts5m    []string
	RecentBytesDelta int64
	SpeedLimitMbps   int
	Hours24          [24]HourBucket
}

type userRuntime struct {
	active    bool
	speedMbps int
	limiter   *rate.Limiter
	readBytes singatomic.Int64
	writBytes singatomic.Int64
	conns     map[io.Closer]context.CancelFunc
	hours     [24]HourBucket
}

type connSample struct {
	ts       int64
	domain   string
	dst      string
	sourceIP string
}

type auditKey struct {
	user        string
	domain      string
	sourceIP    string
	blockedRule string
}

type auditAgg struct {
	conns int64
	bytes singatomic.Int64
}

// Tracker implements sing-box adapter.ConnectionTracker.
// Byte counting is delegated to sing/common/bufio.NewInt64CounterConn / NewInt64CounterPacketConn.
type Tracker struct {
	mu               sync.Mutex
	users            map[string]*userRuntime
	samples          map[string][]connSample
	audit            map[auditKey]*auditAgg
	defaultSpeedMbps int
	maxSourceIPs10m  int
	enforceMaxIPs    bool
	onBlocked        func(BlockedEvent)
	nowFunc          func() time.Time
}

func NewTracker(defaultSpeedMbps int) *Tracker {
	return &Tracker{
		users:            make(map[string]*userRuntime),
		samples:          make(map[string][]connSample),
		audit:            make(map[auditKey]*auditAgg),
		defaultSpeedMbps: defaultSpeedMbps,
		nowFunc:          time.Now,
	}
}

func (t *Tracker) SetOnBlocked(fn func(BlockedEvent)) {
	t.mu.Lock()
	t.onBlocked = fn
	t.mu.Unlock()
}

func (t *Tracker) SetIPLimit(maxIPs int, enforce bool) {
	t.mu.Lock()
	t.maxSourceIPs10m = maxIPs
	t.enforceMaxIPs = enforce
	t.mu.Unlock()
}

func (t *Tracker) DefaultSpeedMbps() int {
	t.mu.Lock()
	v := t.defaultSpeedMbps
	t.mu.Unlock()
	return v
}

// PendingTraffic returns un-flushed in-memory bytes for a user without draining counters.
func (t *Tracker) PendingTraffic(name string) int64 {
	t.mu.Lock()
	ur, ok := t.users[name]
	t.mu.Unlock()
	if !ok {
		return 0
	}
	return ur.readBytes.Load() + ur.writBytes.Load()
}

func (t *Tracker) now() time.Time {
	if t.nowFunc != nil {
		return t.nowFunc()
	}
	return time.Now()
}

func newLimiter(mbps int) *rate.Limiter {
	if mbps <= 0 {
		return nil
	}
	bytesPerSec := float64(mbps) * 1000 * 1000 / 8
	burst := int(bytesPerSec)
	if burst < 64*1024 {
		burst = 64 * 1024
	}
	return rate.NewLimiter(rate.Limit(bytesPerSec), burst)
}

func (t *Tracker) getOrCreateLocked(name string) *userRuntime {
	ur, ok := t.users[name]
	if !ok {
		ur = &userRuntime{
			active: true,
			conns:  make(map[io.Closer]context.CancelFunc),
		}
		t.users[name] = ur
	}
	return ur
}

func (t *Tracker) SyncUsers(users []store.User, defaultSpeedMbps int, nowUnix int64) {
	t.mu.Lock()
	t.defaultSpeedMbps = defaultSpeedMbps
	seen := make(map[string]bool, len(users))
	var toClose []io.Closer
	var toCancel []context.CancelFunc

	for _, u := range users {
		seen[u.Name] = true
		ur := t.getOrCreateLocked(u.Name)
		active := u.IsActive(nowUnix)
		effMbps := u.SpeedLimitMbps
		if effMbps <= 0 {
			effMbps = defaultSpeedMbps
		}
		if ur.speedMbps != effMbps {
			ur.speedMbps = effMbps
			ur.limiter = newLimiter(effMbps)
		}
		ur.active = active
		if !active && len(ur.conns) > 0 {
			for c, cancel := range ur.conns {
				toClose = append(toClose, c)
				toCancel = append(toCancel, cancel)
			}
			ur.conns = make(map[io.Closer]context.CancelFunc)
		}
	}

	for name, ur := range t.users {
		if !seen[name] {
			ur.active = false
			for c, cancel := range ur.conns {
				toClose = append(toClose, c)
				toCancel = append(toCancel, cancel)
			}
			delete(t.users, name)
		}
	}
	t.mu.Unlock()

	for _, cancel := range toCancel {
		cancel()
	}
	for _, c := range toClose {
		_ = c.Close()
	}
}

func (t *Tracker) SetUserSpeed(name string, mbps int) {
	t.mu.Lock()
	ur := t.getOrCreateLocked(name)
	eff := mbps
	if eff <= 0 {
		eff = t.defaultSpeedMbps
	}
	ur.speedMbps = eff
	ur.limiter = newLimiter(eff)
	t.mu.Unlock()
}

func (t *Tracker) SetUserActive(name string, active bool) {
	t.mu.Lock()
	ur := t.getOrCreateLocked(name)
	ur.active = active
	var toClose []io.Closer
	var toCancel []context.CancelFunc
	if !active {
		for c, cancel := range ur.conns {
			toClose = append(toClose, c)
			toCancel = append(toCancel, cancel)
		}
		ur.conns = make(map[io.Closer]context.CancelFunc)
	}
	t.mu.Unlock()

	for _, cancel := range toCancel {
		cancel()
	}
	for _, c := range toClose {
		_ = c.Close()
	}
}

func (t *Tracker) KickAll() {
	t.mu.Lock()
	var toClose []io.Closer
	var toCancel []context.CancelFunc
	for _, ur := range t.users {
		for c, cancel := range ur.conns {
			toClose = append(toClose, c)
			toCancel = append(toCancel, cancel)
		}
		ur.conns = make(map[io.Closer]context.CancelFunc)
	}
	t.mu.Unlock()

	for _, cancel := range toCancel {
		cancel()
	}
	for _, c := range toClose {
		_ = c.Close()
	}
}

func (t *Tracker) RoutedConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, _ adapter.Rule, matchOutbound adapter.Outbound) net.Conn {
	user := metadata.User
	if user == "" {
		return conn
	}
	blockedTag := blockedOutboundTag(matchOutbound)
	ur, domBytes, allowed := t.admitAndRecord(user, metadata, blockedTag)
	if !allowed || blockedTag != "" {
		_ = conn.Close()
		return conn
	}

	connCtx, cancel := context.WithCancel(context.Background())
	limitFn := t.rateCountFunc(connCtx, user)
	counted := bufio.NewCounterConn(
		conn,
		[]N.CountFunc{
			func(n int64) { ur.readBytes.Add(n); domBytes.Add(n) },
			limitFn,
		},
		[]N.CountFunc{
			func(n int64) { ur.writBytes.Add(n); domBytes.Add(n) },
			limitFn,
		},
	)
	tc := &trackedConn{
		ExtendedConn: counted,
		tracker:      t,
		user:         user,
		cancel:       cancel,
	}
	t.registerConn(user, tc, cancel)
	return tc
}

func (t *Tracker) RoutedPacketConnection(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, _ adapter.Rule, matchOutbound adapter.Outbound) N.PacketConn {
	user := metadata.User
	if user == "" {
		return conn
	}
	blockedTag := blockedOutboundTag(matchOutbound)
	ur, domBytes, allowed := t.admitAndRecord(user, metadata, blockedTag)
	if !allowed || blockedTag != "" {
		_ = conn.Close()
		return conn
	}

	connCtx, cancel := context.WithCancel(context.Background())
	limitFn := t.rateCountFunc(connCtx, user)
	counted := bufio.NewCounterPacketConn(
		conn,
		[]N.CountFunc{
			func(n int64) { ur.readBytes.Add(n); domBytes.Add(n) },
			limitFn,
		},
		[]N.CountFunc{
			func(n int64) { ur.writBytes.Add(n); domBytes.Add(n) },
			limitFn,
		},
	)
	tpc := &trackedPacketConn{
		PacketConn: counted,
		tracker:    t,
		user:       user,
		cancel:     cancel,
	}
	t.registerConn(user, tpc, cancel)
	return tpc
}

func (t *Tracker) RoutedFlow(_ context.Context, _ adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) tun.FlowTracker {
	return nil
}

func blockedOutboundTag(out adapter.Outbound) string {
	if out == nil {
		return ""
	}
	tag := out.Tag()
	if strings.HasPrefix(tag, "block-") {
		return tag
	}
	return ""
}

func (t *Tracker) admitAndRecord(user string, metadata adapter.InboundContext, blockedTag string) (*userRuntime, *singatomic.Int64, bool) {
	now := t.now()
	nowUnix := now.Unix()
	srcIP := ""
	if metadata.Source.IsValid() {
		srcIP = metadata.Source.AddrString()
	}
	domain := metadata.Domain
	if domain == "" && metadata.Destination.IsValid() {
		domain = metadata.Destination.AddrString()
	}
	dstStr := ""
	if metadata.Destination.IsValid() {
		port := metadata.Destination.Port
		if (port != 80 && port != 443) || (metadata.Destination.IsIP() && metadata.Domain == "") {
			dstStr = metadata.Destination.String()
		}
	}

	t.mu.Lock()
	ur := t.getOrCreateLocked(user)
	allowed := ur.active

	// Prune old samples (>10m) and optionally enforce max unique source IPs.
	cutoff10m := nowUnix - 600
	list := t.samples[user]
	keep := list[:0]
	ipSet := make(map[string]struct{})
	for _, s := range list {
		if s.ts >= cutoff10m {
			keep = append(keep, s)
			if s.sourceIP != "" {
				ipSet[s.sourceIP] = struct{}{}
			}
		}
	}
	if allowed && t.enforceMaxIPs && t.maxSourceIPs10m > 0 && srcIP != "" {
		if _, exists := ipSet[srcIP]; !exists && len(ipSet) >= t.maxSourceIPs10m {
			allowed = false
		}
	}
	if allowed {
		keep = append(keep, connSample{
			ts:       nowUnix,
			domain:   strings.ToLower(domain),
			dst:      dstStr,
			sourceIP: srcIP,
		})
	}
	if len(keep) > 4000 {
		keep = keep[len(keep)-4000:]
	}
	t.samples[user] = keep

	// Record hourly activity slot.
	hourKey := nowUnix / 3600
	slot := int(hourKey % 24)
	if ur.hours[slot].HourKey != hourKey {
		ur.hours[slot] = HourBucket{HourKey: hourKey}
	}
	ur.hours[slot].Conns++

	// Aggregate audit minute key (no dst_port dimension to prevent port-scan bloat).
	ak := auditKey{
		user:        user,
		domain:      strings.ToLower(domain),
		sourceIP:    srcIP,
		blockedRule: blockedTag,
	}
	agg, ok := t.audit[ak]
	if !ok {
		agg = &auditAgg{}
		t.audit[ak] = agg
	}
	agg.conns++
	cb := t.onBlocked
	t.mu.Unlock()

	if blockedTag != "" && cb != nil {
		cb(BlockedEvent{
			User:     user,
			RuleTag:  blockedTag,
			Domain:   domain,
			DstPort:  metadata.Destination.Port,
			SourceIP: srcIP,
			Time:     now,
		})
	}
	return ur, &agg.bytes, allowed
}

func (t *Tracker) registerConn(user string, c io.Closer, cancel context.CancelFunc) {
	t.mu.Lock()
	ur, ok := t.users[user]
	if !ok || !ur.active {
		t.mu.Unlock()
		cancel()
		_ = c.Close()
		return
	}
	ur.conns[c] = cancel
	t.mu.Unlock()
}

func (t *Tracker) unregisterConn(user string, c io.Closer) {
	t.mu.Lock()
	if ur, ok := t.users[user]; ok {
		delete(ur.conns, c)
	}
	t.mu.Unlock()
}

func (t *Tracker) limiterFor(user string) *rate.Limiter {
	t.mu.Lock()
	defer t.mu.Unlock()
	if ur, ok := t.users[user]; ok {
		return ur.limiter
	}
	return nil
}

// FlushTraffic atomically drains per-user byte counters since the last flush.
func (t *Tracker) FlushTraffic() map[string]int64 {
	nowUnix := t.now().Unix()
	hourKey := nowUnix / 3600
	slot := int(hourKey % 24)

	t.mu.Lock()
	defer t.mu.Unlock()
	deltas := make(map[string]int64, len(t.users))
	for name, ur := range t.users {
		total := ur.readBytes.Swap(0) + ur.writBytes.Swap(0)
		if total > 0 {
			deltas[name] = total
			if ur.hours[slot].HourKey != hourKey {
				ur.hours[slot] = HourBucket{HourKey: hourKey}
			}
			ur.hours[slot].Bytes += total
		}
	}
	return deltas
}

// FlushAudit drains pending minute audit aggregates, capped at Top 50 domains per user per minute.
func (t *Tracker) FlushAudit(minuteTS int64) []store.AuditMinute {
	t.mu.Lock()
	raw := t.audit
	t.audit = make(map[auditKey]*auditAgg)
	t.mu.Unlock()

	if len(raw) == 0 {
		return nil
	}
	byUser := make(map[string][]store.AuditMinute)
	for k, v := range raw {
		byUser[k.user] = append(byUser[k.user], store.AuditMinute{
			MinuteTS:    minuteTS,
			User:        k.user,
			Domain:      k.domain,
			SourceIP:    k.sourceIP,
			Conns:       v.conns,
			Bytes:       v.bytes.Swap(0),
			BlockedRule: k.blockedRule,
		})
	}
	var out []store.AuditMinute
	for _, rows := range byUser {
		sort.Slice(rows, func(i, j int) bool {
			if rows[i].BlockedRule != rows[j].BlockedRule {
				return rows[i].BlockedRule != ""
			}
			return rows[i].Conns > rows[j].Conns
		})
		if len(rows) > 50 {
			rows = rows[:50]
		}
		out = append(out, rows...)
	}
	return out
}

// SnapshotWindows returns live connection/IP/domain/24h metrics for all tracked users.
func (t *Tracker) SnapshotWindows(lastDeltas map[string]int64) []UserWindowSnapshot {
	nowUnix := t.now().Unix()
	cutoff5m := nowUnix - 300
	cutoff10m := nowUnix - 600

	t.mu.Lock()
	defer t.mu.Unlock()

	out := make([]UserWindowSnapshot, 0, len(t.users))
	for name, ur := range t.users {
		snap := UserWindowSnapshot{
			User:             name,
			ActiveConns:      len(ur.conns),
			DomainConns5m:    make(map[string]int),
			RecentBytesDelta: lastDeltas[name],
			SpeedLimitMbps:   ur.speedMbps,
			Hours24:          ur.hours,
		}
		ipSet := make(map[string]struct{})
		dstCounts := make(map[string]int)
		for _, s := range t.samples[name] {
			if s.ts >= cutoff10m && s.sourceIP != "" {
				ipSet[s.sourceIP] = struct{}{}
			}
			if s.ts >= cutoff5m {
				snap.Conns5m++
				if s.domain != "" {
					snap.DomainConns5m[s.domain]++
				}
				if s.dst != "" {
					dstCounts[s.dst]++
				}
			}
		}
		for ip := range ipSet {
			snap.SourceIPs10m = append(snap.SourceIPs10m, ip)
		}
		sort.Strings(snap.SourceIPs10m)
		snap.DistinctDsts5m = len(dstCounts)
		if len(dstCounts) > 0 {
			type dstHit struct {
				dst   string
				count int
			}
			hits := make([]dstHit, 0, len(dstCounts))
			for d, c := range dstCounts {
				hits = append(hits, dstHit{dst: d, count: c})
			}
			sort.Slice(hits, func(i, j int) bool { return hits[i].count > hits[j].count })
			limit := 3
			if len(hits) < limit {
				limit = len(hits)
			}
			snap.TopScanDsts5m = make([]string, limit)
			for i := 0; i < limit; i++ {
				snap.TopScanDsts5m[i] = hits[i].dst
			}
		}
		out = append(out, snap)
	}
	return out
}

func (t *Tracker) rateCountFunc(ctx context.Context, user string) N.CountFunc {
	return func(n int64) {
		_ = waitBytes(ctx, t.limiterFor(user), n)
	}
}

func waitBytes(ctx context.Context, lim *rate.Limiter, n int64) error {
	if lim == nil || n <= 0 {
		return nil
	}
	burst := int64(lim.Burst())
	if burst <= 0 {
		burst = 64 * 1024
	}
	for n > 0 {
		chunk := n
		if chunk > burst {
			chunk = burst
		}
		if err := lim.WaitN(ctx, int(chunk)); err != nil {
			return err
		}
		n -= chunk
	}
	return nil
}

// trackedConn mirrors sing-box/common/trafficcontrol.connTracker: it delegates all I/O,
// counting, headroom/MTU probing, splice, and rate-limit hooks to sing's bufio.CounterConn.
type trackedConn struct {
	N.ExtendedConn
	tracker   *Tracker
	user      string
	cancel    context.CancelFunc
	closeOnce sync.Once
}

func (c *trackedConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.cancel()
		c.tracker.unregisterConn(c.user, c)
		err = c.ExtendedConn.Close()
	})
	return err
}

func (c *trackedConn) Upstream() any           { return c.ExtendedConn }
func (c *trackedConn) ReaderReplaceable() bool { return true }
func (c *trackedConn) WriterReplaceable() bool { return true }

// trackedPacketConn mirrors sing-box/common/trafficcontrol.packetConnTracker so that
// sing's bufio.CopyPacket unwraps to bufio.CounterPacketConn and preserves XUDP headroom/MTU
// and pooled buffer ownership.
type trackedPacketConn struct {
	N.PacketConn
	tracker   *Tracker
	user      string
	cancel    context.CancelFunc
	closeOnce sync.Once
}

func (c *trackedPacketConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.cancel()
		c.tracker.unregisterConn(c.user, c)
		err = c.PacketConn.Close()
	})
	return err
}

func (c *trackedPacketConn) Upstream() any           { return c.PacketConn }
func (c *trackedPacketConn) ReaderReplaceable() bool { return true }
func (c *trackedPacketConn) WriterReplaceable() bool { return true }
