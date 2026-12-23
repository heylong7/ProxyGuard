package core

import (
	"context"
	"crypto/rand"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"proxy-guard/internal/config"
	"proxy-guard/internal/store"

	"github.com/google/uuid"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func TestTrackerRateLimitAndByteCounting(t *testing.T) {
	tr := NewTracker(0)
	// 8 Mbps = 1,000,000 bytes/sec (burst = 1,000,000 bytes).
	// Sending 2.2 MB across 2 concurrent connections must take > ~1.0s.
	tr.SyncUsers([]store.User{
		{Name: "alice", Enabled: true, SpeedLimitMbps: 8},
	}, 0, time.Now().Unix())

	const totalPerConn = 1100 * 1024 // 1.1 MiB each -> 2.2 MiB total
	payload := make([]byte, 32*1024)
	_, _ = rand.Read(payload)

	meta := adapter.InboundContext{
		User:        "alice",
		Source:      M.SocksaddrFrom(netip.MustParseAddr("198.51.100.10"), 12345),
		Domain:      "example.com",
		Destination: M.ParseSocksaddrHostPort("example.com", 443),
	}

	start := time.Now()
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c1, c2 := net.Pipe()
			defer c1.Close()
			defer c2.Close()

			wrapped := tr.RoutedConnection(context.Background(), c1, meta, nil, nil)
			defer wrapped.Close()

			doneRead := make(chan struct{})
			go func() {
				_, _ = io.Copy(io.Discard, c2)
				close(doneRead)
			}()

			rem := totalPerConn
			for rem > 0 {
				chunk := len(payload)
				if chunk > rem {
					chunk = rem
				}
				if _, err := wrapped.Write(payload[:chunk]); err != nil {
					t.Errorf("write failed: %v", err)
					return
				}
				rem -= chunk
			}
			_ = wrapped.Close()
			<-doneRead
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)

	if elapsed < 800*time.Millisecond {
		t.Fatalf("expected shared 8 Mbps limiter to throttle 2.2 MiB to >=800ms, took %v", elapsed)
	}

	deltas := tr.FlushTraffic()
	wantBytes := int64(2 * totalPerConn)
	if deltas["alice"] != wantBytes {
		t.Fatalf("expected %d counted bytes via CounterConn, got %d", wantBytes, deltas["alice"])
	}
	auditRows := tr.FlushAudit(time.Now().Truncate(time.Minute).Unix())
	if len(auditRows) != 1 || auditRows[0].Domain != "example.com" || auditRows[0].Bytes != wantBytes {
		t.Fatalf("expected audit row with %d bytes for example.com, got %+v", wantBytes, auditRows)
	}
}

func TestTrackerInstantKickOnDisable(t *testing.T) {
	tr := NewTracker(0)
	tr.SyncUsers([]store.User{
		{Name: "bob", Enabled: true, SpeedLimitMbps: 1},
	}, 0, time.Now().Unix())

	c1, c2 := net.Pipe()
	defer c2.Close()

	meta := adapter.InboundContext{
		User:        "bob",
		Source:      M.SocksaddrFrom(netip.MustParseAddr("198.51.100.20"), 22222),
		Domain:      "test.example",
		Destination: M.ParseSocksaddrHostPort("test.example", 443),
	}
	wrapped := tr.RoutedConnection(context.Background(), c1, meta, nil, nil)

	errCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 128)
		_, err := wrapped.Read(buf)
		errCh <- err
	}()

	time.Sleep(30 * time.Millisecond)
	tr.SyncUsers([]store.User{
		{Name: "bob", Enabled: false},
	}, 0, time.Now().Unix())

	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("expected blocked read to return error after kick")
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for active connection to close on disable")
	}
}

func TestEmbeddedSingBoxStartAndReload(t *testing.T) {
	priv, pub, sid, err := config.GenerateRealityKeys()
	if err != nil {
		t.Fatal(err)
	}
	ssMaster, err := config.GenerateSS2022Key("2022-blake3-aes-128-gcm")
	if err != nil {
		t.Fatal(err)
	}
	ssUser, err := config.GenerateSS2022Key("2022-blake3-aes-128-gcm")
	if err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	cfg.PublicHost = "127.0.0.1"
	cfg.Protocols.VLESS.Enabled = true
	cfg.Protocols.VLESS.ListenPort = freePort(t)
	cfg.Protocols.VLESS.RealityPrivateKey = priv
	cfg.Protocols.VLESS.RealityPublicKey = pub
	cfg.Protocols.VLESS.RealityShortID = sid
	cfg.Protocols.Shadowsocks.Enabled = true
	cfg.Protocols.Shadowsocks.ListenPort = freePort(t)
	cfg.Protocols.Shadowsocks.Password = ssMaster
	cfg.BlockedDomains = []string{"ping0.cc", "ipqualityscore.com"}

	users := []store.User{
		{Name: "alice", UUID: uuid.NewString(), SSKey: ssUser, Enabled: true, SpeedLimitMbps: 20},
	}

	eng := NewEngine(NewTracker(0))
	if err := eng.Start(cfg, users, false); err != nil {
		t.Fatalf("embedded sing-box Start failed: %v", err)
	}
	defer eng.Stop()

	if !eng.Running() {
		t.Fatal("expected engine to report running")
	}

	// Verify hot reload & share link generation.
	if err := eng.Reload(cfg, users, false); err != nil {
		t.Fatalf("embedded sing-box Reload failed: %v", err)
	}

	// Reload with broken protocol config must fail without killing the running engine.
	badCfg := *cfg
	badCfg.Protocols.Trojan.Enabled = true
	badCfg.Protocols.Trojan.ListenPort = freePort(t)
	badCfg.Protocols.Trojan.CertPath = "/nonexistent/cert.pem"
	badCfg.Protocols.Trojan.KeyPath = "/nonexistent/key.pem"
	if err := eng.Reload(&badCfg, users, false); err == nil {
		t.Fatal("expected Reload with nonexistent Trojan cert to fail")
	}
	if !eng.Running() {
		t.Fatal("expected previous engine instance to stay running after failed Reload")
	}

	links := BuildShareLinks(cfg, users[0])
	if len(links) != 2 {
		t.Fatalf("expected 2 share links (vless + shadowsocks), got %d", len(links))
	}
}

func TestImportLegacy233AndV01(t *testing.T) {
	dir := t.TempDir()
	confDir := filepath.Join(dir, "conf")
	if err := os.MkdirAll(confDir, 0o755); err != nil {
		t.Fatal(err)
	}
	priv, _, sid, _ := config.GenerateRealityKeys()
	vlessJSON := `{
		"inbounds": [
			{
				"type": "vless",
				"listen_port": 443,
				"users": [{"name": "alice", "uuid": "11111111-1111-1111-1111-111111111111"}],
				"tls": {
					"enabled": true,
					"reality": {
						"enabled": true,
						"handshake": {"server": "www.apple.com", "server_port": 443},
						"private_key": "` + priv + `",
						"short_id": ["` + sid + `"]
					}
				}
			},
			{
				"type": "vmess",
				"listen_port": 10000
			}
		]
	}`
	if err := os.WriteFile(filepath.Join(confDir, "vless.json"), []byte(vlessJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	v01Cfg := `
timezone: Asia/Shanghai
billing:
  mode: out_only
  reset_day: 15
quotas:
  - scope: total
    target: "*"
    monthly_bytes: 107374182400
  - scope: user
    target: alice
    monthly_bytes: 21474836480
users:
  - name: alice
    expire_at: "2028-01-01"
`
	v01Path := filepath.Join(dir, "old.yaml")
	if err := os.WriteFile(v01Path, []byte(v01Cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	cfg := config.Default()
	rep, err := ImportLegacy(cfg, st, confDir, v01Path)
	if err != nil {
		t.Fatalf("ImportLegacy failed: %v", err)
	}
	if !cfg.Protocols.VLESS.Enabled || cfg.Protocols.VLESS.RealityPublicKey == "" {
		t.Fatalf("expected VLESS Reality imported with derived public key, got %+v", cfg.Protocols.VLESS)
	}
	if len(rep.SkippedProtocols) != 1 || rep.SkippedProtocols[0] != "vmess" {
		t.Fatalf("expected vmess in SkippedProtocols, got %+v", rep.SkippedProtocols)
	}
	if cfg.Billing.Mode != "out_only" || cfg.Billing.ResetDay != 15 {
		t.Fatalf("expected v0.1 billing imported, got %+v", cfg.Billing)
	}
	u, err := st.GetUser("alice")
	if err != nil {
		t.Fatalf("expected alice imported: %v", err)
	}
	if u.UUID != "11111111-1111-1111-1111-111111111111" || u.TrafficLimitBytes != 21474836480 || u.ExpireAt == 0 {
		t.Fatalf("unexpected imported user: %+v", u)
	}
}

func freePort(t *testing.T) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return uint16(ln.Addr().(*net.TCPAddr).Port)
}

type mockHeadroomConn struct {
	net.Conn
	front, rear int
}

func (c *mockHeadroomConn) FrontHeadroom() int { return c.front }
func (c *mockHeadroomConn) RearHeadroom() int  { return c.rear }

type mockXUDPPacketConn struct {
	front, rear, readerMTU, writerMTU int
	mu                                sync.Mutex
	closed                            bool
	closeCh                           chan struct{}
	packets                           int
	totalBytes                        int
	srcPackets                        [][]byte
	srcIdx                            int
}

func newMockXUDPPacketConn(front, rear, rMTU, wMTU int) *mockXUDPPacketConn {
	return &mockXUDPPacketConn{
		front:     front,
		rear:      rear,
		readerMTU: rMTU,
		writerMTU: wMTU,
		closeCh:   make(chan struct{}),
	}
}

func (m *mockXUDPPacketConn) FrontHeadroom() int { return m.front }
func (m *mockXUDPPacketConn) RearHeadroom() int  { return m.rear }
func (m *mockXUDPPacketConn) ReaderMTU() int     { return m.readerMTU }
func (m *mockXUDPPacketConn) WriterMTU() int     { return m.writerMTU }

func (m *mockXUDPPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return M.Socksaddr{}, net.ErrClosed
	}
	if m.srcIdx >= len(m.srcPackets) {
		m.mu.Unlock()
		return M.Socksaddr{}, io.EOF
	}
	p := m.srcPackets[m.srcIdx]
	m.srcIdx++
	m.mu.Unlock()
	_, err := buffer.Write(p)
	return M.ParseSocksaddrHostPort("1.1.1.1", 53), err
}

func (m *mockXUDPPacketConn) WritePacket(buffer *buf.Buffer, _ M.Socksaddr) error {
	defer buffer.Release()
	m.mu.Lock()
	closed := m.closed
	m.mu.Unlock()
	if closed {
		return net.ErrClosed
	}
	n := buffer.Len()
	// Reproduces sing-vmess.(*serverMuxPacketConn).WritePacket calling ExtendHeader(27).
	if m.front > 0 {
		_ = buffer.ExtendHeader(m.front)
	}
	m.mu.Lock()
	m.packets++
	m.totalBytes += n
	m.mu.Unlock()
	return nil
}

func (m *mockXUDPPacketConn) Close() error {
	m.mu.Lock()
	if !m.closed {
		m.closed = true
		close(m.closeCh)
	}
	m.mu.Unlock()
	return nil
}

func (m *mockXUDPPacketConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (m *mockXUDPPacketConn) SetDeadline(time.Time) error      { return nil }
func (m *mockXUDPPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (m *mockXUDPPacketConn) SetWriteDeadline(time.Time) error { return nil }

func TestTrackerUpstreamHeadroomAndXUDPCopyPacket(t *testing.T) {
	tr := NewTracker(0)
	tr.SyncUsers([]store.User{
		{Name: "alice", Enabled: true, SpeedLimitMbps: 2}, // 250,000 B/s, burst 250,000 B
	}, 0, time.Now().Unix())

	meta := adapter.InboundContext{
		User:        "alice",
		Source:      M.SocksaddrFrom(netip.MustParseAddr("198.51.100.30"), 33333),
		Domain:      "dns.google",
		Destination: M.ParseSocksaddrHostPort("dns.google", 53),
	}

	// 1. TCP Conn headroom penetration
	c1, c2 := net.Pipe()
	defer c2.Close()
	wrappedTCP := tr.RoutedConnection(context.Background(), &mockHeadroomConn{Conn: c1, front: 27, rear: 16}, meta, nil, nil)
	defer wrappedTCP.Close()
	if got := N.CalculateFrontHeadroom(wrappedTCP); got != 27 {
		t.Fatalf("expected TCP front headroom 27, got %d", got)
	}
	if got := N.CalculateRearHeadroom(wrappedTCP); got != 16 {
		t.Fatalf("expected TCP rear headroom 16, got %d", got)
	}

	// 2. PacketConn headroom/MTU penetration + bufio.CopyPacket XUDP ExtendHeader(27) + rate limit
	dst := newMockXUDPPacketConn(27, 12, 1400, 1200)
	wrappedUDP := tr.RoutedPacketConnection(context.Background(), dst, meta, nil, nil)
	defer wrappedUDP.Close()

	if got := N.CalculateFrontHeadroom(wrappedUDP); got != 27 {
		t.Fatalf("expected UDP front headroom 27, got %d", got)
	}
	if got := N.CalculateRearHeadroom(wrappedUDP); got != 12 {
		t.Fatalf("expected UDP rear headroom 12, got %d", got)
	}
	if got := N.CalculateMTU(wrappedUDP, wrappedUDP); got != 1400 {
		t.Fatalf("expected UDP MTU 1400, got %d", got)
	}

	// Send 400 KiB across 400 x 1 KiB packets at 2 Mbps (250 KB/s, burst 250 KB) -> must throttle and not panic.
	src := newMockXUDPPacketConn(0, 0, 1400, 1400)
	pkt := make([]byte, 1024)
	for range 400 {
		src.srcPackets = append(src.srcPackets, pkt)
	}
	start := time.Now()
	copied, err := bufio.CopyPacket(wrappedUDP, src)
	elapsed := time.Since(start)
	if err != nil && err != io.EOF {
		t.Fatalf("CopyPacket failed: %v", err)
	}
	if copied != 400*1024 || dst.packets != 400 || dst.totalBytes != 400*1024 {
		t.Fatalf("unexpected copied=%d dst.packets=%d dst.totalBytes=%d", copied, dst.packets, dst.totalBytes)
	}
	if elapsed < 350*time.Millisecond {
		t.Fatalf("expected 2 Mbps limiter to throttle 400 KiB to >=350ms, took %v", elapsed)
	}
	deltas := tr.FlushTraffic()
	if deltas["alice"] != 400*1024 {
		t.Fatalf("expected 409600 counted bytes, got %d", deltas["alice"])
	}
}

func TestTrackerPacketKickWhileThrottledAndEnforceMaxIPs(t *testing.T) {
	tr := NewTracker(0)
	tr.SetIPLimit(1, true)
	tr.SyncUsers([]store.User{
		{Name: "bob", Enabled: true, SpeedLimitMbps: 1},
	}, 0, time.Now().Unix())

	meta1 := adapter.InboundContext{
		User:        "bob",
		Source:      M.SocksaddrFrom(netip.MustParseAddr("198.51.100.1"), 1111),
		Destination: M.ParseSocksaddrHostPort("1.1.1.1", 53),
	}
	dst := newMockXUDPPacketConn(27, 0, 1400, 1400)
	wrapped := tr.RoutedPacketConnection(context.Background(), dst, meta1, nil, nil)

	// Second IP must be rejected repeatedly (must not pollute sample window).
	meta2 := meta1
	meta2.Source = M.SocksaddrFrom(netip.MustParseAddr("198.51.100.2"), 2222)
	for i := range 2 {
		c1, c2 := net.Pipe()
		_ = tr.RoutedConnection(context.Background(), c1, meta2, nil, nil)
		_ = c2.Close()
		if _, err := c1.Write([]byte("x")); err == nil {
			t.Fatalf("attempt %d: expected second IP to be closed by enforceMaxIPs", i+1)
		}
	}

	// Send packets until throttled, then disable user and ensure CopyPacket unblocks promptly.
	src := newMockXUDPPacketConn(0, 0, 1400, 1400)
	pkt := make([]byte, 8*1024)
	for range 200 {
		src.srcPackets = append(src.srcPackets, pkt)
	}
	done := make(chan error, 1)
	go func() {
		_, err := bufio.CopyPacket(wrapped, src)
		done <- err
	}()

	time.Sleep(80 * time.Millisecond)
	tr.SyncUsers([]store.User{{Name: "bob", Enabled: false}}, 0, time.Now().Unix())

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for throttled packet copy to exit on disable")
	}
	_ = wrapped.Close()
}

func TestTrackerPortScanFiltering(t *testing.T) {
	tr := NewTracker(0)
	tr.SyncUsers([]store.User{{Name: "alice", Enabled: true}}, 0, time.Now().Unix())

	record := func(domain string, dst M.Socksaddr) {
		c1, c2 := net.Pipe()
		wrapped := tr.RoutedConnection(context.Background(), c1, adapter.InboundContext{
			User:        "alice",
			Source:      M.SocksaddrFrom(netip.MustParseAddr("198.51.100.1"), 1234),
			Domain:      domain,
			Destination: dst,
		}, nil, nil)
		_ = wrapped.Close()
		_ = c2.Close()
	}

	// Normal web requests on 80/443 with domain (or FQDN destination) should not count toward port_scan.
	record("ocsp.digicert.cn", M.ParseSocksaddrHostPort("1.2.3.4", 80))
	record("cdn.example.com", M.ParseSocksaddrHostPort("1.2.3.5", 443))
	record("", M.ParseSocksaddrHostPort("unsniffed.example.com", 443))

	// Pure IP on 443 and non-web ports should count toward port_scan.
	record("", M.ParseSocksaddrHostPort("203.0.113.10", 443))
	record("", M.ParseSocksaddrHostPort("203.0.113.11", 22))
	record("", M.ParseSocksaddrHostPort("203.0.113.11", 22))
	record("db.example.com", M.ParseSocksaddrHostPort("db.example.com", 3306))

	snaps := tr.SnapshotWindows(nil)
	if len(snaps) != 1 {
		t.Fatalf("expected 1 snapshot, got %d", len(snaps))
	}
	if snaps[0].DistinctDsts5m != 3 {
		t.Fatalf("expected 3 scan targets, got %d (%v)", snaps[0].DistinctDsts5m, snaps[0].TopScanDsts5m)
	}
	if len(snaps[0].TopScanDsts5m) != 3 || snaps[0].TopScanDsts5m[0] != "203.0.113.11:22" {
		t.Fatalf("expected top scan target 203.0.113.11:22, got %v", snaps[0].TopScanDsts5m)
	}
}
