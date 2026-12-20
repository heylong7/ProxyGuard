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
	M "github.com/sagernet/sing/common/metadata"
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
