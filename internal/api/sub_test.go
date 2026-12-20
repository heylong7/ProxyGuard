package api

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"proxy-guard/internal/config"
	"proxy-guard/internal/core"
	"proxy-guard/internal/store"
)

func TestSubEndpointHeadersAndBase64(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	cfg := config.Default()
	cfg.PublicHost = "1.2.3.4"
	cfg.Protocols.VLESS.Enabled = true
	cfg.Protocols.VLESS.ListenPort = 30259
	cfg.Protocols.VLESS.RealityPublicKey = "test-pubkey"
	cfg.Subscription.Listen = ":2096"

	limited := &store.User{
		Name:              "alice",
		UUID:              "11111111-1111-1111-1111-111111111111",
		SSKey:             "key1",
		Enabled:           true,
		TrafficLimitBytes: 200 * 1024 * 1024 * 1024,
		UsedBytes:         123456,
		ExpireAt:          1800000000,
	}
	unlimited := &store.User{
		Name:    "bob",
		UUID:    "22222222-2222-2222-2222-222222222222",
		SSKey:   "key2",
		Enabled: true,
	}
	if err := st.CreateUser(limited); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateUser(unlimited); err != nil {
		t.Fatal(err)
	}

	h := NewSubServer(cfg, st).Handler()

	// 1. Valid user with limit and expire
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sub/"+limited.UUID, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	wantInfo := "upload=0; download=123456; total=214748364800; expire=1800000000"
	if got := rec.Header().Get("Subscription-Userinfo"); got != wantInfo {
		t.Fatalf("Subscription-Userinfo mismatch: got %q, want %q", got, wantInfo)
	}
	decoded, err := base64.StdEncoding.DecodeString(rec.Body.String())
	if err != nil {
		t.Fatalf("decode base64: %v", err)
	}
	if !strings.Contains(string(decoded), "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:30259") {
		t.Fatalf("unexpected decoded body: %s", string(decoded))
	}

	// 2. Unlimited + permanent user omits total and expire
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/sub/"+unlimited.UUID, nil))
	if got := rec2.Header().Get("Subscription-Userinfo"); got != "upload=0; download=0" {
		t.Fatalf("unexpected unlimited userinfo: %q", got)
	}

	// 3. Unknown UUID and unknown paths return 404
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, httptest.NewRequest(http.MethodGet, "/sub/not-exist", nil))
	if rec3.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown uuid, got %d", rec3.Code)
	}

	if got := core.BuildSubURL(cfg, *limited); got != "http://1.2.3.4:2096/sub/"+limited.UUID {
		t.Fatalf("unexpected sub url: %q", got)
	}

	// Disabled listener must not emit SubURL even if base_url is still set.
	cfg.Subscription.Listen = ""
	cfg.Subscription.BaseURL = "https://sub.example.com"
	if got := core.BuildSubURL(cfg, *limited); got != "" {
		t.Fatalf("expected empty sub url when listen is disabled, got %q", got)
	}
}
