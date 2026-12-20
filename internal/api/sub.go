package api

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"proxy-guard/internal/config"
	"proxy-guard/internal/core"
	"proxy-guard/internal/store"
)

// SubServer exposes a minimal read-only HTTP subscription endpoint (GET /sub/{uuid})
// returning standard Base64 share URIs and Subscription-Userinfo headers for Sub-Store.
type SubServer struct {
	mu      sync.RWMutex
	cfg     config.Config
	store   *store.Store
	tracker *core.Tracker
	listen  string
	srv     *http.Server
}

func NewSubServer(cfg *config.Config, st *store.Store) *SubServer {
	return &SubServer{
		cfg:   *cfg,
		store: st,
	}
}

func (s *SubServer) SetTracker(tr *core.Tracker) {
	s.mu.Lock()
	s.tracker = tr
	s.mu.Unlock()
}

func (s *SubServer) UpdateConfig(cfg *config.Config) {
	s.mu.Lock()
	s.cfg = *cfg
	s.mu.Unlock()
}

func (s *SubServer) Reload(cfg *config.Config) error {
	nextListen := strings.TrimSpace(cfg.Subscription.Listen)

	s.mu.Lock()
	s.cfg = *cfg
	if nextListen == s.listen {
		s.mu.Unlock()
		return nil
	}
	oldSrv := s.srv
	s.srv = nil
	s.listen = ""
	s.mu.Unlock()

	if oldSrv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = oldSrv.Shutdown(ctx)
		cancel()
	}

	if nextListen == "" {
		return nil
	}

	ln, err := net.Listen("tcp", nextListen)
	if err != nil {
		return fmt.Errorf("listen subscription %s: %w", nextListen, err)
	}
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	s.mu.Lock()
	s.srv = srv
	s.listen = nextListen
	s.mu.Unlock()

	go func() {
		_ = srv.Serve(ln)
	}()
	return nil
}

func (s *SubServer) Running() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.srv != nil
}

func (s *SubServer) Close() {
	s.mu.Lock()
	srv := s.srv
	s.srv = nil
	s.listen = ""
	s.mu.Unlock()
	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = srv.Shutdown(ctx)
		cancel()
	}
}

func (s *SubServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /sub/{uuid}", s.handleSub)
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	return mux
}

func (s *SubServer) handleSub(w http.ResponseWriter, r *http.Request) {
	uid := strings.TrimSpace(r.PathValue("uuid"))
	if uid == "" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	u, err := s.store.GetUserByUUID(uid)
	if err != nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}

	s.mu.RLock()
	cfg := s.cfg
	tr := s.tracker
	s.mu.RUnlock()

	if tr != nil {
		u.UsedBytes += tr.PendingTraffic(u.Name)
	}

	links := core.BuildShareLinks(&cfg, *u)
	lines := make([]string, 0, len(links))
	for _, l := range links {
		lines = append(lines, l.URI)
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(strings.Join(lines, "\n")))

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Subscription-Userinfo", core.BuildSubUserInfo(*u))
	w.Header().Set("Profile-Update-Interval", "24")
	w.Header().Set("Profile-Title", "base64:"+base64.StdEncoding.EncodeToString([]byte("ProxyGuard-"+u.Name)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(encoded))
}
