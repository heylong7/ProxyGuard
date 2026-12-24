package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
	_ "time/tzdata"

	"proxy-guard/internal/api"
	"proxy-guard/internal/backup"
	"proxy-guard/internal/bot"
	"proxy-guard/internal/cli"
	"proxy-guard/internal/config"
	"proxy-guard/internal/core"
	"proxy-guard/internal/guard"
	"proxy-guard/internal/llm"
	"proxy-guard/internal/store"
)

func main() {
	root := cli.NewRootCmd(runServe)
	if err := root.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "错误: %v\n", err)
		os.Exit(1)
	}
}

func runServe(cfgPath string) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return fmt.Errorf("加载配置 %s 失败（可先运行 pg init）: %w", cfgPath, err)
	}
	if loc, err := time.LoadLocation(cfg.Timezone); err == nil {
		time.Local = loc
	}
	st, err := store.Open(cfg.DBPath())
	if err != nil {
		return err
	}
	defer st.Close()

	tracker := core.NewTracker(cfg.DefaultSpeedMbps)
	eng := core.NewEngine(tracker)
	hostGuard := guard.NewHostGuard(cfg, st)
	backupFn := func(outPath string) (string, error) {
		return backup.Create(cfgPath, cfg, st, outPath)
	}

	tgRunner := newBotRunner(func(c *config.Config) (tgBotHandle, error) {
		inv := llm.NewInvestigator(c.LLM, st, tracker, hostGuard)
		b, err := bot.New(c, st, eng, hostGuard, inv, backupFn)
		if err != nil || b == nil {
			return nil, err
		}
		return b, nil
	})

	detector := guard.NewDetector(cfg, st, func(a store.Alert) {
		log.Printf("[ALERT][%s][%s] %s", a.AlertType, a.User, a.Summary)
		tgRunner.NotifyAlert(a)
	})
	tracker.SetOnBlocked(detector.HandleBlocked)

	users, err := st.ListUsers()
	if err != nil {
		return err
	}
	hs, err := st.GetHostState()
	if err != nil {
		return err
	}
	if err := eng.Start(cfg, users, hs.Stopped95); err != nil {
		return err
	}
	defer eng.Stop()

	tgRunner.StartAsync(cfg)
	defer tgRunner.Stop()

	sched := guard.NewScheduler(cfg, st, eng, hostGuard, detector)
	if err := sched.Start(); err != nil {
		return err
	}
	defer sched.Stop()

	srv := api.NewServer(cfgPath, cfg, st, eng, hostGuard, backupFn)
	srv.SetDetector(detector)
	srv.SetOnSettingsChange(tgRunner.Reload)
	if err := srv.Start(); err != nil {
		return err
	}
	defer srv.Close()

	log.Printf("ProxyGuard 已启动（socket: %s，用户数: %d）", cfg.SocketPath, len(users))

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	log.Println("收到退出信号，正在停止服务...")
	return nil
}

type tgBotHandle interface {
	Run()
	Stop()
	NotifyAlert(store.Alert)
}

var defaultBotBackoffs = []time.Duration{
	5 * time.Second,
	15 * time.Second,
	30 * time.Second,
	60 * time.Second,
}

type botRunner struct {
	startFn  func(*config.Config) (tgBotHandle, error)
	backoffs []time.Duration

	opMu   sync.Mutex
	gen    uint64
	cancel context.CancelFunc

	botMu  sync.RWMutex
	active tgBotHandle
}

func newBotRunner(startFn func(*config.Config) (tgBotHandle, error)) *botRunner {
	return &botRunner{
		startFn:  startFn,
		backoffs: defaultBotBackoffs,
	}
}

func cloneBotConfig(c *config.Config) *config.Config {
	cp := *c
	cp.Telegram.AdminIDs = append([]int64(nil), c.Telegram.AdminIDs...)
	return &cp
}

func (r *botRunner) backoff(attempt int) time.Duration {
	if len(r.backoffs) == 0 {
		return 5 * time.Second
	}
	if attempt >= len(r.backoffs) {
		return r.backoffs[len(r.backoffs)-1]
	}
	return r.backoffs[attempt]
}

func (r *botRunner) swapActive(next tgBotHandle) tgBotHandle {
	r.botMu.Lock()
	old := r.active
	r.active = next
	r.botMu.Unlock()
	return old
}

func (r *botRunner) NotifyAlert(a store.Alert) {
	r.botMu.RLock()
	b := r.active
	r.botMu.RUnlock()
	if b != nil {
		b.NotifyAlert(a)
	}
}

func (r *botRunner) StartAsync(c *config.Config) {
	if strings.TrimSpace(c.Telegram.BotToken) == "" || len(c.Telegram.AdminIDs) == 0 {
		return
	}
	cfgCopy := cloneBotConfig(c)

	r.opMu.Lock()
	r.gen++
	gen := r.gen
	if r.cancel != nil {
		r.cancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	old := r.swapActive(nil)
	r.opMu.Unlock()

	if old != nil {
		old.Stop()
	}

	go func() {
		for attempt := 0; ; attempt++ {
			if ctx.Err() != nil {
				return
			}
			nextBot, err := r.startFn(cfgCopy)
			if err == nil {
				if nextBot == nil {
					return
				}
				r.opMu.Lock()
				if r.gen != gen || ctx.Err() != nil {
					r.opMu.Unlock()
					return
				}
				prev := r.swapActive(nextBot)
				r.cancel = nil
				nextBot.Run()
				r.opMu.Unlock()
				if prev != nil {
					prev.Stop()
				}
				if attempt > 0 {
					log.Printf("Telegram Bot 重试启动成功（第 %d 次重试）", attempt)
				}
				return
			}

			wait := r.backoff(attempt)
			log.Printf("Telegram Bot 启动失败（不影响代理主服务，%s 后重试）: %v", wait, err)
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
	}()
}

func (r *botRunner) Reload(c *config.Config) error {
	r.opMu.Lock()
	defer r.opMu.Unlock()

	r.gen++
	if r.cancel != nil {
		r.cancel()
		r.cancel = nil
	}
	if old := r.swapActive(nil); old != nil {
		old.Stop()
	}

	nextBot, err := r.startFn(cloneBotConfig(c))
	if err != nil {
		return err
	}
	r.swapActive(nextBot)
	if nextBot != nil {
		nextBot.Run()
	}
	return nil
}

func (r *botRunner) Stop() {
	r.opMu.Lock()
	defer r.opMu.Unlock()

	r.gen++
	if r.cancel != nil {
		r.cancel()
		r.cancel = nil
	}
	if old := r.swapActive(nil); old != nil {
		old.Stop()
	}
}
