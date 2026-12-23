package main

import (
	"fmt"
	"log"
	"os"
	"os/signal"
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

	var botMu sync.RWMutex
	var tgBot *bot.Bot
	reloadBot := func(c *config.Config) error {
		botMu.Lock()
		oldBot := tgBot
		tgBot = nil
		botMu.Unlock()
		if oldBot != nil {
			oldBot.Stop()
		}
		inv := llm.NewInvestigator(c.LLM, st, tracker, hostGuard)
		nextBot, err := bot.Start(c, st, eng, hostGuard, inv, backupFn)
		if err != nil {
			return err
		}
		botMu.Lock()
		tgBot = nextBot
		botMu.Unlock()
		return nil
	}
	if err := reloadBot(cfg); err != nil {
		log.Printf("Telegram Bot 启动失败（不影响代理主服务）: %v", err)
	}
	defer func() {
		botMu.Lock()
		oldBot := tgBot
		tgBot = nil
		botMu.Unlock()
		if oldBot != nil {
			oldBot.Stop()
		}
	}()

	detector := guard.NewDetector(cfg, st, func(a store.Alert) {
		log.Printf("[ALERT][%s][%s] %s", a.AlertType, a.User, a.Summary)
		botMu.RLock()
		b := tgBot
		botMu.RUnlock()
		if b != nil {
			b.NotifyAlert(a)
		}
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

	sched := guard.NewScheduler(cfg, st, eng, hostGuard, detector)
	if err := sched.Start(); err != nil {
		return err
	}
	defer sched.Stop()

	srv := api.NewServer(cfgPath, cfg, st, eng, hostGuard, backupFn)
	srv.SetDetector(detector)
	srv.SetOnSettingsChange(reloadBot)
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
