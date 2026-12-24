package main

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"proxy-guard/internal/config"
	"proxy-guard/internal/store"
)

type fakeBot struct {
	id      string
	started atomic.Int32
	stopped atomic.Int32
	alerts  atomic.Int32
}

func (f *fakeBot) Run()                    { f.started.Add(1) }
func (f *fakeBot) Stop()                   { f.stopped.Add(1) }
func (f *fakeBot) NotifyAlert(store.Alert) { f.alerts.Add(1) }

func testBotConfig(token string) *config.Config {
	cfg := config.Default()
	cfg.Telegram.BotToken = token
	cfg.Telegram.AdminIDs = []int64{12345}
	return cfg
}

func TestBotRunnerRetryAndReloadRace(t *testing.T) {
	// 1. Background startup retries after transient DNS errors and becomes active.
	var attempts atomic.Int32
	startedCh := make(chan *fakeBot, 1)
	r := newBotRunner(func(c *config.Config) (tgBotHandle, error) {
		if attempts.Add(1) < 3 {
			return nil, errors.New("lookup api.telegram.org: 127.0.0.1:53: connection refused")
		}
		b := &fakeBot{id: "initial"}
		startedCh <- b
		return b, nil
	})
	r.backoffs = []time.Duration{5 * time.Millisecond, 10 * time.Millisecond}

	r.StartAsync(testBotConfig("tok-init"))
	var initialBot *fakeBot
	select {
	case initialBot = <-startedCh:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for background bot startup retry")
	}
	// Wait for StartAsync to publish and start initialBot, then verify NotifyAlert hits it.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) && initialBot.started.Load() == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	if initialBot.started.Load() != 1 {
		t.Fatalf("expected initial bot Run() called once, got %d", initialBot.started.Load())
	}
	r.NotifyAlert(store.Alert{AlertType: "test"})
	if initialBot.alerts.Load() != 1 {
		t.Fatalf("expected retried bot to receive alert, got %d", initialBot.alerts.Load())
	}
	r.Stop()
	if initialBot.stopped.Load() != 1 {
		t.Fatalf("expected initial bot stopped once, got %d", initialBot.stopped.Load())
	}

	// 2. Stale in-flight StartAsync must never start polling or overwrite a newer Reload bot.
	inFlightEntered := make(chan struct{})
	releaseStale := make(chan struct{})
	staleDone := make(chan struct{})
	staleBot := &fakeBot{id: "stale"}
	freshBot := &fakeBot{id: "fresh"}

	r2 := newBotRunner(func(c *config.Config) (tgBotHandle, error) {
		if c.Telegram.BotToken == "tok-stale" {
			close(inFlightEntered)
			<-releaseStale
			defer close(staleDone)
			return staleBot, nil
		}
		return freshBot, nil
	})
	r2.backoffs = []time.Duration{5 * time.Millisecond}

	r2.StartAsync(testBotConfig("tok-stale"))
	<-inFlightEntered

	if err := r2.Reload(testBotConfig("tok-fresh")); err != nil {
		t.Fatalf("Reload failed: %v", err)
	}
	close(releaseStale)
	<-staleDone
	// Allow the goroutine to hit its generation check and exit.
	time.Sleep(20 * time.Millisecond)

	if staleBot.started.Load() != 0 {
		t.Fatalf("expected stale bot Run() never called, got %d", staleBot.started.Load())
	}
	if freshBot.started.Load() != 1 {
		t.Fatalf("expected fresh bot Run() called once, got %d", freshBot.started.Load())
	}

	r2.NotifyAlert(store.Alert{AlertType: "after-reload"})
	if freshBot.alerts.Load() != 1 {
		t.Fatalf("expected fresh bot to receive alert, got %d", freshBot.alerts.Load())
	}
	if staleBot.alerts.Load() != 0 {
		t.Fatalf("expected stale bot to receive 0 alerts, got %d", staleBot.alerts.Load())
	}
	r2.Stop()
	if freshBot.stopped.Load() != 1 {
		t.Fatalf("expected fresh bot stopped on shutdown, got %d", freshBot.stopped.Load())
	}
}
