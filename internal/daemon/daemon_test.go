package daemon

import (
	"context"
	"log"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/homesnitch/homesnitch/internal/config"
)

func TestDaemonStartsAndStopsGracefully(t *testing.T) {
	dir := t.TempDir()
	ifaces := []string{"loopback"}
	ifi, err := config.DetectInterface()
	if err == nil && ifi != "" {
		ifaces = []string{ifi, "loopback"}
	}
	var lastErr error
	for _, iface := range ifaces {
		cfg := config.Default()
		cfg.Iface = iface
		cfg.DataDir = dir
		cfg.HTTPAddr = "127.0.0.1:0"
		cfg.DNSAddr = "127.0.0.1:0"
		cfg.NoEBPF = true
		cfg.NoListFetch = true
		d, err := New(context.Background(), Options{Config: cfg, Version: "test", Logger: log.New(os.Stderr, "", 0)})
		if err != nil {
			lastErr = err
			continue
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- d.Run(ctx) }()
		time.Sleep(250 * time.Millisecond)
		select {
		case err := <-done:
			_ = d.Close()
			t.Fatalf("daemon exited early: %v", err)
		default:
		}
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("Run returned error after cancel: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("daemon did not stop within 5s")
		}
		if err := d.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if _, err := os.Stat(filepath.Join(dir, "homesnitch.db")); err != nil {
			t.Fatalf("database not created: %v", err)
		}
		return
	}
	t.Fatalf("could not start daemon on any interface: %v", lastErr)
}
