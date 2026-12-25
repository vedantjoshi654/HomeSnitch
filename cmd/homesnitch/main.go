// Command homesnitch is the single-binary HomeSnitch daemon.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/homesnitch/homesnitch/internal/config"
	"github.com/homesnitch/homesnitch/internal/daemon"
	"github.com/homesnitch/homesnitch/internal/ebpf"
)

// version is injected at build time via -ldflags "-X main.version=...".
var version = "dev"

func main() {
	log.SetFlags(log.LstdFlags)
	log.SetPrefix("")
	if err := run(os.Args[1:]); err != nil {
		log.Printf("homesnitch: %v", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	cfg, err := config.Parse(args)
	if err != nil {
		return err
	}
	// --cleanup-only is used by systemd ExecStopPost after an unclean exit. It
	// must not touch the database or require the rest of the configuration.
	if cfg.CleanupOnly {
		iface := cfg.Iface
		if iface == "" {
			iface, err = config.DetectInterface()
			if err != nil {
				return fmt.Errorf("cleanup-only: cannot detect interface: %w (pass --iface)", err)
			}
		}
		if err := ebpf.CleanupStaleFilters(iface); err != nil {
			return fmt.Errorf("cleanup-only: %s: %w", iface, err)
		}
		log.Printf("cleanup-only: removed HomeSnitch TC filters from %s (if present)", iface)
		return nil
	}
	if err := cfg.Validate(); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	d, err := daemon.New(ctx, daemon.Options{Config: cfg, Version: version, Logger: log.Default()})
	if err != nil {
		return err
	}
	defer func() {
		if err := d.Close(); err != nil && !errors.Is(err, context.Canceled) {
			log.Printf("close: %v", err)
		}
	}()
	return d.Run(ctx)
}
