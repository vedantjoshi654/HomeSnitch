// Command homesnitch is the single-binary HomeSnitch daemon.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/signal"
	"sort"
	"sync"
	"syscall"
	"time"

	"github.com/homesnitch/homesnitch/internal/config"
	"github.com/homesnitch/homesnitch/internal/discovery"
	"github.com/homesnitch/homesnitch/internal/model"
	"github.com/homesnitch/homesnitch/internal/storage"
)

func main() {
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
	if err := cfg.Validate(); err != nil {
		return err
	}
	if err := config.EnsureDataDir(cfg.DataDir); err != nil {
		return err
	}
	store, err := storage.Open(cfg.DataDir)
	if err != nil {
		return err
	}
	defer store.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	log.Printf("HomeSnitch discovery starting on %s (data=%s)", cfg.Iface, cfg.DataDir)
	sniffer := discovery.NewSniffer(cfg.Iface, newDiscoveryHandler(store), log.Printf)
	runErr := make(chan error, 1)
	go func() { runErr <- sniffer.Run(ctx) }()

	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			log.Printf("shutdown requested")
			sniffer.Cleanup()
			return nil
		case err := <-runErr:
			if errors.Is(err, discovery.ErrCaptureUnsupported) {
				log.Printf("passive capture unavailable on this platform: %v", err)
				runErr = nil
				continue
			}
			return err
		case <-ticker.C:
			devices, err := store.ListDevices(ctx)
			if err == nil {
				b, _ := json.MarshalIndent(devices, "", "  ")
				log.Printf("discovered %d device(s): %s", len(devices), string(b))
			}
		}
	}
}

func newDiscoveryHandler(store *storage.Store) discovery.Handler {
	var mu sync.Mutex
	recentMerge := map[string]time.Time{}
	return func(ctx context.Context, obs model.DiscoveryObservation) error {
		dev, created, err := store.UpsertDiscovered(ctx, obs)
		if err != nil {
			return err
		}
		if created {
			log.Printf("new device: %s %s (%s, class %s, vendor %s, type %s)", dev.ID, dev.CurrentIP, dev.PrimaryMAC, dev.PolicyClass, dev.Vendor, dev.DeviceType)
			msg := fmt.Sprintf("A new device joined your network: %s (%s, %s). It was placed in Class %s until you confirm what it is.",
				dev.Name(), dev.CurrentIP, dev.PrimaryMAC, dev.PolicyClass)
			_, _ = store.InsertAlert(ctx, model.Alert{
				DeviceID: dev.ID, AlertType: model.AlertNewDevice, Severity: "info",
				Title: "New device joined", PlainMessage: msg,
				Metadata: map[string]any{"mac": dev.PrimaryMAC, "ip": dev.CurrentIP, "vendor": dev.Vendor, "policy_class": dev.PolicyClass},
			})
			return nil
		}
		// Advisory randomized-MAC merge suggestion (never auto-merged).
		if !discovery.IsLocallyAdministered(obs.MAC) || obs.DHCPFingerprint == "" {
			return nil
		}
		mu.Lock()
		last := recentMerge[obs.MAC]
		if time.Since(last) < 12*time.Hour {
			mu.Unlock()
			return nil
		}
		recentMerge[obs.MAC] = time.Now()
		mu.Unlock()
		all, err := store.ListDevices(ctx)
		if err != nil {
			return nil
		}
		var others []model.Device
		for _, d := range all {
			if d.ID != dev.ID {
				others = append(others, d)
			}
		}
		sort.Slice(others, func(i, j int) bool { return others[i].LastSeen > others[j].LastSeen })
		if sug := discovery.SuggestMerge(obs, others, time.Now().Unix()); sug != nil {
			var primary model.Device
			for _, d := range others {
				if d.ID == sug.PrimaryID {
					primary = d
					break
				}
			}
			msg := fmt.Sprintf("%s looks like it may be the same physical device as %s (same DHCP fingerprint and hostname/network services). Review and merge only if you recognize it.",
				dev.Name(), primary.Name())
			_, _ = store.InsertAlert(ctx, model.Alert{
				DeviceID: dev.ID, AlertType: model.AlertMergeSuggest, Severity: "info",
				Title: "Possible randomized MAC match", PlainMessage: msg,
				Metadata: map[string]any{"primary_device_id": primary.ID, "primary_mac": primary.PrimaryMAC, "score": sug.Score, "reason": sug.Reason},
			})
			log.Printf("merge suggestion: %s (%s) -> %s (%s), score %.2f", dev.Name(), dev.PrimaryMAC, primary.Name(), primary.PrimaryMAC, sug.Score)
		}
		return nil
	}
}
