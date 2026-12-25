package dns

import (
	"context"
	"io"
	"log"
	"testing"
	"time"

	"github.com/homesnitch/homesnitch/internal/config"
	"github.com/homesnitch/homesnitch/internal/model"
	"github.com/homesnitch/homesnitch/internal/storage"
	mdns "github.com/miekg/dns"
)

func TestIsDoHHost(t *testing.T) {
	cases := map[string]bool{
		"dns.google":                 true,
		"DNS.GOOGLE.":                true,
		"dns.google.":                true,
		"abc123.dns.nextdns.io":      true, // NextDNS per-profile subdomain
		"cloudflare-dns.com":         true,
		"mozilla.cloudflare-dns.com": true,
		"notdns.google":              false,
		"google.com":                 false,
		"example.com":                false,
		"":                           false,
		"doh.pub.evil.example":       false,
	}
	for d, want := range cases {
		if got := IsDoHHost(d); got != want {
			t.Errorf("IsDoHHost(%q) = %v, want %v", d, got, want)
		}
	}
	if len(DoHHosts()) == 0 {
		t.Fatal("DoH host list is empty")
	}
	// The returned slice must be a copy.
	h := DoHHosts()
	h[0] = "mutated.example"
	if DoHHosts()[0] == "mutated.example" {
		t.Fatal("DoHHosts returned internal slice")
	}
}

func TestServerDoHDetectionCallback(t *testing.T) {
	ctx := context.Background()
	store, err := storage.OpenMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	dev, _, err := store.UpsertDiscovered(ctx, model.DiscoveryObservation{
		MAC: "aa:bb:cc:dd:ee:20", IP: "127.0.0.1", Hostname: "doh-laptop", LastSeen: time.Now().Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	up := startFakeUpstream(t)
	type hit struct {
		dev    string
		domain string
		action string
	}
	hits := make(chan hit, 8)
	srv, err := NewServer(Config{
		ListenAddr:   "127.0.0.1:0",
		DataDir:      t.TempDir(),
		Upstreams:    []config.Upstream{{Network: "udp", Address: up.addr}},
		FetchEnabled: false,
		Logger:       log.New(io.Discard, "", 0),
		Sources:      []Source{},
		OnDoHQuery: func(d model.Device, domain, action string) {
			hits <- hit{dev: d.ID, domain: domain, action: action}
		},
	}, store)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() {
		sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	addr := srv.Addr()

	// A known DoH endpoint resolves normally (not sinkholed) and triggers the callback.
	resp := query(t, addr, "dns.google", mdns.TypeA)
	if got := answerA(t, resp); got != "203.0.113.10" {
		t.Fatalf("dns.google answer = %q, want upstream answer", got)
	}
	select {
	case h := <-hits:
		if h.dev != dev.ID || h.domain != "dns.google" || h.action != "allowed" {
			t.Fatalf("callback hit = %+v", h)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("OnDoHQuery was not called for dns.google")
	}
	// A blocked domain does not trigger the callback even if its name looks
	// like a DoH host (it never leaves the sinkhole).
	if err := store.AddDomainOverride(ctx, dev.ID, "dns.google", "block"); err != nil {
		t.Fatal(err)
	}
	srv.InvalidateOverrides(dev.ID)
	resp = query(t, addr, "dns.google", mdns.TypeA)
	if got := answerA(t, resp); got != "0.0.0.0" {
		t.Fatalf("blocked dns.google answer = %q, want sinkhole", got)
	}
	// A normal domain never triggers it.
	resp = query(t, addr, "clean.example.com", mdns.TypeA)
	if got := answerA(t, resp); got != "203.0.113.10" {
		t.Fatalf("clean.example.com answer = %q", got)
	}
	select {
	case h := <-hits:
		t.Fatalf("unexpected OnDoHQuery call: %+v", h)
	case <-time.After(150 * time.Millisecond):
	}
}
