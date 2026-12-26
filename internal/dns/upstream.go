package dns

import (
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/homesnitch/homesnitch/internal/config"
	mdns "github.com/miekg/dns"
)

var dohHTTPClient = &http.Client{
	Timeout: 4 * time.Second,
	Transport: &http.Transport{
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        16,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 3 * time.Second,
	},
}

func tlsConfig(serverName string) *tls.Config {
	return &tls.Config{ServerName: serverName, MinVersion: tls.VersionTLS12}
}

// exchange forwards a query to the configured upstream resolvers in rotating
// order, failing over on network errors. UDP answers with TC=1 are retried
// over TCP; tls:// upstreams use DNS-over-TLS and https:// use RFC 8484 DoH.
func (s *Server) exchange(r *mdns.Msg) (*mdns.Msg, error) {
	ups := s.upstreams
	if len(ups) == 0 {
		return nil, errors.New("no upstream resolvers configured")
	}
	start := int(s.upstreamIndex.Add(1) % uint64(len(ups)))
	var lastErr error
	for i := 0; i < len(ups); i++ {
		u := ups[(start+i)%len(ups)]
		reply, err := exchangeOne(r, u)
		if err == nil && reply != nil {
			return reply, nil
		}
		if err == nil {
			err = errors.New("empty response")
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("all upstream resolvers failed")
	}
	return nil, lastErr
}

func exchangeOne(r *mdns.Msg, u config.Upstream) (*mdns.Msg, error) {
	out := r.Copy()
	out.Id = mdns.Id()
	addr := u.Address
	if addr == "" {
		return nil, errors.New("upstream has no address")
	}
	if u.HTTPS {
		return exchangeDoH(out, addr)
	}
	if u.TLS {
		serverName := u.ServerName
		if serverName == "" {
			host, _, _ := strings.Cut(addr, ":")
			serverName = strings.Trim(host, "[]")
		}
		c := &mdns.Client{
			Net:       "tcp-tls",
			Timeout:   4 * time.Second,
			TLSConfig: tlsConfig(serverName),
		}
		resp, _, err := c.Exchange(out, addr)
		if err != nil {
			return nil, fmt.Errorf("DoT %s: %w", addr, err)
		}
		if resp == nil {
			return nil, fmt.Errorf("DoT %s: empty response", addr)
		}
		return resp, nil
	}
	network := u.Network
	if network == "" {
		network = "udp"
	}
	if network == "tcp" {
		c := &mdns.Client{Net: "tcp", Timeout: 4 * time.Second}
		resp, _, err := c.Exchange(out, addr)
		if err != nil {
			return nil, fmt.Errorf("tcp %s: %w", addr, err)
		}
		if resp == nil {
			return nil, fmt.Errorf("tcp %s: empty response", addr)
		}
		return resp, nil
	}
	c := &mdns.Client{Net: "udp", Timeout: 3 * time.Second}
	resp, _, err := c.Exchange(out, addr)
	if err != nil {
		return nil, fmt.Errorf("udp %s: %w", addr, err)
	}
	if resp != nil && resp.Truncated {
		tc := &mdns.Client{Net: "tcp", Timeout: 4 * time.Second}
		tcpResp, _, terr := tc.Exchange(out, addr)
		if terr != nil {
			return nil, fmt.Errorf("tcp retry %s: %w", addr, terr)
		}
		if tcpResp != nil {
			return tcpResp, nil
		}
	}
	if resp == nil {
		return nil, fmt.Errorf("udp %s: empty response", addr)
	}
	return resp, nil
}

func exchangeDoH(msg *mdns.Msg, endpoint string) (*mdns.Msg, error) {
	msg.Id = 0 // RFC 8484 recommends ID 0 for HTTP/2 caching friendliness
	wire, err := msg.Pack()
	if err != nil {
		return nil, fmt.Errorf("DoH pack: %w", err)
	}
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(wire))
	if err != nil {
		return nil, fmt.Errorf("DoH request: %w", err)
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := dohHTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("DoH %s: %w", endpoint, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH %s: HTTP %d", endpoint, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil {
		return nil, fmt.Errorf("DoH read: %w", err)
	}
	out := new(mdns.Msg)
	if err := out.Unpack(body); err != nil {
		return nil, fmt.Errorf("DoH unpack: %w", err)
	}
	return out, nil
}
