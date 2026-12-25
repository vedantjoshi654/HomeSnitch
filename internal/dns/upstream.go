package dns

import (
	"crypto/tls"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/homesnitch/homesnitch/internal/config"
	mdns "github.com/miekg/dns"
)

func tlsConfig(serverName string) *tls.Config {
	return &tls.Config{ServerName: serverName, MinVersion: tls.VersionTLS12}
}

// exchange forwards a query to the configured upstream resolvers in rotating
// order, failing over on network errors. UDP answers with TC=1 are retried
// over TCP; tls:// upstreams use DNS-over-TLS.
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
