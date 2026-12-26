//go:build !linux && !windows

package discovery

import (
	"context"
)

// Sniffer has the same surface as the Linux implementation.
type Sniffer struct {
	Iface     string
	Processor *Processor
	Logf      func(format string, args ...any)
}

// NewSniffer wires a sniffer to a persistence handler.
func NewSniffer(iface string, handler Handler, logf func(string, ...any)) *Sniffer {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &Sniffer{Iface: iface, Processor: NewProcessor(handler), Logf: logf}
}

// Run reports that AF_PACKET is unavailable on this platform.
func (s *Sniffer) Run(ctx context.Context) error { return ErrCaptureUnsupported }

// Cleanup is a no-op.
func (s *Sniffer) Cleanup() {}
