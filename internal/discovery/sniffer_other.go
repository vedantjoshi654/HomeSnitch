//go:build !linux

package discovery

import (
	"context"
	"errors"
)

// ErrCaptureUnsupported is returned when passive capture is attempted on a
// non-Linux host. Parsing, classification, and unit tests still work anywhere.
var ErrCaptureUnsupported = errors.New("passive AF_PACKET capture requires Linux")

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
