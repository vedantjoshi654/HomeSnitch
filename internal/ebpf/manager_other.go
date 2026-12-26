//go:build !linux && !windows

package ebpf

import (
	"errors"
	"time"
)

// ErrUnsupported is returned when eBPF/TC is requested on a non-Linux host.
var ErrUnsupported = errors.New("eBPF/TC datapath requires Linux")

// Manager is a safe no-op stub on non-Linux hosts. It records policy calls so
// tests and development builds can still exercise the API and policy engine.
type Manager struct {
	cfg      Config
	noop     *NoopDatapath
	attached bool
	closed   bool
}

// NewManager reports that the kernel datapath is unavailable.
func NewManager(cfg Config) (*Manager, error) {
	m := &Manager{cfg: cfg, noop: NewNoopDatapath()}
	return m, ErrUnsupported
}

// CleanupStaleFilters is a no-op outside Linux.
func CleanupStaleFilters(string) error { return ErrUnsupported }

func (m *Manager) SetPolicy(ip string, flags uint32) error { return m.noop.SetPolicy(ip, flags) }
func (m *Manager) DeletePolicy(ip string) error            { return m.noop.DeletePolicy(ip) }
func (m *Manager) DrainTraffic(time.Time) ([]FlowDelta, error) {
	return nil, ErrUnsupported
}
func (m *Manager) Events() <-chan Event { return m.noop.Events() }
func (m *Manager) Close() error {
	m.closed = true
	return nil
}
func (m *Manager) Attached() bool   { return false }
func (m *Manager) Enabled() bool    { return false }
func (m *Manager) LastError() error { return ErrUnsupported }

var _ Datapath = (*Manager)(nil)
