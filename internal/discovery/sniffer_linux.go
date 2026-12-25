//go:build linux

package discovery

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/mdlayher/packet"
	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// Sniffer opens a passive AF_PACKET socket and feeds frames into a Processor.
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

// captureFilter accepts ARP plus IPv4 UDP with a destination port in
// {67, 68, 5353, 1900}. Everything else stays in the kernel, so bulk TCP does
// not get copied to userspace.
func captureFilter() []bpf.RawInstruction {
	prog, err := bpf.Assemble([]bpf.Instruction{
		bpf.LoadAbsolute{Off: 12, Size: 2},                           // EtherType
		bpf.JumpIf{Cond: bpf.JumpIfEqual, Val: 0x0806, SkipTrue: 12}, // ARP -> accept (index 14)
		bpf.JumpIf{Cond: bpf.JumpIfEqual, Val: 0x0800, SkipTrue: 1},  // IPv4 -> next, else reject
		bpf.RetConstant{Val: 0},                                      // 3 reject
		bpf.LoadAbsolute{Off: 23, Size: 1},                           // IP protocol
		bpf.JumpIf{Cond: bpf.JumpIfEqual, Val: 17, SkipTrue: 1},      // UDP -> next, else reject
		bpf.RetConstant{Val: 0},                                      // 6 reject
		bpf.LoadMemShift{Off: 14},                                    // X = IPv4 IHL bytes
		bpf.LoadIndirect{Off: 16, Size: 2},                           // UDP destination port (14 + X + 2)
		bpf.JumpIf{Cond: bpf.JumpIfEqual, Val: 67, SkipTrue: 4},      // 9 -> 14
		bpf.JumpIf{Cond: bpf.JumpIfEqual, Val: 68, SkipTrue: 3},      // 10 -> 14
		bpf.JumpIf{Cond: bpf.JumpIfEqual, Val: 5353, SkipTrue: 2},    // 11 -> 14
		bpf.JumpIf{Cond: bpf.JumpIfEqual, Val: 1900, SkipTrue: 1},    // 12 -> 14
		bpf.RetConstant{Val: 0},                                      // 13 reject
		bpf.RetConstant{Val: 262144},                                 // 14 accept
	})
	if err != nil {
		// The program is constant and valid; this only guards future edits.
		panic(fmt.Sprintf("discovery capture filter: %v", err))
	}
	return prog
}

// Run captures until ctx is cancelled. Closing the packet socket is the only
// teardown path and is always deferred.
func (s *Sniffer) Run(ctx context.Context) error {
	iface, err := net.InterfaceByName(s.Iface)
	if err != nil {
		return fmt.Errorf("lookup interface %q: %w", s.Iface, err)
	}
	conn, err := packet.Listen(iface, packet.Raw, unix.ETH_P_ALL, &packet.Config{Filter: captureFilter()})
	if err != nil {
		return fmt.Errorf("open AF_PACKET on %s: %w", s.Iface, err)
	}
	defer conn.Close()
	if err := conn.SetPromiscuous(true); err != nil {
		// Broadcast/multicast discovery still works without promiscuous mode.
		s.Logf("discovery: promiscuous mode unavailable on %s: %v", s.Iface, err)
	} else {
		defer conn.SetPromiscuous(false)
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()
	defer close(done)

	buf := make([]byte, 65536)
	for {
		n, _, err := conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		if _, err := s.Processor.ProcessFrame(ctx, buf[:n], time.Now()); err != nil {
			s.Logf("discovery: persist frame: %v", err)
		}
	}
}

// Cleanup is a no-op for passive discovery; the socket closes on Run return.
func (s *Sniffer) Cleanup() {}
