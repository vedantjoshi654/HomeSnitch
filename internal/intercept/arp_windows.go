//go:build windows

package intercept

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"unsafe"

	"github.com/homesnitch/homesnitch/internal/config"
	"github.com/homesnitch/homesnitch/internal/discovery"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	modIPHlpARP  = windows.NewLazySystemDLL("iphlpapi.dll")
	procSendARPF = modIPHlpARP.NewProc("SendARP")
)

func ipForwardEnabled() (bool, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters`, registry.QUERY_VALUE)
	if err != nil {
		return false, err
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue("IPEnableRouter")
	if err != nil {
		return false, nil
	}
	return v == 1, nil
}

func populateHostInfo(cfg *Config) error {
	ifi, err := net.InterfaceByName(cfg.Interface)
	if err != nil {
		return err
	}
	if len(ifi.HardwareAddr) != 6 {
		return fmt.Errorf("interface %s has no 6-byte MAC", cfg.Interface)
	}
	cfg.HostMAC = ifi.HardwareAddr
	if cfg.HostIP == nil {
		ips, err := config.DetectHostIPs(cfg.Interface)
		if err == nil && len(ips) > 0 {
			cfg.HostIP = ips[0]
		}
	}
	return nil
}

func populateGatewayInfo(cfg *Config) error {
	gw := config.DefaultGateway()
	if gw == nil || gw.To4() == nil {
		return errors.New("default gateway unavailable")
	}
	cfg.GatewayIP = gw.To4()
	dst := binary.LittleEndian.Uint32(cfg.GatewayIP)
	var macBuf [8]byte
	macLen := uint32(6)
	r1, _, _ := procSendARPF.Call(uintptr(dst), 0, uintptr(unsafe.Pointer(&macBuf[0])), uintptr(unsafe.Pointer(&macLen)))
	if r1 != 0 || macLen != 6 {
		return fmt.Errorf("SendARP(%s) failed", cfg.GatewayIP)
	}
	cfg.GatewayMAC = net.HardwareAddr(append([]byte(nil), macBuf[:6]...))
	return nil
}

type winSender struct {
	h *discovery.NpcapHandle
}

func openRawSender(ifaceName string) (Sender, error) {
	h, err := discovery.OpenNpcapByIface(ifaceName, 250)
	if err != nil {
		return nil, err
	}
	return &winSender{h: h}, nil
}

func (w *winSender) SendFrame(frame []byte) error {
	return w.h.SendPacket(frame)
}

func (w *winSender) Close() error {
	return w.h.Close()
}
