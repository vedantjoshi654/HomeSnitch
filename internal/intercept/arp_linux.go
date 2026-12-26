//go:build linux

package intercept

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"

	"github.com/mdlayher/packet"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func ipForwardEnabled() (bool, error) {
	b, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(string(b)) == "1", nil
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
		addrs, _ := ifi.Addrs()
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				if ip4 := ipn.IP.To4(); ip4 != nil && !ip4.IsLoopback() {
					cfg.HostIP = ip4
					break
				}
			}
		}
	}
	return nil
}

func populateGatewayInfo(cfg *Config) error {
	link, err := netlink.LinkByName(cfg.Interface)
	if err != nil {
		return err
	}
	routes, err := netlink.RouteList(link, netlink.FAMILY_V4)
	if err != nil {
		return err
	}
	var gwIP net.IP
	for _, r := range routes {
		if r.Dst == nil && r.Gw != nil {
			gwIP = r.Gw.To4()
			break
		}
	}
	if gwIP == nil {
		return errors.New("no default gateway route")
	}
	cfg.GatewayIP = gwIP
	neighs, err := netlink.NeighList(link.Attrs().Index, netlink.FAMILY_V4)
	if err != nil {
		return err
	}
	for _, n := range neighs {
		if n.IP.Equal(gwIP) && len(n.HardwareAddr) == 6 {
			cfg.GatewayMAC = n.HardwareAddr
			return nil
		}
	}
	return fmt.Errorf("gateway %s MAC not in ARP cache yet", gwIP)
}

type linuxSender struct {
	conn *packet.Conn
}

func openRawSender(ifaceName string) (Sender, error) {
	ifi, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, err
	}
	c, err := packet.Listen(ifi, packet.Raw, unix.ETH_P_ARP, nil)
	if err != nil {
		return nil, err
	}
	return &linuxSender{conn: c}, nil
}

func (l *linuxSender) SendFrame(frame []byte) error {
	if len(frame) < 6 {
		return errors.New("frame too short")
	}
	_, err := l.conn.WriteTo(frame, &packet.Addr{HardwareAddr: frame[0:6]})
	return err
}

func (l *linuxSender) Close() error {
	if l.conn != nil {
		return l.conn.Close()
	}
	return nil
}
