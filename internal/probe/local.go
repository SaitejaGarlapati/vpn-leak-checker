package probe

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
)

// ErrNoRoute means the OS has no route to a destination.
var ErrNoRoute = errors.New("no route")

// Local is the machine-local environment: routing, files and platform.
type Local interface {
	// Egress reports the interface and source address the OS would use to
	// reach target, without sending any traffic.
	Egress(target netip.Addr) (*Egress, error)
	ReadFile(path string) ([]byte, error)
	Platform() Platform
}

// System is the real Local implementation.
type System struct{}

// Egress uses the UDP connect trick: connecting a UDP socket makes the kernel
// choose a route and source address, but sends no packet. This works the same
// way on Linux, macOS and Windows, needs no privileges, and honors policy
// routing because the kernel itself makes the decision.
func (System) Egress(target netip.Addr) (*Egress, error) {
	target = target.Unmap()
	network := "udp4"
	if target.Is6() {
		network = "udp6"
	}
	conn, err := net.DialUDP(network, nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(target, 53)))
	if err != nil {
		return nil, fmt.Errorf("%w to %s: %v", ErrNoRoute, target, err)
	}
	defer conn.Close()

	local := conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
	iface, err := interfaceWithAddr(local)
	if err != nil {
		return nil, err
	}
	return &Egress{Target: target, Local: local, Iface: iface}, nil
}

func interfaceWithAddr(addr netip.Addr) (Iface, error) {
	want := addr.WithZone("")
	ifaces, err := net.Interfaces()
	if err != nil {
		return Iface{}, fmt.Errorf("listing interfaces: %w", err)
	}
	for _, ifc := range ifaces {
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if got, ok := netip.AddrFromSlice(ip); ok && got.Unmap() == want {
				return Iface{
					Name:         ifc.Name,
					MTU:          ifc.MTU,
					Loopback:     ifc.Flags&net.FlagLoopback != 0,
					PointToPoint: ifc.Flags&net.FlagPointToPoint != 0,
					HasMAC:       len(ifc.HardwareAddr) > 0,
				}, nil
			}
		}
	}
	return Iface{}, fmt.Errorf("no interface has address %s", addr)
}

// ReadFile reads a file from disk.
func (System) ReadFile(path string) ([]byte, error) { return os.ReadFile(path) }

// Platform reports the OS and whether it is WSL.
func (System) Platform() Platform {
	p := Platform{OS: runtime.GOOS}
	if p.OS == "linux" {
		if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
			s := strings.ToLower(string(b))
			p.WSL = strings.Contains(s, "microsoft") || strings.Contains(s, "wsl")
		}
	}
	return p
}
