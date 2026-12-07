package verdict

import (
	"fmt"
	"strings"

	"github.com/SaitejaGarlapati/vpn-leak-checker/internal/probe"
)

// Interface-name prefixes used by common VPN software.
var tunnelPrefixes = []string{
	"wg", "tun", "tap", "utun", "ppp", "ipsec", "nordlynx", "nordtun",
	"proton", "mullvad", "tailscale", "cscotun", "gpd",
}

// wireGuardMTU is the MTU wg-quick and most WireGuard-based VPN apps pick on a
// standard 1500-byte link. Physical adapters essentially never use it.
const wireGuardMTU = 1420

// Tunnel reports whether an interface looks like a VPN tunnel, and why.
//
// A name typical of VPN software, a point-to-point link, a missing MAC address
// or WireGuard's MTU each count on their own. Any other MTU below 1500 is only
// supporting evidence: cloud VMs (1460 on Google Cloud, for example) and PPPoE
// links (1492) use such MTUs without any VPN.
//
// None of this is proof: in WSL2's mirrored networking mode a WireGuard
// adapter appears as a generic "ethN" with a MAC address, and only its MTU
// gives it away. That is why leak verdicts rely on consistency between checks,
// and these hints only explain or soften a result.
func Tunnel(i probe.Iface) (looks bool, reasons []string) {
	name := strings.ToLower(i.Name)
	for _, p := range tunnelPrefixes {
		if strings.HasPrefix(name, p) {
			reasons = append(reasons, fmt.Sprintf("its name %q is typical of VPN software", i.Name))
			break
		}
	}
	if len(reasons) == 0 && strings.Contains(name, "vpn") {
		reasons = append(reasons, fmt.Sprintf("its name %q mentions a VPN", i.Name))
	}
	if i.PointToPoint {
		reasons = append(reasons, "it is a point-to-point link")
	}
	if !i.HasMAC && !i.Loopback {
		reasons = append(reasons, "it has no hardware (MAC) address")
	}
	if i.MTU == wireGuardMTU {
		reasons = append(reasons, fmt.Sprintf("its MTU is %d, WireGuard's default", wireGuardMTU))
	}
	looks = len(reasons) > 0
	if looks && i.MTU > 0 && i.MTU < 1500 && i.MTU != wireGuardMTU {
		reasons = append(reasons, fmt.Sprintf("its MTU is %d, below Ethernet's 1500", i.MTU))
	}
	return looks, reasons
}
