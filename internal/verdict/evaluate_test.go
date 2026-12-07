package verdict

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/SaitejaGarlapati/vpn-leak-checker/internal/baseline"
	"github.com/SaitejaGarlapati/vpn-leak-checker/internal/probe"
)

// Fixtures. All addresses come from documentation ranges (RFC 5737, RFC 3849).
var (
	wg0  = probe.Iface{Name: "wg0", MTU: 1420, PointToPoint: true}
	eth0 = probe.Iface{Name: "eth0", MTU: 1500, HasMAC: true}
	lo   = probe.Iface{Name: "lo", MTU: 65536, Loopback: true}
	// WSL2 mirrored networking: the VPN adapter looks like plain Ethernet.
	wslVPN = probe.Iface{Name: "eth1", MTU: 1420, HasMAC: true}

	isp = &baseline.Baseline{Orgs: []string{"Acme Broadband"}, IPv4: "192.0.2.10", IPv6: "2001:db8:aaaa:1::10"}
)

func via(i probe.Iface) probe.Route { return probe.Route{Egress: &probe.Egress{Iface: i}} }

func noRoute() probe.Route {
	return probe.Route{Err: fmt.Errorf("%w: network is unreachable", probe.ErrNoRoute)}
}

func ns(addr string, r probe.Route) probe.Nameserver {
	return probe.Nameserver{Addr: netip.MustParseAddr(addr), Route: r}
}

func exit(ip, org string) probe.ExitResult {
	return probe.ExitResult{Exit: &probe.Exit{IP: netip.MustParseAddr(ip), Org: org, City: "Amsterdam", Country: "Netherlands"}}
}

func unreachable() probe.ExitResult {
	return probe.ExitResult{Unreachable: true, Err: errors.New("connect: network is unreachable")}
}

func resolvers(org string, ips ...string) []probe.Resolver {
	var rs []probe.Resolver
	for _, ip := range ips {
		rs = append(rs, probe.Resolver{IP: netip.MustParseAddr(ip), Org: org, ASN: "AS64500 " + org, Country: "NL"})
	}
	return rs
}

// healthy is a correctly configured WireGuard VPN on an IPv4-only tunnel.
func healthy() probe.Facts {
	return probe.Facts{
		Platform: probe.Platform{OS: "linux"},
		Route4:   via(wg0),
		Route6:   noRoute(),
		DNS: probe.DNSConfig{Supported: true, Path: "/etc/resolv.conf",
			Servers: []probe.Nameserver{ns("10.64.0.1", via(wg0))}},
		Remote:  true,
		Exit4:   exit("203.0.113.7", "Example Hosting Ltd"),
		Exit6:   unreachable(),
		DNSLeak: probe.DNSLeakResult{Resolvers: resolvers("EXAMPLE HOSTING LIMITED", "198.51.100.53", "198.51.100.54")},
	}
}

func statuses(rs []Result) map[string]Status {
	m := map[string]Status{}
	for _, r := range rs {
		m[r.ID] = r.Status
	}
	return m
}

func find(t *testing.T, rs []Result, id string) Result {
	t.Helper()
	for _, r := range rs {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("no result %q", id)
	return Result{}
}

func TestScenarios(t *testing.T) {
	cases := []struct {
		name     string
		facts    func() probe.Facts
		baseline *baseline.Baseline
		opts     Options
		want     map[string]Status
		verdict  string
	}{
		{
			name:  "healthy VPN, no baseline",
			facts: healthy,
			want: map[string]Status{"ipv4-route": Pass, "ipv6-route": Pass, "dns-servers": Pass,
				"ipv4-exit": Info, "ipv6-exit": Pass, "dns-leak": Pass},
			verdict: "clean",
		},
		{
			name:     "healthy VPN with baseline",
			facts:    healthy,
			baseline: isp,
			want:     map[string]Status{"ipv4-exit": Pass, "ipv6-exit": Pass, "dns-leak": Pass},
			verdict:  "clean",
		},
		{
			name: "VPN off: everything goes through the ISP",
			facts: func() probe.Facts {
				f := healthy()
				f.Route4 = via(eth0)
				f.DNS.Servers = []probe.Nameserver{ns("192.168.1.1", via(eth0))}
				f.Exit4 = exit("192.0.2.10", "Acme Broadband, Inc.")
				f.DNSLeak.Resolvers = resolvers("Acme Broadband", "192.0.2.53")
				return f
			},
			baseline: isp,
			want:     map[string]Status{"ipv4-route": Warn, "dns-servers": Pass, "ipv4-exit": Fail, "dns-leak": Fail},
			verdict:  "leak",
		},
		{
			name: "IPv6 bypasses an IPv4-only tunnel",
			facts: func() probe.Facts {
				f := healthy()
				f.Route6 = via(eth0)
				f.Exit6 = exit("2001:db8:aaaa:1::99", "Acme Broadband")
				return f
			},
			want:    map[string]Status{"ipv6-route": Fail, "ipv6-exit": Fail},
			verdict: "leak",
		},
		{
			name: "IPv6 tunneled too",
			facts: func() probe.Facts {
				f := healthy()
				f.Route6 = via(wg0)
				f.Exit6 = exit("2001:db8:bbbb::7", "Example Hosting Limited")
				return f
			},
			baseline: isp,
			want:     map[string]Status{"ipv6-route": Pass, "ipv6-exit": Pass},
			verdict:  "clean",
		},
		{
			name: "IPv6 exits elsewhere, but the baseline proves it isn't the ISP",
			facts: func() probe.Facts {
				f := healthy()
				f.Route6 = via(wg0)
				f.Exit6 = exit("2001:db8:cccc::7", "Other Transit GmbH")
				return f
			},
			baseline: isp,
			want:     map[string]Status{"ipv6-exit": Warn},
			verdict:  "warnings",
		},
		{
			name: "unknown IPv4 route: DNS servers can't be compared",
			facts: func() probe.Facts {
				f := healthy()
				f.Route4 = probe.Route{Err: errors.New("no interface has address 192.168.1.2")}
				return f
			},
			want:    map[string]Status{"ipv4-route": Error, "dns-servers": Info},
			verdict: "incomplete",
		},
		{
			name: "DNS goes to the LAN router outside the tunnel",
			facts: func() probe.Facts {
				f := healthy()
				f.DNS.Servers = append(f.DNS.Servers, ns("192.168.1.1", via(eth0)))
				return f
			},
			want:    map[string]Status{"dns-servers": Fail},
			verdict: "leak",
		},
		{
			name: "WSL mirrored networking with DNS tunneling",
			facts: func() probe.Facts {
				f := healthy()
				f.Platform.WSL = true
				f.Route4 = via(wslVPN)
				f.DNS.Servers = []probe.Nameserver{ns("10.255.255.254", via(lo))}
				f.DNS.Search = []string{"home.example"}
				return f
			},
			want:    map[string]Status{"ipv4-route": Pass, "dns-servers": Info, "dns-leak": Pass},
			verdict: "clean",
		},
		{
			name: "DNS answered by a third-party resolver",
			facts: func() probe.Facts {
				f := healthy()
				f.DNSLeak.Resolvers = resolvers("Cloudflare, Inc.", "198.51.100.1")
				return f
			},
			want:    map[string]Status{"dns-leak": Warn},
			verdict: "warnings",
		},
		{
			name: "explicit --vpn-iface that traffic doesn't use",
			facts: func() probe.Facts {
				f := healthy()
				f.Route4 = via(eth0)
				return f
			},
			opts:    Options{VPNIface: "wg0"},
			want:    map[string]Status{"ipv4-route": Fail, "dns-servers": Pass},
			verdict: "leak",
		},
		{
			name: "explicit --vpn-iface for an unrecognizable adapter",
			facts: func() probe.Facts {
				f := healthy()
				f.Route4 = via(eth0)
				f.DNS.Servers = []probe.Nameserver{ns("10.64.0.1", via(eth0))}
				return f
			},
			opts:    Options{VPNIface: "eth0"},
			want:    map[string]Status{"ipv4-route": Pass, "dns-servers": Pass},
			verdict: "clean",
		},
		{
			name: "--vpn-iface: IPv6 through the tunnel",
			facts: func() probe.Facts {
				f := healthy()
				f.Route6 = via(wg0)
				return f
			},
			opts:    Options{VPNIface: "wg0"},
			want:    map[string]Status{"ipv4-route": Pass, "ipv6-route": Pass},
			verdict: "clean",
		},
		{
			name: "--vpn-iface: IPv6 outside the tunnel",
			facts: func() probe.Facts {
				f := healthy()
				f.Route6 = via(eth0)
				return f
			},
			opts:    Options{VPNIface: "wg0"},
			want:    map[string]Status{"ipv6-route": Fail},
			verdict: "leak",
		},
		{
			name: "Google Cloud VM without a VPN isn't mistaken for a tunnel",
			facts: func() probe.Facts {
				f := healthy()
				f.Route4 = via(probe.Iface{Name: "ens4", MTU: 1460, HasMAC: true})
				return f
			},
			want: map[string]Status{"ipv4-route": Warn},
		},
		{
			name: "offline",
			facts: func() probe.Facts {
				f := healthy()
				f.Remote = false
				f.Exit4, f.Exit6, f.DNSLeak = probe.ExitResult{}, probe.ExitResult{}, probe.DNSLeakResult{}
				return f
			},
			want:    map[string]Status{"ipv4-exit": Skip, "ipv6-exit": Skip, "dns-leak": Skip},
			verdict: "clean",
		},
		{
			name: "remote service down",
			facts: func() probe.Facts {
				f := healthy()
				f.Exit4 = probe.ExitResult{Err: errors.New("HTTP 502")}
				f.DNSLeak = probe.DNSLeakResult{Err: errors.New("timeout")}
				return f
			},
			want:    map[string]Status{"ipv4-exit": Error, "dns-leak": Error},
			verdict: "incomplete",
		},
		{
			name: "exit lookup failed, so DNS can only be described",
			facts: func() probe.Facts {
				f := healthy()
				f.Exit4 = probe.ExitResult{Err: errors.New("HTTP 502")}
				return f
			},
			want:    map[string]Status{"ipv4-exit": Error, "dns-leak": Info},
			verdict: "incomplete",
		},
		{
			name: "offline machine",
			facts: func() probe.Facts {
				f := healthy()
				f.Route4 = noRoute()
				return f
			},
			want:    map[string]Status{"ipv4-route": Error},
			verdict: "incomplete",
		},
		{
			name: "Windows has no resolv.conf",
			facts: func() probe.Facts {
				f := healthy()
				f.Platform.OS = "windows"
				f.DNS = probe.DNSConfig{}
				return f
			},
			want:    map[string]Status{"dns-servers": Skip},
			verdict: "clean",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rs := Evaluate(c.facts(), c.baseline, c.opts)
			if len(rs) != 6 {
				t.Fatalf("got %d results, want 6", len(rs))
			}
			got := statuses(rs)
			for id, want := range c.want {
				if got[id] != want {
					t.Errorf("%s = %s, want %s (%s)", id, got[id], want, find(t, rs, id).Summary)
				}
			}
			if v := Summarize(rs, false).Verdict; c.verdict != "" && v != c.verdict {
				t.Errorf("verdict = %s, want %s", v, c.verdict)
			}
		})
	}
}

func TestWSLExplanation(t *testing.T) {
	f := healthy()
	f.Platform.WSL = true
	f.DNS.Servers = []probe.Nameserver{ns("10.255.255.254", via(lo))}
	r := find(t, Evaluate(f, nil, Options{}), "dns-servers")
	if !strings.Contains(strings.Join(r.Details, "\n"), "WSL's DNS proxy") {
		t.Errorf("details don't explain WSL: %q", r.Details)
	}
}

func TestSystemdUpstreamIsLabeled(t *testing.T) {
	f := healthy()
	f.DNS.Servers[0].Via = "systemd-resolved"
	r := find(t, Evaluate(f, nil, Options{}), "dns-servers")
	if !strings.Contains(r.Details[0], "upstream of systemd-resolved") {
		t.Errorf("details = %q", r.Details)
	}
}

func TestRedact(t *testing.T) {
	f := healthy()
	f.DNS.Search = []string{"home.example"}
	f.Exit6 = exit("2001:db8:bbbb::7", "Example Hosting Ltd")
	render := func(f probe.Facts, b *baseline.Baseline) string {
		var all strings.Builder
		for _, r := range Evaluate(f, b, Options{Redact: true}) {
			all.WriteString(r.Summary + "\n" + strings.Join(r.Details, "\n") + "\n")
		}
		return all.String()
	}

	out := render(f, isp)
	for _, secret := range []string{"203.0.113.7", "198.51.100.53", "2001:db8:bbbb::7", "home.example", "Amsterdam", "Acme"} {
		if strings.Contains(out, secret) {
			t.Errorf("redacted output contains %q:\n%s", secret, out)
		}
	}
	for _, kept := range []string{"203.0.x.x", "2001:db8:x:x:x:x:x:x", "10.64.0.1", "Example Hosting Ltd", "Netherlands", "not your ISP."} {
		if !strings.Contains(out, kept) {
			t.Errorf("redacted output lacks %q:\n%s", kept, out)
		}
	}

	// A leak to the ISP: the ISP must be described without being named.
	f.Exit4 = exit("192.0.2.10", "Acme Broadband")
	f.DNSLeak.Resolvers = resolvers("Acme Broadband", "192.0.2.53")
	out = render(f, isp)
	if strings.Contains(out, "Acme") || strings.Contains(out, "AS64500") {
		t.Errorf("redacted leak output names the ISP:\n%s", out)
	}
	if !strings.Contains(out, "which is your own ISP") || !strings.Contains(out, "your ISP (NL), 1 resolver") {
		t.Errorf("redacted leak output doesn't explain the leak:\n%s", out)
	}
}

func TestDNSLeakComparesASNsFromTheSameDatabase(t *testing.T) {
	// The two services name the same network completely differently; only
	// the ASN reported by the DNS test itself shows they're the same.
	f := healthy()
	f.Exit4 = exit("203.0.113.7", "Example Hosting Ltd")
	f.DNSLeak = probe.DNSLeakResult{
		Exit:      &probe.Resolver{IP: netip.MustParseAddr("203.0.113.7"), ASN: "AS64511 Totally Different Name", Org: "Totally Different Name"},
		Resolvers: []probe.Resolver{{IP: netip.MustParseAddr("203.0.113.53"), ASN: "AS64511 Totally Different Name", Org: "Totally Different Name"}},
	}
	if r := find(t, Evaluate(f, nil, Options{}), "dns-leak"); r.Status != Pass {
		t.Errorf("same ASN: status = %s (%s), want pass", r.Status, r.Summary)
	}

	// If the DNS test saw a different exit than the IPv4 one (for example an
	// IPv6 exit on another network), its ASN isn't trusted.
	f.DNSLeak.Exit.IP = netip.MustParseAddr("2001:db8:aaaa:1::99")
	if r := find(t, Evaluate(f, nil, Options{}), "dns-leak"); r.Status != Warn {
		t.Errorf("untrusted ASN: status = %s (%s), want warn", r.Status, r.Summary)
	}

	// With the exit lookups down, the DNS test's own exit is still a reference.
	f.Exit4 = probe.ExitResult{Err: errors.New("HTTP 502")}
	f.Exit6 = unreachable()
	f.DNSLeak.Exit.IP = netip.MustParseAddr("203.0.113.7")
	if r := find(t, Evaluate(f, nil, Options{}), "dns-leak"); r.Status != Pass {
		t.Errorf("exit lookups down: status = %s (%s), want pass", r.Status, r.Summary)
	}
}

func TestDNSLeakGroupsResolvers(t *testing.T) {
	f := healthy()
	f.DNSLeak.Resolvers = append(resolvers("Example Hosting Ltd", "198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4"),
		resolvers("Cloudflare, Inc.", "198.51.100.200")...)
	r := find(t, Evaluate(f, nil, Options{}), "dns-leak")
	if r.Status != Warn {
		t.Fatalf("status = %s", r.Status)
	}
	if !strings.Contains(r.Details[0], "4 resolvers") || !strings.Contains(r.Details[0], "+1 more") ||
		!strings.Contains(r.Details[0], "[same network as your exit]") || !strings.Contains(r.Details[0], "AS64500") {
		t.Errorf("first group = %q", r.Details[0])
	}
	if !strings.Contains(r.Details[1], "[third party]") {
		t.Errorf("second group = %q", r.Details[1])
	}
}

func TestSummarize(t *testing.T) {
	mk := func(ss ...Status) []Result {
		var rs []Result
		for _, s := range ss {
			rs = append(rs, Result{Status: s})
		}
		return rs
	}
	cases := []struct {
		rs      []Result
		strict  bool
		verdict string
		code    int
	}{
		{mk(Pass, Info), false, "clean", 0},
		{mk(Pass, Warn), false, "warnings", 0},
		{mk(Pass, Warn), true, "warnings", 1},
		{mk(Pass, Error), false, "incomplete", 2},
		{mk(Fail, Error, Warn), false, "leak", 1}, // a leak wins over an error
	}
	for _, c := range cases {
		o := Summarize(c.rs, c.strict)
		if o.Verdict != c.verdict || o.ExitCode != c.code {
			t.Errorf("Summarize(%v, strict=%v) = %+v, want %s/%d", c.rs, c.strict, o, c.verdict, c.code)
		}
	}
	if h := Summarize(mk(Pass, Skip, Skip), false).Headline; h != "No leaks detected (2 checks skipped)." {
		t.Errorf("headline = %q", h)
	}
}

func TestTunnel(t *testing.T) {
	cases := []struct {
		name  string
		iface probe.Iface
		want  bool
	}{
		{"wireguard", wg0, true},
		{"WSL mirrored WireGuard: only the MTU gives it away", wslVPN, true},
		{"plain ethernet", eth0, false},
		{"macOS utun", probe.Iface{Name: "utun3", MTU: 1500}, true},
		{"named VPN adapter", probe.Iface{Name: "ProtonVPN", MTU: 1500, HasMAC: true}, true},
		{"wifi", probe.Iface{Name: "en0", MTU: 1500, HasMAC: true}, false},
		{"Google Cloud VM, MTU 1460", probe.Iface{Name: "ens4", MTU: 1460, HasMAC: true}, false},
		{"PPPoE-sized MTU on an ethernet NIC", probe.Iface{Name: "eth0", MTU: 1492, HasMAC: true}, false},
		{"loopback", lo, false},
	}
	for _, c := range cases {
		looks, reasons := Tunnel(c.iface)
		if looks != c.want {
			t.Errorf("%s: Tunnel = %v %q, want %v", c.name, looks, reasons, c.want)
		}
		if looks != (len(reasons) > 0) {
			t.Errorf("%s: looks=%v but %d reasons", c.name, looks, len(reasons))
		}
	}
	// A low MTU is still mentioned as supporting evidence next to a real hint.
	_, reasons := Tunnel(probe.Iface{Name: "tun0", MTU: 1400})
	if !strings.Contains(strings.Join(reasons, "; "), "MTU is 1400") {
		t.Errorf("reasons = %q, want the MTU mentioned", reasons)
	}
}

func TestFormatIP(t *testing.T) {
	cases := map[string]string{
		"203.0.113.7":         "203.0.x.x",
		"2001:db8:bbbb::7":    "2001:db8:x:x:x:x:x:x",
		"10.64.0.1":           "10.64.0.1",      // private: kept
		"100.64.1.1":          "100.64.1.1",     // CGNAT: kept
		"127.0.0.53":          "127.0.0.53",     // loopback: kept
		"::ffff:203.0.113.7":  "203.0.x.x",      // mapped: unmapped first
		"fd00::1":             "fd00::1",        // ULA: kept
		"fe80::1":             "fe80::1",        // link-local: kept
		"10.255.255.254":      "10.255.255.254", // WSL proxy: kept
		"198.51.100.200":      "198.51.x.x",
		"2001:db8:aaaa:1::10": "2001:db8:x:x:x:x:x:x",
	}
	for in, want := range cases {
		if got := FormatIP(netip.MustParseAddr(in), true); got != want {
			t.Errorf("FormatIP(%s) = %s, want %s", in, got, want)
		}
	}
	if got := FormatIP(netip.MustParseAddr("203.0.113.7"), false); got != "203.0.113.7" {
		t.Errorf("unredacted = %s", got)
	}
}
