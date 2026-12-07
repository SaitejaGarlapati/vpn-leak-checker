package main

import (
	"bytes"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/SaitejaGarlapati/vpn-leak-checker/internal/baseline"
	"github.com/SaitejaGarlapati/vpn-leak-checker/internal/probe"
	"github.com/SaitejaGarlapati/vpn-leak-checker/internal/report"
	"github.com/SaitejaGarlapati/vpn-leak-checker/internal/verdict"
)

const readmePath = "../../README.md"

// readmeExample renders the README's sample run, an IPv4-only WireGuard tunnel
// whose IPv6 traffic goes straight to the ISP, through the real evaluator and
// renderer.
func readmeExample(t *testing.T) string {
	t.Helper()
	wg0 := probe.Iface{Name: "wg0", MTU: 1420, PointToPoint: true}
	eth0 := probe.Iface{Name: "eth0", MTU: 1500, HasMAC: true}
	via := func(i probe.Iface) probe.Route { return probe.Route{Egress: &probe.Egress{Iface: i}} }
	addr := netip.MustParseAddr

	var resolvers []probe.Resolver
	for _, ip := range []string{"198.51.100.53", "198.51.100.54", "198.51.100.55", "198.51.100.56"} {
		resolvers = append(resolvers, probe.Resolver{IP: addr(ip), ASN: "AS64500 Example VPN Hosting", Org: "Example VPN Hosting", Country: "NL"})
	}
	facts := probe.Facts{
		Platform: probe.Platform{OS: "linux"},
		Route4:   via(wg0),
		Route6:   via(eth0),
		DNS: probe.DNSConfig{Supported: true, Path: "/etc/resolv.conf",
			Servers: []probe.Nameserver{{Addr: addr("10.64.0.1"), Route: via(wg0)}}},
		Remote:  true,
		Exit4:   probe.ExitResult{Exit: &probe.Exit{IP: addr("203.0.113.7"), Org: "Example VPN Hosting", City: "Amsterdam", Country: "Netherlands"}},
		Exit6:   probe.ExitResult{Exit: &probe.Exit{IP: addr("2001:db8:aaaa:1::99"), Org: "Acme Broadband", Country: "United States"}},
		DNSLeak: probe.DNSLeakResult{Resolvers: resolvers},
	}
	facts.Contacted = append(probe.Mullvad{}.Hosts(), probe.BashWS{}.Hosts()...)
	isp := &baseline.Baseline{Orgs: []string{"Acme Broadband"}, IPv4: "192.0.2.10", IPv6: "2001:db8:aaaa:1::10"}

	results := verdict.Evaluate(facts, isp, verdict.Options{})
	var buf bytes.Buffer
	if err := report.Text(&buf, results, verdict.Summarize(results, false), report.Meta{Version: "v0.1.0", Contacted: facts.Contacted}, false); err != nil {
		t.Fatal(err)
	}
	return "$ vpnleak\n" + buf.String()
}

// TestReadmeExampleIsReal keeps the README honest: its sample output must be
// exactly what the tool prints. Regenerate it with:
//
//	UPDATE_README=1 go test ./cmd/vpnleak -run TestReadmeExampleIsReal
func TestReadmeExampleIsReal(t *testing.T) {
	data, err := os.ReadFile(readmePath)
	if err != nil {
		t.Fatal(err)
	}
	// Tolerate Windows line endings, in case a checkout or editor added them.
	readme := strings.ReplaceAll(string(data), "\r\n", "\n")
	const open = "```\n$ vpnleak\n"
	start := strings.Index(readme, open)
	if start < 0 {
		t.Fatal("README has no example block starting with \"$ vpnleak\"")
	}
	start += len("```\n")
	end := strings.Index(readme[start:], "```")
	if end < 0 {
		t.Fatal("README example block is not closed")
	}
	end += start

	want := readmeExample(t)
	if readme[start:end] == want {
		return
	}
	if os.Getenv("UPDATE_README") != "" {
		if err := os.WriteFile(readmePath, []byte(readme[:start]+want+readme[end:]), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Log("README example updated")
		return
	}
	t.Errorf("README example is out of date; run with UPDATE_README=1 to regenerate. Real output:\n%s", want)
}
