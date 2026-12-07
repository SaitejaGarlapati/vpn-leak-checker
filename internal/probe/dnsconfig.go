package probe

import (
	"net/netip"
	"strings"
)

const (
	resolvConfPath = "/etc/resolv.conf"
	// systemd-resolved lists its real upstream servers here.
	resolvedUpstreamPath = "/run/systemd/resolve/resolv.conf"
)

// systemd-resolved's stub listeners.
var resolvedStubs = map[netip.Addr]bool{
	netip.MustParseAddr("127.0.0.53"): true,
	netip.MustParseAddr("127.0.0.54"): true,
}

// ResolvConf is the subset of resolv.conf(5) that matters for leak checks.
type ResolvConf struct {
	Nameservers []netip.Addr
	Search      []string
}

// ParseResolvConf parses resolv.conf content, ignoring anything it doesn't
// understand. As in the C library, the last "search" or "domain" line wins.
func ParseResolvConf(data []byte) ResolvConf {
	var rc ResolvConf
	for _, line := range strings.Split(string(data), "\n") {
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "nameserver":
			if a, err := netip.ParseAddr(fields[1]); err == nil {
				rc.Nameservers = append(rc.Nameservers, a)
			}
		case "search", "domain":
			rc.Search = nil
			for _, d := range fields[1:] {
				if d != "." {
					rc.Search = append(rc.Search, strings.TrimSuffix(d, "."))
				}
			}
			if fields[0] == "domain" && len(rc.Search) > 1 {
				rc.Search = rc.Search[:1]
			}
		}
	}
	return rc
}

func gatherDNSConfig(l Local, p Platform) DNSConfig {
	if p.OS == "windows" {
		return DNSConfig{}
	}
	cfg := DNSConfig{Supported: true, Path: resolvConfPath}
	data, err := l.ReadFile(resolvConfPath)
	if err != nil {
		cfg.Err = err
		return cfg
	}
	rc := ParseResolvConf(data)
	cfg.Search = rc.Search

	seen := map[netip.Addr]bool{}
	add := func(addr netip.Addr, via string) {
		if seen[addr] {
			return
		}
		seen[addr] = true
		cfg.Servers = append(cfg.Servers, Nameserver{Addr: addr, Via: via, Route: routeTo(l, addr)})
	}
	for _, ns := range rc.Nameservers {
		// The stub only forwards; judge the servers it forwards to.
		if resolvedStubs[ns] {
			if up, err := l.ReadFile(resolvedUpstreamPath); err == nil {
				if ups := ParseResolvConf(up).Nameservers; len(ups) > 0 {
					for _, u := range ups {
						add(u, "systemd-resolved")
					}
					continue
				}
			}
		}
		add(ns, "")
	}
	return cfg
}
