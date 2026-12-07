// Package probe gathers raw facts about this machine's network path: which
// interfaces carry traffic, which DNS servers are configured, and what outside
// services observe. It performs all I/O and makes no judgements; deciding what
// the facts mean is the job of package verdict.
package probe

import (
	"context"
	"net/netip"
	"sync"
	"time"
)

// Iface describes a network interface.
type Iface struct {
	Name         string
	MTU          int
	Loopback     bool
	PointToPoint bool
	HasMAC       bool
}

// Egress is the route the OS would choose to reach Target.
type Egress struct {
	Target netip.Addr
	Local  netip.Addr // source address the OS picked
	Iface  Iface
}

// Route is the outcome of an egress lookup: exactly one of Egress and Err is set.
// Err wraps ErrNoRoute when the destination is unreachable.
type Route struct {
	Egress *Egress
	Err    error
}

// Platform identifies the operating system the tool runs on.
type Platform struct {
	OS  string // runtime.GOOS
	WSL bool   // Linux running under Windows Subsystem for Linux
}

// Nameserver is a configured DNS server and the route queries to it would take.
type Nameserver struct {
	Addr  netip.Addr
	Via   string // the local forwarder this was discovered through, e.g. "systemd-resolved"
	Route Route
}

// DNSConfig is the system's DNS client configuration.
type DNSConfig struct {
	Supported bool // false where the platform has no resolv.conf (Windows)
	Path      string
	Servers   []Nameserver
	Search    []string
	Err       error
}

// Exit is the public address the internet sees, as reported by an IP-echo service.
type Exit struct {
	IP          netip.Addr
	Org         string
	City        string
	Country     string
	MullvadExit bool
}

// ExitResult is the outcome of an exit lookup for one address family.
type ExitResult struct {
	Exit *Exit
	// Unreachable means no connection could be established over this address
	// family at all; Err then holds the reason. For IPv6 this is the normal
	// state of an IPv4-only network, not a failure.
	Unreachable bool
	Err         error
}

// Resolver is a DNS resolver observed performing lookups on our behalf.
type Resolver struct {
	IP      netip.Addr
	ASN     string
	Org     string
	Country string
}

// DNSLeakResult is the outcome of a DNS leak test.
type DNSLeakResult struct {
	Resolvers []Resolver
	// Exit is the address the test server saw our HTTPS request come from,
	// described by the same IP database as the resolvers. Comparing like with
	// like (ASN to ASN) is more reliable than comparing names across services.
	Exit *Resolver
	Err  error
}

// Facts is everything a run observed.
type Facts struct {
	Time      time.Time
	Platform  Platform
	Route4    Route
	Route6    Route
	DNS       DNSConfig
	Remote    bool // whether remote probes ran
	Exit4     ExitResult
	Exit6     ExitResult
	DNSLeak   DNSLeakResult
	Contacted []string // hosts contacted by remote probes
}

// ExitLookup reports the public address for an address family (4 or 6).
type ExitLookup interface {
	Lookup(ctx context.Context, family int) ExitResult
	Hosts() []string
}

// DNSLeakTest discovers which resolvers perform lookups for this machine.
type DNSLeakTest interface {
	Run(ctx context.Context) DNSLeakResult
	Hosts() []string
}

// Deps are the probe implementations Gather uses; tests substitute fakes.
type Deps struct {
	Local   Local
	Exit    ExitLookup
	DNSLeak DNSLeakTest
}

// Options control what Gather does.
type Options struct {
	Remote      bool // contact outside services
	SkipDNSLeak bool // with Remote, skip the DNS leak test
}

// Well-known public destinations used to ask the OS which route it would pick.
// No packets are sent to them.
var (
	probeV4 = netip.MustParseAddr("1.1.1.1")
	probeV6 = netip.MustParseAddr("2606:4700:4700::1111")
)

// Gather collects facts. Local probes always run; remote probes run
// concurrently when o.Remote is set.
func Gather(ctx context.Context, d Deps, o Options) Facts {
	f := Facts{
		Time:     time.Now(),
		Platform: d.Local.Platform(),
		Remote:   o.Remote,
	}
	f.Route4 = routeTo(d.Local, probeV4)
	f.Route6 = routeTo(d.Local, probeV6)
	f.DNS = gatherDNSConfig(d.Local, f.Platform)
	if !o.Remote {
		return f
	}

	f.Contacted = append(f.Contacted, d.Exit.Hosts()...)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); f.Exit4 = d.Exit.Lookup(ctx, 4) }()
	go func() { defer wg.Done(); f.Exit6 = d.Exit.Lookup(ctx, 6) }()
	if !o.SkipDNSLeak {
		f.Contacted = append(f.Contacted, d.DNSLeak.Hosts()...)
		wg.Add(1)
		go func() { defer wg.Done(); f.DNSLeak = d.DNSLeak.Run(ctx) }()
	}
	wg.Wait()
	return f
}

func routeTo(l Local, target netip.Addr) Route {
	eg, err := l.Egress(target)
	if err != nil {
		return Route{Err: err}
	}
	return Route{Egress: eg}
}
