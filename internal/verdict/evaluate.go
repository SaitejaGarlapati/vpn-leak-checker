package verdict

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/SaitejaGarlapati/vpn-leak-checker/internal/baseline"
	"github.com/SaitejaGarlapati/vpn-leak-checker/internal/orgname"
	"github.com/SaitejaGarlapati/vpn-leak-checker/internal/probe"
)

// Options tune how facts are judged and presented.
type Options struct {
	// VPNIface, if set, is the interface all traffic must leave through.
	VPNIface string
	// Redact hides what identifies you, so output can be shared: public IP
	// addresses, cities, DNS search domains, and any network the baseline
	// identifies as your ISP.
	Redact bool
}

const (
	ipv6Advice  = "Turn on your VPN's IPv6 leak protection, or disable IPv6 while connected."
	dnsAdvice   = "Use your VPN's DNS servers, or turn on its DNS leak protection."
	baselineTip = `Run "vpnleak baseline" once with the VPN off, so this check can tell your ISP apart from your VPN.`
)

// Evaluate judges the facts. Results always come back in the same order:
// three local checks, then three remote ones.
func Evaluate(f probe.Facts, b *baseline.Baseline, o Options) []Result {
	e := evaluator{f: f, b: b, o: o}
	return []Result{
		e.ipv4Route(),
		e.ipv6Route(),
		e.dnsServers(),
		e.ipv4Exit(),
		e.ipv6Exit(),
		e.dnsLeak(),
	}
}

type evaluator struct {
	f probe.Facts
	b *baseline.Baseline
	o Options
}

func (e evaluator) ip(a netip.Addr) string { return FormatIP(a, e.o.Redact) }

// --- local checks -----------------------------------------------------------

func (e evaluator) ipv4Route() Result {
	r := Result{ID: "ipv4-route", Title: "IPv4 route"}
	rt := e.f.Route4
	if rt.Err != nil || rt.Egress == nil {
		return r.set(Error, "No IPv4 route to the internet. Are you online?", errText(rt.Err))
	}
	name := rt.Egress.Iface.Name
	if e.o.VPNIface != "" {
		if name == e.o.VPNIface {
			return r.set(Pass, fmt.Sprintf("IPv4 traffic leaves via %s, your VPN interface.", name))
		}
		return r.set(Fail, fmt.Sprintf("IPv4 traffic leaves via %s, not your VPN interface %s.", name, e.o.VPNIface),
			"The VPN is disconnected, or it isn't routing all traffic.")
	}
	if looks, reasons := Tunnel(rt.Egress.Iface); looks {
		return r.set(Pass, fmt.Sprintf("IPv4 traffic leaves via %s, which looks like a VPN tunnel.", name), reasons...)
	}
	return r.set(Warn, fmt.Sprintf("IPv4 traffic leaves via %s, which looks like a regular network adapter.", name),
		"If your VPN is connected, traffic may be bypassing it.",
		"If the VPN uses an interface this tool doesn't recognize, name it with --vpn-iface.")
}

func (e evaluator) ipv6Route() Result {
	r := Result{ID: "ipv6-route", Title: "IPv6 route"}
	rt := e.f.Route6
	if errors.Is(rt.Err, probe.ErrNoRoute) {
		return r.set(Pass, "No IPv6 route to the internet, so IPv6 traffic can't bypass the VPN.")
	}
	if rt.Err != nil || rt.Egress == nil {
		return r.set(Error, "Couldn't determine the IPv6 route.", errText(rt.Err))
	}
	name := rt.Egress.Iface.Name
	v4 := e.f.Route4.Egress
	switch {
	case e.o.VPNIface != "" && name == e.o.VPNIface:
		return r.set(Pass, fmt.Sprintf("IPv6 traffic leaves via %s, your VPN interface.", name))
	case e.o.VPNIface != "":
		return r.set(Fail, fmt.Sprintf("IPv6 traffic leaves via %s, not your VPN interface %s.", name, e.o.VPNIface), ipv6Advice)
	case v4 != nil && v4.Iface.Name == name:
		return r.set(Pass, fmt.Sprintf("IPv6 traffic leaves via %s, the same interface as IPv4.", name))
	}
	if looks, reasons := Tunnel(rt.Egress.Iface); looks {
		return r.set(Pass, fmt.Sprintf("IPv6 traffic leaves via %s, which looks like a VPN tunnel.", name), reasons...)
	}
	if v4 != nil {
		return r.set(Fail, fmt.Sprintf("IPv6 traffic leaves via %s while IPv4 uses %s, so IPv6 bypasses the VPN.", name, v4.Iface.Name), ipv6Advice)
	}
	return r.set(Warn, fmt.Sprintf("IPv6 traffic leaves via %s, which looks like a regular network adapter.", name))
}

func (e evaluator) dnsServers() Result {
	r := Result{ID: "dns-servers", Title: "DNS servers"}
	c := e.f.DNS
	if !c.Supported {
		return r.set(Skip, fmt.Sprintf("Reading DNS settings isn't supported on %s yet; the DNS leak test still runs.", e.f.Platform.OS))
	}
	if c.Err != nil {
		return r.set(Error, "Couldn't read "+c.Path+".", c.Err.Error())
	}
	if len(c.Servers) == 0 {
		return r.set(Warn, "No nameservers are configured in "+c.Path+".")
	}

	// DNS should take the same path as the rest of your traffic.
	want := e.o.VPNIface
	if want == "" && e.f.Route4.Egress != nil {
		want = e.f.Route4.Egress.Iface.Name
	}

	var details []string
	var direct, opaque int
	outside := map[string]bool{}
	for _, ns := range c.Servers {
		label := e.ip(ns.Addr)
		if ns.Via != "" {
			label += " (upstream of " + ns.Via + ")"
		}
		switch eg := ns.Route.Egress; {
		case ns.Route.Err != nil || eg == nil:
			opaque++
			details = append(details, label+": no route to it ("+errText(ns.Route.Err)+")")
		case eg.Iface.Loopback && e.f.Platform.WSL && !ns.Addr.IsLoopback():
			opaque++
			details = append(details, label+": WSL's DNS proxy, so Windows resolves these queries outside Linux's routing")
		case eg.Iface.Loopback:
			opaque++
			details = append(details, label+": a local resolver; where it forwards queries isn't visible from here")
		case want != "" && eg.Iface.Name != want:
			outside[eg.Iface.Name] = true
			details = append(details, fmt.Sprintf("%s: reached via %s, outside the VPN", label, eg.Iface.Name))
		default:
			direct++
			details = append(details, fmt.Sprintf("%s: reached via %s", label, eg.Iface.Name))
		}
	}
	if len(c.Search) > 0 {
		domains := strings.Join(c.Search, ", ")
		if e.o.Redact {
			domains = "(redacted)"
		}
		details = append(details, fmt.Sprintf("Search domain %s is appended to single-word names, so your DNS provider learns it.", domains))
	}

	switch {
	case len(outside) > 0:
		return r.set(Fail, fmt.Sprintf("%d of %d nameservers are reached outside the VPN, via %s.",
			len(c.Servers)-direct-opaque, len(c.Servers), joinSorted(outside)), append(details, dnsAdvice)...)
	case opaque > 0:
		return r.set(Info, "Where these nameservers send queries isn't visible locally; the DNS leak test checks the real path.", details...)
	case want == "":
		return r.set(Info, "Couldn't compare the nameservers' route with your traffic's, because the IPv4 route is unknown.", details...)
	default:
		subject := fmt.Sprintf("All %d nameservers are", direct)
		if direct == 1 {
			subject = "The nameserver is"
		}
		return r.set(Pass, fmt.Sprintf("%s reached via %s, the same interface as your traffic.", subject, want), details...)
	}
}

// --- remote checks ----------------------------------------------------------

func (e evaluator) ipv4Exit() Result {
	r := Result{ID: "ipv4-exit", Title: "IPv4 exit", Remote: true}
	if !e.f.Remote {
		return r.set(Skip, "Skipped (offline mode).")
	}
	x := e.f.Exit4
	switch {
	case x.Unreachable:
		return r.set(Error, "Couldn't connect to the IP check service over IPv4.", errText(x.Err))
	case x.Err != nil || x.Exit == nil:
		return r.set(Error, "The IPv4 exit lookup failed.", errText(x.Err))
	}
	isp := e.isISP(x.Exit.IP, x.Exit.Org)
	desc := e.describeExit(x.Exit, isp)
	var notes []string
	if x.Exit.MullvadExit {
		notes = append(notes, "This is a Mullvad VPN exit.")
	}
	switch {
	case e.b == nil:
		return r.set(Info, "Exits at "+desc+".", append(notes, baselineTip)...)
	case isp:
		return r.set(Fail, "Exits at "+desc+", which is your own ISP.", append(notes, "Your VPN is off, or IPv4 traffic is bypassing it.")...)
	default:
		return r.set(Pass, "Exits at "+desc+", "+e.notISP()+".", notes...)
	}
}

func (e evaluator) ipv6Exit() Result {
	r := Result{ID: "ipv6-exit", Title: "IPv6 exit", Remote: true}
	if !e.f.Remote {
		return r.set(Skip, "Skipped (offline mode).")
	}
	x := e.f.Exit6
	switch {
	case x.Unreachable:
		return r.set(Pass, "No IPv6 connectivity, so nothing can leak over IPv6.")
	case x.Err != nil || x.Exit == nil:
		return r.set(Error, "The IPv6 exit lookup failed.", errText(x.Err))
	}
	isp := e.isISP(x.Exit.IP, x.Exit.Org)
	desc := e.describeExit(x.Exit, isp)
	v4 := e.f.Exit4.Exit
	comparable := v4 != nil && v4.Org != "" && x.Exit.Org != ""
	v4Org := ""
	if v4 != nil {
		v4Org = v4.Org
		if e.o.Redact && e.isISP(v4.IP, v4.Org) {
			v4Org = "your ISP"
		}
	}
	switch {
	case isp:
		return r.set(Fail, "Exits at "+desc+", which is your own ISP.", ipv6Advice)
	case comparable && !orgname.Same(v4.Org, x.Exit.Org) && e.b != nil:
		// The baseline proves this isn't the ISP; some VPNs use separate
		// providers for IPv4 and IPv6.
		return r.set(Warn, fmt.Sprintf("Exits at %s, a different network than IPv4 (%s), though not your ISP.", desc, v4Org),
			"Some VPNs use a different provider for IPv6. If yours doesn't, IPv6 may be going around the tunnel.")
	case comparable && !orgname.Same(v4.Org, x.Exit.Org):
		return r.set(Fail, fmt.Sprintf("Exits at %s, a different network than IPv4 (%s), so IPv6 is likely bypassing the VPN.", desc, v4Org),
			ipv6Advice, "If your VPN deliberately uses a different provider for IPv6, record a baseline to rule out your ISP.")
	case comparable:
		return r.set(Pass, "Exits at "+desc+", the same network as IPv4.")
	case e.b != nil:
		return r.set(Pass, "Exits at "+desc+", "+e.notISP()+".")
	default:
		return r.set(Info, "Exits at "+desc+".", baselineTip)
	}
}

type resolverGroup struct {
	org, asn  string
	countries []string
	ips       []netip.Addr
}

func (e evaluator) dnsLeak() Result {
	r := Result{ID: "dns-leak", Title: "DNS leak test", Remote: true}
	if !e.f.Remote {
		return r.set(Skip, "Skipped (offline mode).")
	}
	x := e.f.DNSLeak
	if x.Err != nil {
		return r.set(Error, "The DNS leak test failed.", x.Err.Error())
	}
	if len(x.Resolvers) == 0 {
		return r.set(Error, "The test server saw none of our DNS queries, so the result is inconclusive.")
	}

	ref := e.exitReference()
	var ispOrgs, thirdOrgs, allOrgs, details []string
	for _, g := range groupResolvers(x.Resolvers) {
		isp := e.groupIsISP(g)
		label := g.org
		if isp && e.o.Redact {
			label = "your ISP"
		}
		tag := ""
		switch {
		case isp:
			ispOrgs = append(ispOrgs, label)
			tag = "your ISP"
		case ref.known() && ref.matches(g):
			tag = "same network as your exit"
		case ref.known():
			thirdOrgs = append(thirdOrgs, label)
			tag = "third party"
		}
		allOrgs = append(allOrgs, label)
		details = append(details, e.describeGroup(g, label, isp, tag))
	}

	switch {
	case len(ispOrgs) > 0:
		summary := "DNS queries reach your ISP's resolvers."
		if !e.o.Redact {
			summary = fmt.Sprintf("DNS queries reach your ISP's resolvers (%s).", strings.Join(ispOrgs, ", "))
		}
		return r.set(Fail, summary, append(details, dnsAdvice)...)
	case !ref.known():
		return r.set(Info, fmt.Sprintf("DNS is resolved by %s.", strings.Join(allOrgs, ", ")),
			append(details, "Couldn't compare this with your exit network, because the exit lookups failed.")...)
	case len(thirdOrgs) > 0:
		return r.set(Warn, fmt.Sprintf("DNS is resolved by %s, not by your exit network (%s).", strings.Join(thirdOrgs, ", "), ref.name),
			append(details, "That's fine if you chose this resolver and its queries go through the tunnel. Otherwise, your queries may be leaking.")...)
	default:
		subject := fmt.Sprintf("All %d resolvers belong", len(x.Resolvers))
		if len(x.Resolvers) == 1 {
			subject = "The resolver belongs"
		}
		return r.set(Pass, fmt.Sprintf("%s to %s, the same network as your exit.", subject, ref.name), details...)
	}
}

// exitRef identifies the network your traffic exits from, for comparing DNS
// resolvers against it.
type exitRef struct {
	name string   // for display
	asn  string   // from the DNS test's own IP database, when trustworthy
	orgs []string // names to compare against when ASNs are unavailable
}

func (r exitRef) known() bool { return r.name != "" || r.asn != "" }

func (r exitRef) matches(g resolverGroup) bool {
	if r.asn != "" && g.asn == r.asn {
		return true
	}
	for _, o := range r.orgs {
		if orgname.Same(o, g.org) {
			return true
		}
	}
	return false
}

// exitReference prefers the IPv4 exit. The DNS test server also reports the
// exit it saw, described by the same IP database as the resolvers, so its ASN
// is the most reliable thing to compare against. It's only used when it is
// the IPv4 exit, or an IPv6 exit on the same network, so that an IPv6 leak
// can't become the reference.
func (e evaluator) exitReference() exitRef {
	var ref exitRef
	v4, v6 := e.f.Exit4.Exit, e.f.Exit6.Exit
	for _, x := range []*probe.Exit{v4, v6} {
		if x != nil && x.Org != "" {
			ref.orgs = append(ref.orgs, x.Org)
			if ref.name == "" {
				ref.name = x.Org
			}
		}
	}
	if v4 != nil && v6 != nil && v4.Org != "" && v6.Org != "" && !orgname.Same(v4.Org, v6.Org) {
		ref.orgs = ref.orgs[:1] // IPv6 exits elsewhere; trust only IPv4
	}
	if t := e.f.DNSLeak.Exit; t != nil {
		trusted := v4 == nil && v6 == nil ||
			v4 != nil && t.IP == v4.IP ||
			v6 != nil && t.IP == v6.IP && (v4 == nil || orgname.Same(v4.Org, v6.Org))
		if trusted {
			ref.asn = asNumber(t.ASN)
			if t.Org != "" {
				ref.orgs = append(ref.orgs, t.Org)
				if ref.name == "" {
					ref.name = t.Org
				}
			}
		}
	}
	return ref
}

// --- helpers ----------------------------------------------------------------

func (e evaluator) isISP(ip netip.Addr, org string) bool {
	if e.b == nil {
		return false
	}
	if e.b.MatchesIP(ip) {
		return true
	}
	for _, o := range e.b.Orgs {
		if orgname.Same(o, org) {
			return true
		}
	}
	return false
}

func (e evaluator) groupIsISP(g resolverGroup) bool {
	for _, ip := range g.ips {
		if e.isISP(ip, g.org) {
			return true
		}
	}
	return false
}

// notISP names the baseline ISP, unless redacting.
func (e evaluator) notISP() string {
	if e.o.Redact || len(e.b.Orgs) == 0 {
		return "not your ISP"
	}
	return "not your ISP (" + strings.Join(e.b.Orgs, " / ") + ")"
}

// describeExit renders "IP (org, city, country)". Redaction drops the city,
// and the organization when it is your ISP.
func (e evaluator) describeExit(x *probe.Exit, isp bool) string {
	org, city := x.Org, x.City
	if e.o.Redact {
		city = ""
		if isp {
			org = ""
		}
	}
	var parts []string
	for _, s := range []string{org, city, x.Country} {
		if s != "" {
			parts = append(parts, s)
		}
	}
	if len(parts) == 0 {
		return e.ip(x.IP)
	}
	return fmt.Sprintf("%s (%s)", e.ip(x.IP), strings.Join(parts, ", "))
}

func (e evaluator) describeGroup(g resolverGroup, label string, isp bool, tag string) string {
	var meta []string
	if g.asn != "" && !(isp && e.o.Redact) {
		meta = append(meta, g.asn)
	}
	meta = append(meta, g.countries...)
	s := label
	if len(meta) > 0 {
		s += " (" + strings.Join(meta, ", ") + ")"
	}
	const shown = 3
	var ips []string
	for i, ip := range g.ips {
		if i == shown {
			ips = append(ips, fmt.Sprintf("+%d more", len(g.ips)-shown))
			break
		}
		ips = append(ips, e.ip(ip))
	}
	s += fmt.Sprintf(", %s: %s", plural(len(g.ips), "resolver"), strings.Join(ips, ", "))
	if tag != "" {
		s += " [" + tag + "]"
	}
	return s
}

// groupResolvers groups resolvers by operator, largest group first.
func groupResolvers(rs []probe.Resolver) []resolverGroup {
	index := map[string]int{}
	var groups []resolverGroup
	for _, r := range rs {
		org := r.Org
		if org == "" {
			org = r.ASN
		}
		if org == "" {
			org = "Unknown operator"
		}
		key := orgname.Key(org)
		if key == "" {
			key = org
		}
		i, ok := index[key]
		if !ok {
			i = len(groups)
			index[key] = i
			groups = append(groups, resolverGroup{org: org, asn: asNumber(r.ASN)})
		}
		g := &groups[i]
		g.ips = append(g.ips, r.IP)
		if r.Country != "" && !slices.Contains(g.countries, r.Country) {
			g.countries = append(g.countries, r.Country)
		}
	}
	slices.SortStableFunc(groups, func(a, b resolverGroup) int { return len(b.ips) - len(a.ips) })
	return groups
}

// asNumber extracts "AS64500" from "AS64500 Example Hosting Ltd".
func asNumber(s string) string {
	if f := strings.Fields(s); len(f) > 0 && strings.HasPrefix(strings.ToUpper(f[0]), "AS") {
		return strings.ToUpper(f[0])
	}
	return ""
}

func errText(err error) string {
	if err == nil {
		return "unknown error"
	}
	return err.Error()
}

func joinSorted(set map[string]bool) string {
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return strings.Join(keys, ", ")
}
