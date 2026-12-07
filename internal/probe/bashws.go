package probe

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"
)

// HostResolver resolves hostnames; *net.Resolver satisfies it.
type HostResolver interface {
	LookupHost(ctx context.Context, host string) ([]string, error)
}

// BashWS runs a DNS leak test using bash.ws: it resolves names that exist only
// for this test through the system resolver, then asks bash.ws which resolvers
// queried its authoritative servers for them.
type BashWS struct {
	BaseURL   string       // default https://bash.ws
	Zone      string       // default bash.ws
	Lookups   int          // default 10
	Resolver  HostResolver // default net.DefaultResolver (the system path apps use)
	Client    *http.Client // default: any address family
	UserAgent string
}

// The test ID comes from a remote server and ends up in DNS names and URLs.
var testIDPattern = regexp.MustCompile(`^[a-z0-9]{8,64}$`)

func (b BashWS) baseURL() string {
	if b.BaseURL != "" {
		return strings.TrimSuffix(b.BaseURL, "/")
	}
	return "https://bash.ws"
}

// Hosts lists the hosts Run contacts.
func (b BashWS) Hosts() []string { return []string{hostOf(b.baseURL())} }

// Run performs the test.
func (b BashWS) Run(ctx context.Context) DNSLeakResult {
	zone := b.Zone
	if zone == "" {
		zone = "bash.ws"
	}
	lookups := b.Lookups
	if lookups <= 0 {
		lookups = 10
	}
	var resolver HostResolver = net.DefaultResolver
	if b.Resolver != nil {
		resolver = b.Resolver
	}
	client := b.Client
	if client == nil {
		client = newHTTPClient("tcp")
		defer client.CloseIdleConnections()
	}

	raw, err := get(ctx, client, b.baseURL()+"/id", b.UserAgent)
	if err != nil {
		return DNSLeakResult{Err: fmt.Errorf("getting a test ID: %w", err)}
	}
	id := strings.TrimSpace(string(raw))
	if !testIDPattern.MatchString(id) {
		return DNSLeakResult{Err: fmt.Errorf("the server returned an unexpected test ID %q", truncate(id, 40))}
	}

	// These names don't exist, so lookups fail; what matters is which
	// resolvers asked bash.ws's nameservers about them. The trailing dot makes
	// each name fully qualified so no search domain is ever appended.
	var wg sync.WaitGroup
	for i := 1; i <= lookups; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			lctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			_, _ = resolver.LookupHost(lctx, fmt.Sprintf("%d.%s.%s.", i, id, zone))
		}(i)
	}
	wg.Wait()

	var entries []struct {
		IP      string `json:"ip"`
		Country string `json:"country"`
		ASN     string `json:"asn"`
		Org     string `json:"org"`
		Type    string `json:"type"`
	}
	if err := getJSON(ctx, client, fmt.Sprintf("%s/dnsleak/test/%s?json", b.baseURL(), id), b.UserAgent, &entries); err != nil {
		return DNSLeakResult{Err: fmt.Errorf("fetching results: %w", err)}
	}

	var res DNSLeakResult
	seen := map[netip.Addr]bool{}
	for _, e := range entries {
		if e.Type != "dns" && e.Type != "ip" {
			continue
		}
		ip, err := netip.ParseAddr(strings.TrimSpace(e.IP))
		if err != nil {
			continue
		}
		r := Resolver{
			IP:      ip.Unmap(),
			ASN:     cleanText(e.ASN),
			Org:     cleanText(e.Org),
			Country: strings.ToUpper(cleanText(e.Country)),
		}
		if e.Type == "ip" {
			if res.Exit == nil {
				res.Exit = &r
			}
			continue
		}
		if !seen[r.IP] {
			seen[r.IP] = true
			res.Resolvers = append(res.Resolvers, r)
		}
	}
	return res
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
