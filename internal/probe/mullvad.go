package probe

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Mullvad looks up exit addresses with Mullvad's public "am I connected"
// service, which has separate IPv4-only and IPv6-only hostnames.
type Mullvad struct {
	URL4      string // default https://ipv4.am.i.mullvad.net/json
	URL6      string // default https://ipv6.am.i.mullvad.net/json
	UserAgent string
}

func (m Mullvad) url(family int) string {
	if family == 6 {
		if m.URL6 != "" {
			return m.URL6
		}
		return "https://ipv6.am.i.mullvad.net/json"
	}
	if m.URL4 != "" {
		return m.URL4
	}
	return "https://ipv4.am.i.mullvad.net/json"
}

// Hosts lists the hosts Lookup contacts.
func (m Mullvad) Hosts() []string {
	return []string{hostOf(m.url(4)), hostOf(m.url(6))}
}

// Lookup reports the public address for family 4 or 6. The connection is
// pinned to that family so each one is measured on its own.
func (m Mullvad) Lookup(ctx context.Context, family int) ExitResult {
	network := "tcp4"
	if family == 6 {
		network = "tcp6"
	}
	var body struct {
		IP            string `json:"ip"`
		Country       string `json:"country"`
		City          string `json:"city"`
		Organization  string `json:"organization"`
		MullvadExitIP bool   `json:"mullvad_exit_ip"`
	}
	client := newHTTPClient(network)
	defer client.CloseIdleConnections()
	if err := getJSON(ctx, client, m.url(family), m.UserAgent, &body); err != nil {
		var de *dialError
		if errors.As(err, &de) {
			return ExitResult{Unreachable: true, Err: de.err}
		}
		return ExitResult{Err: err}
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(body.IP))
	if err != nil {
		return ExitResult{Err: fmt.Errorf("%s returned an invalid IP %q", hostOf(m.url(family)), body.IP)}
	}
	return ExitResult{Exit: &Exit{
		IP:          ip.Unmap(),
		Org:         cleanText(body.Organization),
		City:        cleanText(body.City),
		Country:     cleanText(body.Country),
		MullvadExit: body.MullvadExitIP,
	}}
}
