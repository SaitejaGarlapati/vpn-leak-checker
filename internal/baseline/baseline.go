// Package baseline stores what your connection looks like without the VPN, so
// later checks can recognize traffic that exits through your own ISP.
package baseline

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"time"
)

// Baseline is your ISP's identity as seen from the internet.
type Baseline struct {
	RecordedAt time.Time `json:"recorded_at"`
	Orgs       []string  `json:"orgs,omitempty"`
	IPv4       string    `json:"ipv4,omitempty"`
	IPv6       string    `json:"ipv6,omitempty"`
}

// DefaultPath is <user config dir>/vpnleak/baseline.json.
func DefaultPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("finding the config directory: %w", err)
	}
	return filepath.Join(dir, "vpnleak", "baseline.json"), nil
}

// Load reads a baseline. A missing file is not an error: it returns nil, nil.
func Load(path string) (*Baseline, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var b Baseline
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, fmt.Errorf("%s is corrupt: %w", path, err)
	}
	for _, s := range []string{b.IPv4, b.IPv6} {
		if s == "" {
			continue
		}
		if _, err := netip.ParseAddr(s); err != nil {
			return nil, fmt.Errorf("%s is corrupt: invalid IP %q", path, s)
		}
	}
	if len(b.Orgs) == 0 && b.IPv4 == "" && b.IPv6 == "" {
		return nil, fmt.Errorf("%s is empty; record it again with \"vpnleak baseline\"", path)
	}
	return &b, nil
}

// Save writes b atomically, readable only by the current user.
func Save(path string, b *Baseline) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	// CreateTemp creates the file with mode 0600.
	tmp, err := os.CreateTemp(dir, ".baseline-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Remove deletes the baseline. A missing file is not an error.
func Remove(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// MatchesIP reports whether ip is the recorded IPv4 address, or falls in the
// same /64 as the recorded IPv6 address (ISPs rotate addresses within a prefix).
func (b *Baseline) MatchesIP(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	if ip.Is4() {
		v4, err := netip.ParseAddr(b.IPv4)
		return err == nil && ip == v4
	}
	v6, err := netip.ParseAddr(b.IPv6)
	if err != nil || !v6.Is6() {
		return false
	}
	prefix, err := v6.Prefix(64)
	return err == nil && prefix.Contains(ip)
}
