package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/SaitejaGarlapati/vpn-leak-checker/internal/baseline"
	"github.com/SaitejaGarlapati/vpn-leak-checker/internal/probe"
)

type fakeLocal struct{ iface probe.Iface }

func (f fakeLocal) Platform() probe.Platform { return probe.Platform{OS: "linux"} }
func (f fakeLocal) ReadFile(string) ([]byte, error) {
	return []byte("nameserver 192.168.1.1\n"), nil
}
func (f fakeLocal) Egress(target netip.Addr) (*probe.Egress, error) {
	if target.Is6() {
		return nil, fmt.Errorf("%w: unreachable", probe.ErrNoRoute)
	}
	return &probe.Egress{Target: target, Iface: f.iface}, nil
}

type fakeExit struct {
	ip    string
	org   string
	calls *atomic.Int32
}

func (f fakeExit) Lookup(_ context.Context, family int) probe.ExitResult {
	f.calls.Add(1)
	if family == 6 {
		return probe.ExitResult{Unreachable: true, Err: errors.New("unreachable")}
	}
	return probe.ExitResult{Exit: &probe.Exit{IP: netip.MustParseAddr(f.ip), Org: f.org}}
}
func (fakeExit) Hosts() []string { return []string{"exit.example"} }

type fakeDNSLeak struct{ org string }

func (f fakeDNSLeak) Run(context.Context) probe.DNSLeakResult {
	return probe.DNSLeakResult{Resolvers: []probe.Resolver{{IP: netip.MustParseAddr("192.0.2.53"), Org: f.org}}}
}
func (fakeDNSLeak) Hosts() []string { return []string{"dns.example"} }

var (
	physical = probe.Iface{Name: "eth0", MTU: 1500, HasMAC: true}
	tunnel   = probe.Iface{Name: "wg0", MTU: 1420, PointToPoint: true}
)

// useFakes makes the CLI see the given interface and exit network; it returns
// a counter of exit lookups performed.
func useFakes(t *testing.T, iface probe.Iface, exitIP, org string) *atomic.Int32 {
	t.Helper()
	calls := new(atomic.Int32)
	old := newDeps
	newDeps = func() probe.Deps {
		return probe.Deps{Local: fakeLocal{iface}, Exit: fakeExit{exitIP, org, calls}, DNSLeak: fakeDNSLeak{org}}
	}
	t.Cleanup(func() { newDeps = old })
	return calls
}

func runCLI(args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestOfflineJSONOnRealSystem(t *testing.T) {
	// The real local probes send no traffic, so this is safe anywhere.
	code, out, errOut := runCLI("--offline", "--json", "--baseline-file", filepath.Join(t.TempDir(), "b.json"))
	if code == 1 {
		t.Logf("local checks reported a leak on this machine (allowed): %s", out)
	}
	var doc struct {
		Offline   bool     `json:"offline"`
		Contacted []string `json:"contacted"`
		Results   []struct {
			ID     string `json:"id"`
			Remote bool   `json:"remote"`
			Status string `json:"status"`
		} `json:"results"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("invalid JSON (%v); stderr: %s\n%s", err, errOut, out)
	}
	if !doc.Offline || len(doc.Contacted) != 0 || len(doc.Results) != 6 {
		t.Errorf("doc = %+v", doc)
	}
	for _, r := range doc.Results {
		if r.Remote && r.Status != "skip" {
			t.Errorf("%s ran in offline mode (status %s)", r.ID, r.Status)
		}
	}
}

func TestUsage(t *testing.T) {
	if code, _, errOut := runCLI("-h"); code != 0 || !strings.Contains(errOut, "bash.ws") {
		t.Errorf("-h: code %d, help lacks the endpoint list:\n%s", code, errOut)
	}
	if code, _, _ := runCLI("--bogus"); code != 2 {
		t.Errorf("--bogus: code %d, want 2", code)
	}
	if code, _, errOut := runCLI("extra"); code != 2 || !strings.Contains(errOut, `unexpected argument "extra"`) {
		t.Errorf("extra arg: code %d, stderr %q", code, errOut)
	}
	if code, out, _ := runCLI("version"); code != 0 || !strings.HasPrefix(out, "vpnleak ") {
		t.Errorf("version: code %d, out %q", code, out)
	}
}

func TestBaselineThenDetectISPLeak(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.json")

	// VPN off: record the ISP.
	useFakes(t, physical, "192.0.2.10", "Acme Broadband")
	code, out, errOut := runCLI("baseline", "--baseline-file", path)
	if code != 0 || !strings.Contains(out, "ISP:      Acme Broadband") {
		t.Fatalf("baseline: code %d\n%s%s", code, out, errOut)
	}

	// VPN "on" but traffic still exits through the ISP: a leak.
	useFakes(t, tunnel, "192.0.2.10", "Acme Broadband Inc.")
	code, out, _ = runCLI("--baseline-file", path, "--no-color")
	if code != 1 || !strings.Contains(out, "which is your own ISP") {
		t.Errorf("check: code %d, want 1\n%s", code, out)
	}

	// VPN on and working.
	useFakes(t, tunnel, "203.0.113.7", "Example Hosting Ltd")
	code, out, _ = runCLI("--baseline-file", path, "--no-color")
	if code != 0 || !strings.Contains(out, "not your ISP (Acme Broadband)") {
		t.Errorf("check: code %d, want 0\n%s", code, out)
	}
}

func TestBaselineRefusesWhileTunneled(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.json")
	useFakes(t, tunnel, "203.0.113.7", "Example Hosting Ltd")
	code, _, errOut := runCLI("baseline", "--baseline-file", path)
	if code != 1 || !strings.Contains(errOut, "looks like a VPN tunnel") {
		t.Fatalf("code %d, stderr %q", code, errOut)
	}
	if b, _ := baseline.Load(path); b != nil {
		t.Error("baseline was saved despite the refusal")
	}
	if code, _, errOut := runCLI("baseline", "--baseline-file", path, "--force"); code != 0 {
		t.Errorf("--force: code %d, stderr %q", code, errOut)
	}
}

func TestBaselineISPFlagShowAndClear(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.json")
	calls := useFakes(t, physical, "192.0.2.10", "unused")

	if code, _, errOut := runCLI("baseline", "--baseline-file", path, "--isp", "Acme Broadband"); code != 0 {
		t.Fatalf("--isp: code %d, %s", code, errOut)
	}
	if n := calls.Load(); n != 0 {
		t.Errorf("--isp made %d network lookups, want 0", n)
	}
	if code, out, _ := runCLI("baseline", "--baseline-file", path, "--show"); code != 0 || !strings.Contains(out, "Acme Broadband") {
		t.Errorf("--show: code %d, out %q", code, out)
	}
	if code, _, _ := runCLI("baseline", "--baseline-file", path, "--clear"); code != 0 {
		t.Errorf("--clear: code %d", code)
	}
	if code, out, _ := runCLI("baseline", "--baseline-file", path, "--show"); code != 0 || !strings.Contains(out, "No baseline") {
		t.Errorf("--show after clear: code %d, out %q", code, out)
	}
}

func TestCorruptBaselineIsAnError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.json")
	if err := baseline.Save(path, &baseline.Baseline{}); err != nil {
		t.Fatal(err)
	}
	useFakes(t, tunnel, "203.0.113.7", "Example Hosting Ltd")
	if code, _, errOut := runCLI("--baseline-file", path); code != 2 || !strings.Contains(errOut, "baseline") {
		t.Errorf("code %d, stderr %q", code, errOut)
	}
}
