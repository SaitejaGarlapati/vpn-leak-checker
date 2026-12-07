package baseline

import (
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
	"time"
)

func TestSaveLoadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "baseline.json")
	want := &Baseline{
		RecordedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		Orgs:       []string{"Acme Broadband"},
		IPv4:       "192.0.2.10",
		IPv6:       "2001:db8:1:2::10",
	}
	if err := Save(path, want); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Load = %+v, want %+v", got, want)
	}

	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Errorf("file mode = %o, want 600", perm)
		}
	}

	if err := Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := Remove(path); err != nil {
		t.Errorf("removing a missing baseline: %v", err)
	}
}

func TestLoadMissing(t *testing.T) {
	b, err := Load(filepath.Join(t.TempDir(), "nope.json"))
	if b != nil || err != nil {
		t.Errorf("Load = %v, %v; want nil, nil", b, err)
	}
}

func TestLoadCorrupt(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"garbage": "{not json",
		"bad ip":  `{"ipv4":"999.1.1.1"}`,
		"empty":   `{}`,
	} {
		path := filepath.Join(dir, name+".json")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil {
			t.Errorf("%s: Load succeeded, want error", name)
		}
	}
}

func TestMatchesIP(t *testing.T) {
	b := &Baseline{IPv4: "192.0.2.10", IPv6: "2001:db8:1:2::10"}
	cases := map[string]bool{
		"192.0.2.10":            true,
		"192.0.2.11":            false,
		"::ffff:192.0.2.10":     true,
		"2001:db8:1:2::99":      true, // same /64
		"2001:db8:1:3::10":      false,
		"2001:db8:1:2:aaaa::bb": true,
	}
	for ip, want := range cases {
		if got := b.MatchesIP(netip.MustParseAddr(ip)); got != want {
			t.Errorf("MatchesIP(%s) = %v, want %v", ip, got, want)
		}
	}
	if (&Baseline{Orgs: []string{"Acme"}}).MatchesIP(netip.MustParseAddr("192.0.2.10")) {
		t.Error("an org-only baseline matched an IP")
	}
}
