package orgname

import "testing"

func TestSame(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"Example Hosting Ltd", "EXAMPLE HOSTING LIMITED", true},
		{"Example Hosting Limited", "example hosting", true},
		{"Globex", "Globex Cable Communications, LLC", true},
		{"Acme Broadband, Inc.", "Acme Broadband", true},
		{"Example B.V.", "Example", true},
		{"AT&T Services, Inc.", "AT&T Corp.", true},
		{"Online S.A.S.", "Hetzner Online GmbH", false},
		{"Cloudflare, Inc.", "Example Hosting Ltd", false},
		{"Example Hosting", "Example Networks", false},
		{"", "Example", false},
		{"Limited", "Ltd", false}, // nothing but noise
	}
	for _, c := range cases {
		if got := Same(c.a, c.b); got != c.want {
			t.Errorf("Same(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
		if got := Same(c.b, c.a); got != c.want {
			t.Errorf("Same(%q, %q) = %v, want %v (not symmetric)", c.b, c.a, got, c.want)
		}
	}
}

func TestKey(t *testing.T) {
	if a, b := Key("Example Hosting Ltd"), Key("EXAMPLE HOSTING LIMITED"); a != b || a != "example hosting" {
		t.Errorf("keys differ: %q vs %q", a, b)
	}
}
