// Package verdict turns gathered facts into check results. Everything here is
// a pure function of its inputs: no I/O, so every scenario is unit-testable.
package verdict

import (
	"fmt"
	"net/netip"
)

// Status is the outcome of one check, ordered from best to worst.
type Status int

const (
	Pass  Status = iota // no leak
	Info                // nothing to judge, but worth knowing
	Skip                // not run
	Warn                // possibly a leak; needs a human look
	Error               // couldn't check, so a leak can't be ruled out
	Fail                // a leak
)

var statusNames = [...]string{"pass", "info", "skip", "warn", "error", "fail"}

func (s Status) String() string {
	if int(s) < len(statusNames) {
		return statusNames[s]
	}
	return fmt.Sprintf("status(%d)", int(s))
}

// MarshalText encodes the status as its lower-case name in JSON.
func (s Status) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// Result is the outcome of one check.
type Result struct {
	ID      string   `json:"id"`
	Title   string   `json:"title"`
	Remote  bool     `json:"remote"`
	Status  Status   `json:"status"`
	Summary string   `json:"summary"`
	Details []string `json:"details,omitempty"`
}

func (r Result) set(s Status, summary string, details ...string) Result {
	r.Status, r.Summary, r.Details = s, summary, details
	return r
}

// Overall summarizes a run.
type Overall struct {
	Verdict  string `json:"verdict"` // clean, warnings, incomplete or leak
	ExitCode int    `json:"exit_code"`
	Headline string `json:"headline"`
}

// Summarize combines results into a verdict and process exit code. A leak
// always wins: if any check failed the exit code is 1 even if others errored.
func Summarize(rs []Result, strict bool) Overall {
	n := map[Status]int{}
	for _, r := range rs {
		n[r.Status]++
	}
	skipped := ""
	if n[Skip] > 0 {
		skipped = fmt.Sprintf(" (%s skipped)", plural(n[Skip], "check"))
	}
	switch {
	case n[Fail] > 0:
		return Overall{"leak", 1, fmt.Sprintf("LEAK DETECTED: %s failed.", plural(n[Fail], "check"))}
	case n[Error] > 0:
		return Overall{"incomplete", 2, fmt.Sprintf("Incomplete: %s couldn't run, so leaks can't be ruled out.", plural(n[Error], "check"))}
	case n[Warn] > 0:
		code := 0
		if strict {
			code = 1
		}
		return Overall{"warnings", code, fmt.Sprintf("No leaks detected, %s to review%s.", plural(n[Warn], "warning"), skipped)}
	default:
		return Overall{"clean", 0, fmt.Sprintf("No leaks detected%s.", skipped)}
	}
}

func plural(n int, word string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", word)
	}
	return fmt.Sprintf("%d %ss", n, word)
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// isPublic reports whether a is a globally routable unicast address, the only
// kind that identifies you on the internet.
func isPublic(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsGlobalUnicast() && !a.IsPrivate() && !cgnat.Contains(a)
}

// FormatIP renders an address, masking public ones when redact is set.
// Private, loopback and CGNAT addresses are never masked: they don't
// identify you and are useful for debugging.
func FormatIP(a netip.Addr, redact bool) string {
	a = a.Unmap()
	if !redact || !isPublic(a) {
		return a.String()
	}
	b := a.AsSlice()
	if a.Is4() {
		return fmt.Sprintf("%d.%d.x.x", b[0], b[1])
	}
	return fmt.Sprintf("%x:%x:x:x:x:x:x:x", uint16(b[0])<<8|uint16(b[1]), uint16(b[2])<<8|uint16(b[3]))
}
