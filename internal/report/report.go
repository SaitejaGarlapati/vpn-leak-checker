// Package report renders check results for people (Text) and programs (JSON).
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode"

	"github.com/SaitejaGarlapati/vpn-leak-checker/internal/verdict"
)

// Meta describes the run itself.
type Meta struct {
	Version   string
	Time      time.Time
	Contacted []string // hosts the remote checks talked to
	Offline   bool
}

const (
	ansiReset = "\x1b[0m"
	ansiBold  = "\x1b[1m"
	ansiDim   = "\x1b[2m"
)

var statusColor = map[verdict.Status]string{
	verdict.Pass:  "\x1b[32m",
	verdict.Info:  "\x1b[36m",
	verdict.Skip:  ansiDim,
	verdict.Warn:  "\x1b[33m",
	verdict.Error: "\x1b[35m",
	verdict.Fail:  "\x1b[1;31m",
}

var verdictColor = map[string]string{
	"clean":      "\x1b[1;32m",
	"warnings":   "\x1b[1;33m",
	"incomplete": "\x1b[1;35m",
	"leak":       "\x1b[1;31m",
}

// Text writes a human-readable report. Color uses ANSI escapes; pass false
// when writing to something that isn't a terminal.
func Text(w io.Writer, rs []verdict.Result, ov verdict.Overall, m Meta, color bool) error {
	paint := func(code, s string) string {
		if !color || code == "" {
			return s
		}
		return code + s + ansiReset
	}

	width := 0
	for _, r := range rs {
		width = max(width, len(r.Title))
	}
	indent := strings.Repeat(" ", 2+5+2+width+2)

	var b strings.Builder
	section := func(heading, note string, remote bool) {
		fmt.Fprintf(&b, "\n%s %s\n", paint(ansiBold, heading), paint(ansiDim, note))
		for _, r := range rs {
			if r.Remote != remote {
				continue
			}
			label := fmt.Sprintf("%-5s", strings.ToUpper(r.Status.String()))
			fmt.Fprintf(&b, "  %s  %-*s  %s\n", paint(statusColor[r.Status], label), width, r.Title, printable(r.Summary))
			for _, d := range r.Details {
				fmt.Fprintf(&b, "%s%s\n", indent, paint(ansiDim, "- "+printable(d)))
			}
		}
	}

	fmt.Fprintf(&b, "%s %s\n", paint(ansiBold, "vpnleak"), m.Version)
	section("Local checks", "(no traffic sent)", false)
	switch {
	case m.Offline:
		section("Remote checks", "(skipped: --offline)", true)
	case len(m.Contacted) > 0:
		section("Remote checks", "(contacted "+strings.Join(m.Contacted, ", ")+")", true)
	default:
		section("Remote checks", "", true)
	}
	fmt.Fprintf(&b, "\n%s\n", paint(verdictColor[ov.Verdict], ov.Headline))

	_, err := io.WriteString(w, b.String())
	return err
}

// printable drops control characters, so text that came from a remote server
// can't smuggle terminal escape sequences into the output.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
}

// JSON writes a machine-readable report.
func JSON(w io.Writer, rs []verdict.Result, ov verdict.Overall, m Meta) error {
	contacted := m.Contacted
	if contacted == nil {
		contacted = []string{}
	}
	doc := struct {
		Tool      string    `json:"tool"`
		Version   string    `json:"version"`
		CheckedAt time.Time `json:"checked_at"`
		verdict.Overall
		Offline   bool             `json:"offline"`
		Contacted []string         `json:"contacted"`
		Results   []verdict.Result `json:"results"`
	}{"vpnleak", m.Version, m.Time.UTC(), ov, m.Offline, contacted, rs}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}
