// Command vpnleak checks whether traffic or DNS queries escape your VPN.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/SaitejaGarlapati/vpn-leak-checker/internal/baseline"
	"github.com/SaitejaGarlapati/vpn-leak-checker/internal/orgname"
	"github.com/SaitejaGarlapati/vpn-leak-checker/internal/probe"
	"github.com/SaitejaGarlapati/vpn-leak-checker/internal/report"
	"github.com/SaitejaGarlapati/vpn-leak-checker/internal/verdict"
)

// version is set at build time with -ldflags "-X main.version=v1.2.3".
var version = "dev"

// newDeps builds the real probes; tests replace it.
var newDeps = func() probe.Deps {
	ua := "vpnleak/" + getVersion()
	return probe.Deps{
		Local:   probe.System{},
		Exit:    probe.Mullvad{UserAgent: ua},
		DNSLeak: probe.BashWS{UserAgent: ua},
	}
}

const usageHeader = `vpnleak checks whether your traffic or DNS queries escape your VPN.

Usage:
  vpnleak [flags]            run all checks
  vpnleak baseline [flags]   record your ISP's identity (run once with the VPN off)
  vpnleak version            print the version

Flags:
`

const usageFooter = `
Local checks send no traffic. Remote checks contact ipv4.am.i.mullvad.net,
ipv6.am.i.mullvad.net and bash.ws, which see your current public IP address.

Exit status: 0 no leaks, 1 leak detected, 2 a check couldn't run.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "baseline":
			return runBaseline(args[1:], stdout, stderr)
		case "version", "--version", "-version":
			fmt.Fprintln(stdout, "vpnleak", getVersion())
			return 0
		}
	}
	return runCheck(args, stdout, stderr)
}

func runCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("vpnleak", flag.ContinueOnError)
	fs.SetOutput(stderr)
	offline := fs.Bool("offline", false, "run only the local checks, sending no network traffic")
	jsonOut := fs.Bool("json", false, "print results as JSON")
	redact := fs.Bool("redact", false, "mask public IP addresses and DNS search domains, for sharing output")
	vpnIface := fs.String("vpn-iface", "", "your VPN's network `interface`; traffic leaving through any other one fails")
	strict := fs.Bool("strict", false, "exit with status 1 on warnings too, not only on leaks")
	timeout := fs.Duration("timeout", 20*time.Second, "time limit for the remote checks")
	noColor := fs.Bool("no-color", false, "disable colored output (NO_COLOR is honored too)")
	baselineFile := fs.String("baseline-file", "", "baseline `path` (default: your user config directory)")
	fs.Usage = func() {
		fmt.Fprint(stderr, usageHeader)
		fs.PrintDefaults()
		fmt.Fprint(stderr, usageFooter)
	}
	if code, done := parse(fs, args, stderr); done {
		return code
	}

	path, err := baselinePath(*baselineFile)
	if err != nil {
		fmt.Fprintln(stderr, "vpnleak:", err)
		return 2
	}
	b, err := baseline.Load(path)
	if err != nil {
		fmt.Fprintln(stderr, "vpnleak: reading the baseline:", err)
		return 2
	}

	ctx, cancel := signalContext(*timeout)
	defer cancel()
	facts := probe.Gather(ctx, newDeps(), probe.Options{Remote: !*offline})

	results := verdict.Evaluate(facts, b, verdict.Options{VPNIface: *vpnIface, Redact: *redact})
	ov := verdict.Summarize(results, *strict)
	meta := report.Meta{Version: getVersion(), Time: facts.Time, Contacted: facts.Contacted, Offline: *offline}
	if *jsonOut {
		err = report.JSON(stdout, results, ov, meta)
	} else {
		err = report.Text(stdout, results, ov, meta, useColor(stdout, *noColor))
	}
	if err != nil {
		fmt.Fprintln(stderr, "vpnleak:", err)
		return 2
	}
	return ov.ExitCode
}

func runBaseline(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("vpnleak baseline", flag.ContinueOnError)
	fs.SetOutput(stderr)
	show := fs.Bool("show", false, "print the recorded baseline")
	clearIt := fs.Bool("clear", false, "delete the recorded baseline")
	isp := fs.String("isp", "", "record this ISP `name` without contacting any server")
	force := fs.Bool("force", false, "record even if traffic seems to go through a VPN")
	timeout := fs.Duration("timeout", 20*time.Second, "time limit for the lookup")
	baselineFile := fs.String("baseline-file", "", "baseline `path` (default: your user config directory)")
	fs.Usage = func() {
		fmt.Fprint(stderr, `Record what your connection looks like WITHOUT the VPN, so later checks can
tell when traffic exits through your own ISP.

Turn the VPN off, then run:
  vpnleak baseline

This contacts ipv4.am.i.mullvad.net and ipv6.am.i.mullvad.net, which will see
your real IP address. To avoid that, name your ISP instead (for example
--isp "Acme Broadband"); only IP-based matching is lost.

Flags:
`)
		fs.PrintDefaults()
	}
	if code, done := parse(fs, args, stderr); done {
		return code
	}
	path, err := baselinePath(*baselineFile)
	if err != nil {
		fmt.Fprintln(stderr, "vpnleak:", err)
		return 2
	}

	switch {
	case *show:
		b, err := baseline.Load(path)
		if err != nil {
			fmt.Fprintln(stderr, "vpnleak:", err)
			return 2
		}
		if b == nil {
			fmt.Fprintln(stdout, "No baseline recorded. Turn your VPN off and run: vpnleak baseline")
			return 0
		}
		printBaseline(stdout, path, b)
		return 0

	case *clearIt:
		if err := baseline.Remove(path); err != nil {
			fmt.Fprintln(stderr, "vpnleak:", err)
			return 2
		}
		fmt.Fprintln(stdout, "Baseline removed.")
		return 0

	case strings.TrimSpace(*isp) != "":
		b := &baseline.Baseline{RecordedAt: time.Now().UTC(), Orgs: []string{strings.TrimSpace(*isp)}}
		return saveBaseline(stdout, stderr, path, b)
	}

	ctx, cancel := signalContext(*timeout)
	defer cancel()
	facts := probe.Gather(ctx, newDeps(), probe.Options{Remote: true, SkipDNSLeak: true})

	if !*force {
		if eg := facts.Route4.Egress; eg != nil {
			if looks, hints := verdict.Tunnel(eg.Iface); looks {
				fmt.Fprintf(stderr, "vpnleak: traffic currently leaves via %s, which looks like a VPN tunnel (%s).\n"+
					"Turn the VPN off and run this again, or pass --force if %s isn't a VPN.\n",
					eg.Iface.Name, strings.Join(hints, "; "), eg.Iface.Name)
				return 1
			}
		}
		if x := facts.Exit4.Exit; x != nil && x.MullvadExit {
			fmt.Fprintln(stderr, "vpnleak: you're connected through Mullvad VPN. Turn it off and run this again.")
			return 1
		}
	}

	b := &baseline.Baseline{RecordedAt: time.Now().UTC()}
	addOrg := func(org string) {
		if org == "" {
			return
		}
		for _, o := range b.Orgs {
			if orgname.Same(o, org) {
				return
			}
		}
		b.Orgs = append(b.Orgs, org)
	}
	if x := facts.Exit4.Exit; x != nil {
		b.IPv4 = x.IP.String()
		addOrg(x.Org)
	}
	if x := facts.Exit6.Exit; x != nil {
		b.IPv6 = x.IP.String()
		addOrg(x.Org)
	}
	if b.IPv4 == "" && b.IPv6 == "" {
		reason := facts.Exit4.Err
		if reason == nil {
			reason = errors.New("no response")
		}
		fmt.Fprintln(stderr, "vpnleak: couldn't determine your public IP address:", reason)
		return 2
	}
	return saveBaseline(stdout, stderr, path, b)
}

func saveBaseline(stdout, stderr io.Writer, path string, b *baseline.Baseline) int {
	if err := baseline.Save(path, b); err != nil {
		fmt.Fprintln(stderr, "vpnleak: saving the baseline:", err)
		return 2
	}
	printBaseline(stdout, path, b)
	fmt.Fprintln(stdout, "\nNow connect your VPN and run: vpnleak")
	return 0
}

func printBaseline(w io.Writer, path string, b *baseline.Baseline) {
	fmt.Fprintf(w, "Baseline (%s, readable only by you):\n", path)
	if len(b.Orgs) > 0 {
		fmt.Fprintf(w, "  ISP:      %s\n", strings.Join(b.Orgs, " / "))
	}
	if b.IPv4 != "" {
		fmt.Fprintf(w, "  IPv4:     %s\n", b.IPv4)
	}
	if b.IPv6 != "" {
		fmt.Fprintf(w, "  IPv6:     %s (matched by /64 prefix)\n", b.IPv6)
	}
	fmt.Fprintf(w, "  Recorded: %s\n", b.RecordedAt.Local().Format("2006-01-02 15:04"))
}

// parse parses flags. done reports whether the caller should return code now.
func parse(fs *flag.FlagSet, args []string, stderr io.Writer) (code int, done bool) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0, true
		}
		return 2, true
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "%s: unexpected argument %q (run with -h for help)\n", fs.Name(), fs.Arg(0))
		return 2, true
	}
	return 0, false
}

func baselinePath(flagValue string) (string, error) {
	if flagValue != "" {
		return flagValue, nil
	}
	return baseline.DefaultPath()
}

// signalContext is canceled after d or on Ctrl+C.
func signalContext(d time.Duration) (context.Context, context.CancelFunc) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	ctx, cancel := context.WithTimeout(ctx, d)
	return ctx, func() { cancel(); stop() }
}

func useColor(w io.Writer, disabled bool) bool {
	if disabled || os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	// Legacy Windows consoles don't interpret ANSI escapes; Windows Terminal does.
	if runtime.GOOS == "windows" && os.Getenv("WT_SESSION") == "" {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

func getVersion() string {
	if version != "dev" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return version
}
