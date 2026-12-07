# vpnleak

[![CI](https://github.com/SaitejaGarlapati/vpn-leak-checker/actions/workflows/ci.yml/badge.svg)](https://github.com/SaitejaGarlapati/vpn-leak-checker/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/SaitejaGarlapati/vpn-leak-checker.svg)](https://pkg.go.dev/github.com/SaitejaGarlapati/vpn-leak-checker)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Is anything escaping your VPN right now?** `vpnleak` checks for IPv4, IPv6
and DNS leaks in about a second. It explains *why* each check passed or failed,
and it can run in scripts.

```
$ vpnleak
vpnleak v0.1.0

Local checks (no traffic sent)
  PASS   IPv4 route     IPv4 traffic leaves via wg0, which looks like a VPN tunnel.
                        - its name "wg0" is typical of VPN software
                        - it is a point-to-point link
                        - it has no hardware (MAC) address
                        - its MTU is 1420, WireGuard's default
  FAIL   IPv6 route     IPv6 traffic leaves via eth0 while IPv4 uses wg0, so IPv6 bypasses the VPN.
                        - Turn on your VPN's IPv6 leak protection, or disable IPv6 while connected.
  PASS   DNS servers    The nameserver is reached via wg0, the same interface as your traffic.
                        - 10.64.0.1: reached via wg0

Remote checks (contacted ipv4.am.i.mullvad.net, ipv6.am.i.mullvad.net, bash.ws)
  PASS   IPv4 exit      Exits at 203.0.113.7 (Example VPN Hosting, Amsterdam, Netherlands), not your ISP (Acme Broadband).
  FAIL   IPv6 exit      Exits at 2001:db8:aaaa:1::99 (Acme Broadband, United States), which is your own ISP.
                        - Turn on your VPN's IPv6 leak protection, or disable IPv6 while connected.
  PASS   DNS leak test  All 4 resolvers belong to Example VPN Hosting, the same network as your exit.
                        - Example VPN Hosting (AS64500, NL), 4 resolvers: 198.51.100.53, 198.51.100.54, 198.51.100.55, +1 more [same network as your exit]

LEAK DETECTED: 2 checks failed.
```

## What it checks

| Check         | Kind   | Catches                                                                          |
| ------------- | ------ | -------------------------------------------------------------------------------- |
| `ipv4-route`  | local  | Traffic leaving through your regular adapter instead of the tunnel               |
| `ipv6-route`  | local  | IPv4-only VPNs that let IPv6 go straight to your ISP                             |
| `dns-servers` | local  | Nameservers (such as your router) that are reached outside the tunnel            |
| `ipv4-exit`   | remote | Traffic that exits on the internet through your own ISP                          |
| `ipv6-exit`   | remote | IPv6 that exits through your ISP, or through a different network than IPv4       |
| `dns-leak`    | remote | DNS lookups performed by your ISP's resolvers, as seen by a real DNS leak test   |

**Local checks send no traffic.** They ask the OS which interface it *would*
use, by connecting a UDP socket, which picks a route without sending a packet.
**Remote checks** confirm what the internet actually sees.

The tool also understands some awkward setups:

- **WSL2 mirrored networking**, where a WireGuard adapter appears as a plain
  `ethN` with a MAC address. Leak verdicts are based on consistency (IPv6 vs
  IPv4, DNS vs traffic), not on interface names.
- **WSL DNS tunneling** and **systemd-resolved**. The stub resolver is looked
  through to its real upstream servers, or the result is explained.

## Install

```sh
go install github.com/SaitejaGarlapati/vpn-leak-checker/cmd/vpnleak@latest
```

Or download a binary for Linux, macOS or Windows from
[Releases](https://github.com/SaitejaGarlapati/vpn-leak-checker/releases).
Verify it with `SHA256SUMS`.

## Usage

```sh
vpnleak                      # run all checks
vpnleak --offline            # local checks only; sends nothing
vpnleak --redact             # hide IPs, cities and your ISP, for sharing output
vpnleak --json               # machine-readable output
vpnleak --vpn-iface wg0      # fail if traffic leaves through anything but wg0
vpnleak --strict             # treat warnings as failures (exit 1)
```

### Teach it who your ISP is (recommended)

Without a baseline, `vpnleak` can tell you *where* your traffic exits, but not
whether that's your ISP. Record one once, **with the VPN off**:

```sh
vpnleak baseline
```

This saves your ISP's name and public IP to your config directory (readable
only by you). It refuses to record anything while your traffic looks tunneled,
so you can't accidentally save your VPN as your "ISP".

If you'd rather not send your real IP to the lookup service, name your ISP
instead. This contacts nothing:

```sh
vpnleak baseline --isp "Your ISP's name"
```

Use `vpnleak baseline --show` to view the baseline and `--clear` to delete it.

### In scripts

| Exit code | Meaning                                                          |
| --------- | ---------------------------------------------------------------- |
| `0`       | No leaks detected                                                |
| `1`       | Leak detected (or a warning, with `--strict`)                    |
| `2`       | A check couldn't run, so leaks can't be ruled out; or bad usage  |

For example, to show a desktop notification if a leak appears:

```sh
vpnleak --json > /tmp/vpnleak.json || notify-send "VPN leak!" "$(jq -r .headline /tmp/vpnleak.json)"
```

## Privacy

A leak checker that leaks would be ironic, so:

- **Local checks send nothing.** `--offline` runs only those.
- **Remote checks** contact exactly three hosts, and every report lists them:
  `ipv4.am.i.mullvad.net` and `ipv6.am.i.mullvad.net` (your exit IP, run by
  the privacy-focused VPN provider Mullvad), and `bash.ws` (the DNS leak test).
  They learn your current exit IP address, which is the thing being measured.
- No telemetry, no update checks. The User-Agent is just `vpnleak/<version>`.
- Proxy environment variables are ignored on purpose, so the tool measures the
  path that ordinary apps take.
- Zero third-party Go dependencies.

## Limitations

- It's a point-in-time check: it can't see a leak that happens while the VPN
  reconnects. A `--watch` mode is planned.
- It tests the system's DNS path. Apps that bring their own DNS (for example a
  browser with DNS-over-HTTPS turned on) aren't covered, and neither are
  WebRTC leaks, which happen inside browsers; use a browser-based test for
  those.
- On Windows, the DNS settings check is skipped, but the remote DNS leak test
  still runs.

## How it works

See [docs/DESIGN.md](docs/DESIGN.md) for the architecture, the reasoning behind
each check, and the design and code reviews that shaped it.

## Development

```sh
go test -race ./...
go vet ./...
go build ./cmd/vpnleak
```

Evaluation is a pure function of gathered facts, so most behavior is covered by
table-driven scenario tests in
[`internal/verdict`](internal/verdict/evaluate_test.go) that need no network.

To make a release, push a tag such as `v0.1.0`; the release workflow builds and
publishes the binaries.

## License

[MIT](LICENSE)
