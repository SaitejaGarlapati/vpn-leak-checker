# vpnleak design

## Problem

A VPN is supposed to carry all of your traffic and DNS queries. It often fails
without any visible sign:

1. **Route bypass.** The VPN disconnected, a split-tunnel rule matched, or
   another default route won.
2. **IPv6 leak.** The VPN tunnels IPv4 only, so IPv6 traffic leaves through the
   regular network adapter, straight to your ISP.
3. **DNS leak.** Your traffic is tunneled, but DNS queries still go to your
   ISP's or your router's resolver, so they can see every site you look up.

Browser-based leak tests exist, but they need a browser, can't see local
routing, can't be scripted, and don't explain *why* something leaks.

`vpnleak` answers one question in a few seconds: **is anything escaping my VPN
right now, and why?**

## Goals

- A single static binary with **zero third-party dependencies**, for Linux,
  macOS and Windows.
- Every finding is explained in plain language, with the evidence behind it.
- **Local checks** inspect routing and DNS configuration without sending a
  single packet.
- **Remote checks** observe what the internet actually sees.
- Scriptable: stable exit codes and `--json` output.
- The tool itself must respect privacy (see [Privacy](#privacy-of-the-tool-itself)).

## Non-goals

- WebRTC leaks. These are a browser problem; a CLI can't observe them.
- Continuous monitoring, or testing a kill switch while the VPN reconnects.
- Fixing leaks automatically. The tool reports; you decide.
- Inspecting DNS settings on Windows (the remote DNS test still runs there).

## What counts as a leak

> Traffic or DNS queries that should be inside the tunnel are visible to your
> ISP or local network.

There are two complementary ways to detect that:

- **Locally:** ask the OS which interface it *would* use for public traffic and
  for each DNS server.
- **Remotely:** ask outside services which IP address and which DNS resolvers
  they actually *saw*.

A remote observation can only say "your traffic exits at network X". To say "X
is your ISP" the tool must know who your ISP is. That is what the
[baseline](#baseline) records. Without one, the tool still flags anything it can
prove from consistency alone (for example, IPv6 exiting through a different
network than IPv4).

## Checks

| ID            | Kind   | Question                                              | PASS                                                          | FAIL                                                              |
| ------------- | ------ | ----------------------------------------------------- | ------------------------------------------------------------- | ----------------------------------------------------------------- |
| `ipv4-route`  | local  | Which interface carries public IPv4 traffic?          | It looks like a tunnel, or matches `--vpn-iface`              | It doesn't match `--vpn-iface` (WARN if it just looks physical)   |
| `ipv6-route`  | local  | Which interface carries public IPv6 traffic?          | No IPv6 route, or same interface as IPv4, or tunnel-like      | A different, non-tunnel interface than IPv4                       |
| `dns-servers` | local  | Which interface carries queries to each nameserver?   | Every nameserver is reached via the IPv4 interface            | Any nameserver is reached via another interface                   |
| `ipv4-exit`   | remote | Which network does IPv4 traffic exit from?            | Not your ISP (needs a baseline; INFO without one)             | Your ISP                                                          |
| `ipv6-exit`   | remote | Which network does IPv6 traffic exit from?            | No IPv6 connectivity, or the same network as IPv4             | Your ISP, or a different network than IPv4 (WARN if a baseline rules out the ISP) |
| `dns-leak`    | remote | Which resolvers actually perform your DNS lookups?    | All belong to the same network as your exit                   | Any belongs to your ISP (WARN for an unrelated third party)       |

Statuses: `pass`, `info` (nothing to judge), `skip`, `warn` (worth a look),
`error` (couldn't check), `fail` (a leak).

### How the local checks work

**The UDP connect trick.** Calling `connect()` on a UDP socket makes the kernel
pick a route and a source address *without sending any packet*. Mapping that
source address back to an interface tells us exactly where traffic to a given
destination would go. This approach:

- works the same on Linux, macOS and Windows, and needs no root;
- avoids parsing platform-specific routing tables;
- respects policy routing (for example `wg-quick`'s fwmark rules), because the
  kernel itself makes the decision.

**Tunnel hints.** An interface looks like a tunnel if its name is typical of
VPN software (`wg*`, `tun*`, `utun*`, `nordlynx`, ...), it is point-to-point,
it has no MAC address, or its MTU is 1420 (WireGuard's default). Other MTUs
below 1500 are only supporting evidence, because cloud VMs (1460 on Google
Cloud) and PPPoE links (1492) use them without any VPN. Hints are only ever
used to explain a result or to choose between PASS and WARN. Leak verdicts come
from consistency (IPv6 vs IPv4, DNS vs IPv4) or from an explicit `--vpn-iface`.

**DNS configuration.** The nameservers come from `/etc/resolv.conf`. When that
file points at the systemd-resolved stub (`127.0.0.53`), the real upstream
servers are read from `/run/systemd/resolve/resolv.conf`. When a nameserver
lives on the loopback interface (a local forwarder, or WSL's DNS tunneling
proxy), its real path isn't visible locally. That is reported as INFO, and the
remote DNS leak test decides. Search domains are reported too, because
single-label lookups get them appended, which reveals the domain to your DNS
provider.

### How the remote checks work

**Exit IPs.** The tool calls `https://ipv4.am.i.mullvad.net/json` and
`https://ipv6.am.i.mullvad.net/json` with the dialer pinned to `tcp4` and
`tcp6`, so each address family is measured separately. If the IPv6 connection
can't be established at all, nothing can leak over IPv6, so the result is a
PASS. A failure after connecting (TLS, HTTP or parse error) is an ERROR.
`HTTP(S)_PROXY` is deliberately ignored, because the tool measures the direct
path that ordinary apps use.

**DNS leak test** (using bash.ws):

1. Fetch a fresh test ID.
2. Resolve ten names of the form `<n>.<id>.bash.ws.` through the **system
   resolver**, the same path apps use. The names end in a dot so that search
   domains are never appended.
3. Fetch the list of resolver IPs that queried bash.ws's authoritative servers
   for those names, with each resolver's ASN, organization and country. The
   same response describes the exit IP that fetched the results.

The test ID comes from a remote server and is used to build hostnames and URLs,
so it is validated against `^[a-z0-9]{8,64}$` before use.

**Comparing resolvers with the exit.** The most reliable comparison is between
data from the same IP database. So a resolver is "on your exit's network" when
its ASN equals the ASN bash.ws reports for your exit. That exit is trusted only
if it is your IPv4 exit, or an IPv6 exit on the same network, so an IPv6 leak
can never become the reference. Otherwise the tool falls back to comparing
organization names.

**Comparing organizations.** Different services spell the same operator
differently ("Example Hosting Ltd" vs "EXAMPLE HOSTING LIMITED"). Names are
lower-cased and split into words, legal-form words (`ltd`, `inc`, `gmbh`, ...)
are dropped, and two names match if one word list is a prefix of the other. So
"Globex" matches "Globex Cable Communications", but "Online SAS" doesn't
match "Hetzner Online".

## Baseline

`vpnleak baseline`, run once **with the VPN off**, records your ISP's identity:

- your public IPv4 address, your public IPv6 address (matched by /64 prefix,
  because ISPs rotate addresses inside a prefix), and the organization names;
- stored at `<user config dir>/vpnleak/baseline.json` with mode `0600`, and
  written atomically.

Safeguards:

- It refuses to record if traffic currently leaves through a tunnel-like
  interface or a known VPN exit. Recording your VPN as your "ISP" would make
  every later run fail. `--force` overrides this.
- `vpnleak baseline --isp "Name"` records an ISP name without contacting any
  server, for people who don't want their real IP sent anywhere.
- `--show` and `--clear` inspect and remove the baseline.

## Architecture

```
               +-------------+     Facts      +------------------+   []Result   +---------------+
 cmd/vpnleak ->| probe       | -------------> | verdict          | -----------> | report        |
  (flags,      | Gather()    |  (raw data,    | Evaluate()       |              | Text() JSON() |
   wiring)     | all I/O     |   no opinions) | pure functions   |              |               |
               +-------------+                +------------------+              +---------------+
                 |  Local (routes, files)            ^
                 |  ExitLookup (Mullvad)             | baseline.Load()
                 |  DNSLeakTest (bash.ws)            | orgname.Same()
```

| Package             | Responsibility                                                         |
| ------------------- | ---------------------------------------------------------------------- |
| `internal/probe`    | Gathers raw facts. The only package that touches the network or OS.    |
| `internal/verdict`  | Turns facts into results. Pure and deterministic: no I/O at all.       |
| `internal/baseline` | Loads and saves the ISP baseline.                                      |
| `internal/orgname`  | Compares organization names across services.                           |
| `internal/report`   | Renders results as colored text or JSON.                               |
| `cmd/vpnleak`       | Flags, subcommands, wiring and exit codes.                             |

Why gather first and evaluate second:

- Several checks depend on other checks' data (IPv6 exit vs IPv4 exit, DNS
  resolvers vs exit network). Gathering everything first removes ordering
  problems between checks.
- Evaluation is a pure function of `Facts`, so every scenario (WSL, IPv6 leak,
  ISP DNS, and so on) is a table-driven unit test with no network.
- The remote probes run concurrently, so a full run takes about as long as the
  slowest single request.

## Output and exit codes

The human output groups local and remote checks, puts one line per check, and
indents the evidence underneath. Color is used only on a TTY, and `NO_COLOR` and
`--no-color` are honored.

| Exit code | Meaning                                                                  |
| --------- | ------------------------------------------------------------------------ |
| 0         | No leaks detected (warnings allowed unless `--strict`)                   |
| 1         | A leak was detected (or a warning, with `--strict`)                      |
| 2         | A check couldn't run, so leaks can't be ruled out; or a usage error      |

A leak always wins over an error: if anything FAILs, the exit code is 1.

## Privacy of the tool itself

A leak checker that leaks would be ironic.

- Local checks send **nothing**. `--offline` runs only those.
- Every report lists exactly which hosts were contacted.
- Requests carry no identifiers. The User-Agent is `vpnleak/<version>`. There
  is no telemetry and no update check.
- What the services learn: your current exit IP (that *is* the measurement) and
  that someone ran a leak test.
- `--redact` hides what identifies you, so output can be pasted into an issue:
  public IP addresses, cities, DNS search domains, and any network the
  baseline identifies as your ISP. Private addresses and other networks' names
  stay, because they're needed to understand the result.
- The baseline stays on your machine (mode `0600`). `--isp` avoids network
  access entirely.
- Zero third-party Go modules means a minimal supply-chain surface.

## Testing

- `verdict`: table-driven scenario tests (healthy WireGuard, VPN off, IPv6
  route leak, LAN DNS, WSL proxy, ISP DNS, third-party DNS, offline, redaction,
  exit-code precedence).
- `probe`: resolv.conf parsing, systemd-resolved substitution, Mullvad and
  bash.ws clients against `httptest` servers, unreachable vs failed detection,
  and rejection of a malicious test ID.
- `orgname`, `baseline` (round trip, `0600` permissions), `report` (text and
  JSON).
- `cmd/vpnleak`: an end-to-end `--offline --json` run against the real OS
  (which sends no traffic, so it is safe in CI), and a test that renders the
  README's sample output through the real code, so the docs can't drift from
  the tool.
- CI runs `go vet`, `staticcheck`, `gofmt` and `go test -race` on Linux, macOS
  and Windows.
