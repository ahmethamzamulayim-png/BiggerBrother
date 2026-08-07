<p align="center">
  <img src="docs/logo.svg" width="96" alt="BiggerBrother">
</p>

<h1 align="center">BiggerBrother</h1>

<p align="center"><em>There are big brothers watching you.<br>This one watches them.</em></p>

---

**A local-only traffic observatory for Windows.** It answers one question:
*what is my computer talking to, which program started the conversation, and who
ultimately owns the other end?*

The surveillance points inward, at your own machine, and the data never leaves
it.

Think Pi-hole, but running **on** the machine instead of beside it — so every
record is attributed to the process that caused it. Plus an in-browser request
recorder that shows exactly which trackers your cookies were handed to, and
best-effort blocking.

> **It is an observatory, not a firewall.** It runs in user mode with no kernel
> driver, so it cannot stop a connection before it happens and cannot block a
> single process. [What this cannot do](#what-this-cannot-do) is worth reading
> before you rely on it to stop anything.

Nothing leaves the machine. No cloud, no telemetry, no accounts. Enrichment data
is downloaded once, on request, from pinned URLs, and every one of those requests
is logged where you can read it.

---

## What it actually shows you

One page load of a news site, recorded with `--inspect`:

```
266 requests · 229 third-party · 8 tracker companies handed an identifier

bbc.com                    14 cookies sent  optimizelyEndUserId, _chartbeat2, _pcid, pa_vid …
doubleclick.net             1 cookie sent   IDE
scorecardresearch.com       2 cookies sent  UID, XID
dotmetrics.net              2 cookies sent  DotMetrics.DeviceKey, DotMetrics.UniqueUserIdentityCookie

POST api.permutive.com          2,765 bytes   (behavioural profile update)
POST elb.the-ozone-project.com  4,255 bytes   (real-time ad bid request)
```

And at the OS level, for every process on the machine — including the ones that
never touch the Windows DNS resolver:

```
ORGANIZATION              SHARE    APPS  IPS  CC   SENT      RECV
GOOGLE                    16.3%       1   19  US   265.1 KB  1.0 MB
OPERASOFTWARE              3.0%       3    6  US    87.7 KB  195.7 KB
MICROSOFT-CORP-MSN         1.7%       3    6  US    16.2 KB  112.5 KB
ANTHROPIC                  0.3%       2    1  US   791.5 KB  22.0 KB
```





**What is unusual here** is the pairing: OS-level per-process attribution *and*
in-browser request capture in one database. Firewalls do not inspect browser
requests; web measurement tools do not know which process made them. Being able
to ask "which process opened this socket" and "which cookies did that page hand
to whom" against the same store is the part I have not seen elsewhere.

The other deliberate choice is **reporting your own blind spots**. Dropped ETW
events, inferred-versus-observed hostnames, stale datasets and unattributed
processes are all surfaced rather than hidden. A monitor that quietly
under-reports is worse than none, because it manufactures false confidence.

---

## What this cannot do

**BiggerBrother is an observatory with best-effort intervention. It is not a
firewall.** It runs entirely in user mode — there is no kernel driver — and that
one decision sets every limit below. Read this before relying on it to stop
anything.

**It cannot block a connection before it happens.** Everything here reacts to
traffic that has already been observed. A real firewall sits in the connection
path and decides before the packet leaves; this watches, then responds. For most
destinations the first connection succeeds.

**It cannot block a single process.** Windows Filtering Platform's user-mode API
matches on executable path, user account and app container — there is no
process-id condition. Blocking is therefore *per executable*: switching off
`chrome.exe` stops every Chrome process, not one tab's renderer. Per-process
denial needs a kernel callout driver, which the kernel invokes per connection
with the originating PID in its metadata. That means a signed driver, an EV
certificate, Microsoft attestation signing per revision, and a class of bug whose
symptom is a bluescreen. Deliberately out of scope.

**Its per-process control is connection destruction, not prevention.** The "Cut"
and "Choke" actions tear down a PID's established connections via `SetTcpEntry`.
Consequences, stated plainly:

  * **IPv4 TCP only.** There is no equivalent call for UDP or IPv6, so QUIC,
    DNS and IPv6 traffic are untouched.
  * **New connections still open.** Choke re-runs on a timer, so a short request
    can complete between sweeps.
  * A determined program reconnects immediately and will mostly win.

**It cannot prompt you to allow or deny.** Interactive "this app wants to
connect" dialogs require holding the connection open while you decide, which
again needs a driver.

**It cannot see inside TLS.** No proxy, no root certificate — by choice, since
both are a permanent machine-wide weakening. `--inspect` gets request contents
from inside the browser instead, and only for browsers, only while running.

**`--inspect` cannot use your normal browser profile.** It launches a separate,
empty profile at `%LOCALAPPDATA%\BiggerBrother\inspect-profile`, because Chromium
refuses `--remote-debugging-port` on the default profile. That refusal is a
security feature, not an obstacle to route around: the debugging port is
unauthenticated local control of the browser, so anything able to reach it could
read every cookie and session token you hold. Pointing it at your signed-in
profile would hand your sessions to any process on the machine.

The practical consequence is that cookies you see are the ones sites set on a
fresh profile during that session — a floor, not a ceiling. Your real profile
carries more. To observe real browsing, either sign in to the inspect profile and
use it deliberately, or write a browser extension using the `webRequest` API,
which works in your own profile with no debugging port open. Copying your profile
mostly does not work: Chrome's app-bound encryption ties cookie values to the
original profile.

Firefox is not supported by `--inspect` at all; it exposes a different debugging
protocol.

**Blocks vanish when it exits.** WFP filters live in a dynamic session, so
closing the collector restores every application's access. That is a safety
feature, not an oversight — but it means this cannot enforce anything while it
is not running.

### What it does well instead

Attribution and context, which is where a driver has no advantage:

  * Every DNS query with the process that issued it, from one ETW event
  * Every socket, including from applications that bypass the Windows resolver
  * Who owns the far end — company, network, country — from offline datasets
  * What a web page actually sent: URLs, cookie names, upload sizes, third-party
    classification, without touching TLS
  * An honest account of its own blind spots (see Health)

Use it to find out what your machine is doing. Use a real firewall to stop it.

---

## Architecture

```
src/
  BiggerBrother.Core/              parsing, storage, enrichment, WFP interop
    DnsQueryResultsParser.cs       the fragile ETW DNS answer format
    NetworkFieldDecoder.cs         address/port decoding for Kernel-Network
    ProcessIdentity.cs             image path, version info, Authenticode verification
    EventStore.cs                  batched SQLite writer
    HttpCapture.cs                 DevTools Protocol event parsing
    Enrichment/                    Public Suffix List, ASN ranges, tracker ownership
    Dns/                           wire format, blocklist, sinkhole resolver
    Wfp/                           filter interop, journal, engine wrapper
  BiggerBrother.Collector/         the daemon: ETW session, dashboard, all commands
  biggerbrother-unblock/           standalone recovery tool (see Safety)
tests/BiggerBrother.Core.Tests/    130 tests
```

**Data sources**

| Source | What it gives | Why |
|---|---|---|
| `Microsoft-Windows-DNS-Client` ETW | domain + resolved IPs + **owning PID** | Fires inside the calling process, so the header PID is the real originator, not `dnscache`. One event carries the whole correlation. |
| `Microsoft-Windows-Kernel-Network` ETW | PID, remote address, ports, byte counts | Catches everything that bypasses the Windows resolver — DoH browsers, Tor, hardcoded IPs. |
| Kernel process provider | PID → image at event time | ETW delivery is buffered; looking a PID up in the callback misses every short-lived process. |
| Chrome DevTools Protocol | full request URLs, cookies, POST sizes | Reads inside the browser, before TLS. No proxy, no certificate, no weakened transport. |

---

## Usage

Windows 10 22H2 or Windows 11.

### Installed

Run `BiggerBrother-1.0.0-setup.exe`. It is self-contained, so no .NET runtime is
needed. You get a tray application with the eye icon: double-click it for the
dashboard in a real window, right-click for the menu.

The installer checks for the **Microsoft Edge WebView2 Runtime** and offers the
download if it is absent — a clean Windows install does not always have it. Without
it the app still captures, and the dashboard works in any browser.

**Uninstalling removes every firewall filter and restores DNS**, then leaves your
captured data alone (it is a record of your own browsing; deleting it is your call).

### From source

Requires the [.NET 8 SDK](https://dotnet.microsoft.com/download).

```powershell
# One-time: fetch enrichment datasets (the only outbound calls this program makes)
dotnet run --project src\BiggerBrother.Collector -c Release -- --update-data

# The application (tray + window)
dotnet build -c Release
src\BiggerBrother.App\bin\Release\net8.0-windows\BiggerBrother.exe

# Or just the capture engine, with the dashboard at http://127.0.0.1:7654
dotnet run --project src\BiggerBrother.Collector -c Release

# Build the installer into dist\
installer\build.ps1
```

| Command | What it does | Admin |
|---|---|---|
| *(no arguments)* | Capture DNS + network traffic, serve the dashboard | yes |
| `--dashboard` | Browse previously captured data, no capture | no |
| `--report` | Terminal summary — top talkers, destinations, domains | no |
| `--inspect [--url X]` | Record browser requests via DevTools Protocol, in a separate profile | no |
| `--update-data` | Download enrichment datasets and blocklist | no |
| `--check <ip\|domain>` | Verify enrichment against a known value | no |
| `--sinkhole` | Local DNS resolver, blocks listed domains, forwards over DoH | yes |
| `--set-dns` / `--restore-dns` | Point the machine at the sinkhole, and undo | yes |
| `--block` / `--allow` / `--unblock <domain>` | Manage your own DNS rules | no |
| `--wfp-block-app <exe> [--commit]` | Per-application firewall block (dry run by default) | yes |
| `--wfp-status` / `--wfp-clear` | Inspect and remove active filters | yes |
| `--last-night` / `--weekly` / `--report-html` | Write a standalone HTML report (`--open` to view) | no |
| `--install-autostart` / `--remove-autostart` | Capture at boot as SYSTEM, before sign-in | yes |

Useful flags: `--quiet`, `--db <path>`, `--data <dir>`, `--port <n>`,
`--upstream cloudflare|google|quad9`, `--remote-ip <addr>`, `--capture-bodies`.

---

## Safety

This program can change two things that will take your machine off the network if
they go wrong. Both are opt-in, both are reversible, and neither happens by
default.

### Firewall filters (`--wfp-*`)

WFP filters added to a persistent engine survive the process exiting *and*
survive uninstall. simplewall users have bricked their networking this way. So:

- Filters are installed in a **dynamic session** — the kernel removes them when
  the process exits, including on a crash or a hard kill. **Verified**: killing
  the process via Task Manager left zero filters behind.
- Every filter key is written to a **plain-text journal before** the kernel is
  asked to install it (`%ProgramData%\BiggerBrother\wfp-filters.journal`). A recorded
  filter that failed to install is noise; an installed filter that was never
  recorded is unrecoverable.
- A filter with **no conditions** matches every connection on the layer. The code
  refuses to build one.
- Teardown sweeps **both** the kernel's own view (by provider GUID) and the
  journal, because either alone can miss cases.
- `--wfp-block-app` is a **dry run** unless you pass `--commit`.

**If anything is blocked and you cannot fix it**, run as Administrator:

```
publish\unblock\biggerbrother-unblock.exe
```

A separate 148 KB executable with no database, no ETW and no network use, so it
still runs when the main program will not.

### DNS settings (`--set-dns`)

Your current DNS servers are written to
`%ProgramData%\BiggerBrother\dns-settings-backup.txt` **before** anything changes, so
`--restore-dns` works even after a crash. With no backup it falls back to DHCP,
which restores working DNS regardless.

### Other constraints

- **Loopback only.** The dashboard binds `127.0.0.1` and is never exposed on a
  network interface, even behind authentication. (Verified: refuses connections
  on the LAN address.)
- **The database is a complete record of your browsing.** It lives in
  `%ProgramData%\BiggerBrother` and is git-ignored. Treat it accordingly.
- **Cookie values are never recorded**, only names. The names tell you who tagged
  you; the values are session tokens whose only use to an attacker is theft.
- **POST bodies are size-only** unless you pass `--capture-bodies`, which warns
  first, because anything typed into a form during that session lands on disk in
  cleartext.
- **Nothing is ever auto-blocked.** Every rule is an explicit human action.
- **No TLS interception, ever.** No MITM proxy, no root certificate. That is a
  permanent machine-wide weakening in exchange for partial visibility, and it
  breaks certificate-pinned software anyway. `--inspect` gets the same data from
  inside the browser instead.

---

## Data sources and licences

Datasets are **downloaded at runtime** into `data/` and are **not redistributed
in this repository**. `data/` is git-ignored, deliberately — several of these
licences would otherwise attach to the repo.

| Dataset | Licence | Used for |
|---|---|---|
| [Public Suffix List](https://publicsuffix.org/) | MPL 2.0 | Folding hostnames to registrable domains |
| [iptoasn.com](https://iptoasn.com/) | Free to use | IP → ASN, organisation, country |
| [DuckDuckGo Tracker Radar](https://github.com/duckduckgo/tracker-radar) | **CC BY-NC-SA 4.0** | Domain → owning company |
| [Disconnect tracking protection](https://github.com/disconnectme/disconnect-tracking-protection) | GPL-3.0 | Tracker classification and categories |
| [StevenBlack/hosts](https://github.com/StevenBlack/hosts) | MIT | Sinkhole blocklist |

> **Note the Tracker Radar licence is non-commercial.** It is fine for a personal
> or open-source tool with attribution, but it cannot be bundled into a commercial
> product.

Also uses [Microsoft.Diagnostics.Tracing.TraceEvent](https://github.com/microsoft/perfview)
(MIT) and `Microsoft.Data.Sqlite` (MIT).

---

## Licence

[MIT](LICENSE) for the code. The enrichment datasets are downloaded at runtime,
not redistributed here, and carry their own terms — see the licence file and the
Data sources table above. Tracker Radar in particular is non-commercial.
