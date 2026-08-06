using System.Net.WebSockets;
using System.Security.Principal;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;
using BiggerBrother.Collector;
using BiggerBrother.Core;
using BiggerBrother.Core.Enrichment;
using BiggerBrother.Core.Wfp;

const string SessionName = "BiggerBrother";
var dnsClientProviderGuid = new Guid("1C95126E-7EEA-49A9-A3FE-A378B03DDB4D");
const int QueryIssued = 3006;
const int QueryCompleted = 3008;

var quiet = args.Contains("--quiet");
var dbPath = ArgValue("--db") ?? BiggerBrotherDb.DefaultPath;
var dataDir = ArgValue("--data") ?? DatasetDownloader.DefaultDirectory;
var port = int.TryParse(ArgValue("--port"), out var parsedPort) ? parsedPort : 7654;
var startedUtc = DateTime.UtcNow;

// Reading the database needs no ETW session, so this runs before the elevation
// check — and works while a collector is running, since SQLite allows concurrent readers.
if (args.Contains("--report"))
{
    Report.Print(dbPath);
    return 0;
}

// Spot-check enrichment against a known IP or hostname, so the Organizations view
// can be verified against a manual sample rather than trusted.
if (ArgValue("--check") is { } probe)
{
    var check = Enricher.Load(dataDir);
    Console.WriteLine($"{check.Status}\n");

    if (System.Net.IPAddress.TryParse(probe, out var probeIp))
    {
        var asn = check.Asn.Lookup(probeIp);
        Console.WriteLine(asn is { } a
            ? $"{probe}\n  ASN     AS{a.Asn}\n  org     {a.Organization}\n  country {a.Country}"
            : $"{probe}\n  no ASN range matched");
        return 0;
    }

    var registrable = check.Suffixes.GetRegistrableDomain(probe);
    var intel = check.Intel.Lookup(registrable);
    Console.WriteLine($"{probe}\n  registrable  {registrable}\n  owner        {intel.Entity ?? "(unknown)"}");
    Console.WriteLine($"  category     {intel.Category ?? "-"}\n  tracker      {intel.IsTracker}\n  source       {intel.Source ?? "-"}");
    return 0;
}

// The only outbound calls BiggerBrother ever makes, and only when explicitly asked (§10).
if (args.Contains("--update-data"))
{
    Console.WriteLine($"Downloading enrichment datasets to {dataDir}");
    Console.WriteLine("These are the only network requests BiggerBrother makes; each is logged to outbound-calls.log.\n");
    await DatasetDownloader.UpdateAllAsync(dataDir, Console.WriteLine);
    Console.WriteLine($"\n{Enricher.Load(dataDir).Status}");
    return 0;
}

// --- WFP per-application blocking (Phase 5) ------------------------------------
// Filters live in a dynamic session, so they exist only while this command runs.
// That is deliberate: nothing BiggerBrother installs can outlive the process.

if (args.Contains("--wfp-status"))
{
    var journal = new FilterJournal(FilterJournal.DefaultPath);
    Console.WriteLine($"Journal: {journal.Path}");

    foreach (var (name, actual, expected) in WfpLayout.Check())
        Console.WriteLine($"  layout {name,-24} {actual,4} bytes (expected {expected})");

    var outstanding = journal.OutstandingFilters();

    if (!IsElevated())
    {
        Console.WriteLine($"\n{outstanding.Count} filter(s) recorded as installed and not removed:");
        foreach (var entry in outstanding)
            Console.WriteLine($"  {entry.TimestampUtc:u}  {entry.Layer}  {entry.Target}");

        Console.WriteLine("\n(Run elevated to check these against the kernel — the journal alone cannot");
        Console.WriteLine(" tell whether a filter is still live, only that it was never recorded as removed.)");
        return 0;
    }

    try
    {
        using var engine = WfpEngine.OpenForCleanup(journal);
        var liveKeys = engine.EnumerateOurFilters().Select(f => f.Key).ToHashSet();

        if (outstanding.Count > 0)
        {
            Console.WriteLine($"\n{outstanding.Count} journal entr(ies) not recorded as removed:");
            foreach (var entry in outstanding)
            {
                var state = liveKeys.Contains(entry.FilterKey)
                    ? "LIVE — currently blocking"
                    : "cleared — kernel confirms it is gone";

                Console.WriteLine($"  {entry.TimestampUtc:u}  {entry.Layer}  {entry.Target}\n      {state}");
            }
        }

        // Filters removed by the kernel on a hard kill leave the journal saying
        // "installed" forever; recording the truth keeps a real warning meaningful.
        var (live, cleared) = engine.ReconcileJournal();

        Console.WriteLine($"\nKernel reports {liveKeys.Count} live BiggerBrother filter(s).");
        if (cleared > 0)
            Console.WriteLine($"Reconciled {cleared} stale journal entr(ies) that the kernel had already removed.");

        Console.WriteLine(live == 0 && liveKeys.Count == 0
            ? "Nothing is being blocked by BiggerBrother."
            : $"{Math.Max(live, liveKeys.Count)} filter(s) active.");
    }
    catch (WfpException e)
    {
        Console.Error.WriteLine($"Could not query WFP: {e.Message}");
    }

    return 0;
}

if (args.Contains("--wfp-clear"))
{
    if (!IsElevated())
    {
        Console.Error.WriteLine("Removing filters needs Administrator.");
        return 1;
    }

    using var engine = WfpEngine.OpenForCleanup(new FilterJournal(FilterJournal.DefaultPath));
    var removed = engine.RemoveAll(Console.WriteLine);
    Console.WriteLine(removed == 0 ? "No BiggerBrother filters present." : $"Removed {removed} filter(s).");
    return 0;
}

if (ArgValue("--wfp-block-app") is { } blockAppPath)
{
    var remote = ArgValue("--remote-ip");
    var remoteAddress = remote is null ? null : System.Net.IPAddress.Parse(remote);
    var dryRun = !args.Contains("--commit");

    Console.WriteLine($"Application: {blockAppPath}");
    Console.WriteLine($"Restriction: {(remoteAddress is null ? "all outbound connections" : $"connections to {remoteAddress} only")}");

    if (!File.Exists(blockAppPath))
    {
        Console.Error.WriteLine("\nThat file does not exist. Refusing to create a filter for a path that cannot be verified.");
        return 1;
    }

    if (dryRun)
    {
        Console.WriteLine("""

            DRY RUN — nothing was installed.

            Re-run with --commit to apply. The filter exists only while that command is
            running: press Ctrl+C, or kill the process, and Windows removes it. Recovery
            tool if anything goes wrong:  biggerbrother-unblock.exe
            """);
        return 0;
    }

    if (!IsElevated())
    {
        Console.Error.WriteLine("\nInstalling filters needs Administrator.");
        return 1;
    }

    using var wfpCts = new CancellationTokenSource();
    Console.CancelKeyPress += (_, e) => { e.Cancel = true; wfpCts.Cancel(); };

    var wfpJournal = new FilterJournal(FilterJournal.DefaultPath);
    using var wfpEngine = WfpEngine.OpenDynamic(wfpJournal);

    // Clear leftovers before adding, so a previous crash cannot accumulate rules.
    var swept = wfpEngine.RemoveAll();
    if (swept > 0)
        Console.WriteLine($"Swept {swept} leftover filter(s) from a previous run.");

    var keys = wfpEngine.BlockApplication(blockAppPath, remoteAddress, ArgValue("--reason") ?? "manual");

    Console.WriteLine($"""

        BLOCKING NOW — {keys.Count} filter(s) installed.
        Journal: {wfpJournal.Path}

        These filters exist only while this process runs. Press Ctrl+C to remove them.
        """);

    try
    {
        await Task.Delay(Timeout.Infinite, wfpCts.Token);
    }
    catch (OperationCanceledException) { }

    var cleared = wfpEngine.RemoveAll(Console.WriteLine);
    Console.WriteLine($"\nRemoved {cleared} filter(s). Networking restored for {Path.GetFileName(blockAppPath)}.");
    return 0;
}

// Capture at boot, before anyone signs in.
//
// This registers a scheduled task running as SYSTEM rather than installing a
// Windows Service. A service would need SCM plumbing for no practical gain here:
// the task starts at boot, runs with the same privileges, and can be inspected and
// removed with built-in tools the user already knows.
if (args.Contains("--install-autostart") || args.Contains("--remove-autostart"))
{
    const string taskName = "BiggerBrother Capture";
    var removing = args.Contains("--remove-autostart");

    if (!IsElevated())
    {
        Console.Error.WriteLine("Registering a boot task needs Administrator.");
        return 1;
    }

    var schtasksArgs = removing
        ? $"/Delete /TN \"{taskName}\" /F"
        : $"/Create /TN \"{taskName}\" /TR \"\\\"{Environment.ProcessPath}\\\" --quiet --data \\\"{dataDir}\\\"\" " +
          "/SC ONSTART /RU SYSTEM /RL HIGHEST /F";

    using var schtasks = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("schtasks", schtasksArgs)
    {
        UseShellExecute = false,
        RedirectStandardOutput = true,
        RedirectStandardError = true,
    });

    schtasks?.WaitForExit(15000);
    var output = (schtasks?.StandardOutput.ReadToEnd() ?? string.Empty) + (schtasks?.StandardError.ReadToEnd() ?? string.Empty);
    Console.WriteLine(output.Trim());

    if (schtasks?.ExitCode == 0 && !removing)
    {
        Console.WriteLine($"""

            Capture will start at boot as SYSTEM, before anyone signs in.
            Inspect it:  schtasks /Query /TN "{taskName}" /V /FO LIST
            Remove it:   --remove-autostart
            """);
    }

    return schtasks?.ExitCode ?? 1;
}

// Reports are plain local HTML files. --last-night defaults to the overnight
// window, where a machine's unattended chatter shows up most clearly.
if (args.Contains("--report-html") || args.Contains("--last-night") || args.Contains("--weekly"))
{
    var (window, title) =
        args.Contains("--weekly") ? (TimeSpan.FromDays(7), "Weekly digest")
        : args.Contains("--last-night") ? (TimeSpan.FromHours(12), "Last night")
        : (TimeSpan.FromHours(double.TryParse(ArgValue("--hours"), out var h) ? h : 24), "Activity report");

    var reportDir = ArgValue("--out") ?? ReportGenerator.DefaultDirectory;
    var reportPath = ReportGenerator.Generate(dbPath, reportDir, window, title);

    Console.WriteLine($"Report written to {reportPath}");

    if (args.Contains("--open"))
        System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(reportPath) { UseShellExecute = true });

    return 0;
}

// Blocking is always an explicit human action — rules are only ever added here or
// from the dashboard, never automatically (§10).
if (ArgValue("--block") is { } blockDomain)
{
    using var ruleDb = BiggerBrotherDb.Open(dbPath);
    SinkholeCommand.AddRule(ruleDb, blockDomain, "block");
    Console.WriteLine($"Blocked {blockDomain} (and all subdomains). Restart the sinkhole to apply.");
    return 0;
}

if (ArgValue("--allow") is { } allowDomain)
{
    using var ruleDb = BiggerBrotherDb.Open(dbPath);
    SinkholeCommand.AddRule(ruleDb, allowDomain, "allow");
    Console.WriteLine($"Allowed {allowDomain} — this overrides any blocklist entry.");
    return 0;
}

if (ArgValue("--unblock") is { } unblockDomain)
{
    using var ruleDb = BiggerBrotherDb.Open(dbPath);
    SinkholeCommand.RemoveRule(ruleDb, unblockDomain);
    Console.WriteLine($"Removed the rule for {unblockDomain}.");
    return 0;
}

if (args.Contains("--set-dns"))
    return SinkholeCommand.SetSystemDns(Console.WriteLine);

if (args.Contains("--restore-dns"))
    return SinkholeCommand.RestoreSystemDns(Console.WriteLine);

if (args.Contains("--sinkhole"))
{
    using var sinkholeCts = new CancellationTokenSource();
    Console.CancelKeyPress += (_, e) => { e.Cancel = true; sinkholeCts.Cancel(); };

    try
    {
        return await SinkholeCommand.RunAsync(
            dbPath, dataDir,
            ArgValue("--upstream") ?? "cloudflare",
            int.TryParse(ArgValue("--dns-port"), out var dnsPort) ? dnsPort : 53,
            args.Contains("--log-allowed"),
            sinkholeCts.Token);
    }
    catch (OperationCanceledException)
    {
        return 0;
    }
}

// Records what the browser itself sends, from inside the browser. No ETW, no elevation.
if (args.Contains("--inspect"))
{
    var browser = CdpInspector.FindBrowser();
    if (browser is null)
    {
        Console.Error.WriteLine("No Chromium browser found (looked for Edge and Chrome). Firefox is not supported by this mode.");
        return 1;
    }

    var capturePostData = args.Contains("--capture-bodies");
    var profileDir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "BiggerBrother", "inspect-profile");
    var cdpPort = int.TryParse(ArgValue("--cdp-port"), out var cp) ? cp : 9222;

    Console.WriteLine($"Browser:  {browser}");
    Console.WriteLine($"Profile:  {profileDir}  (separate from your normal profile)");
    Console.WriteLine("""

        This starts the browser with a debugging port open on loopback. That port is a
        full remote-control channel for this browser instance, so keep the session short
        and close the browser when done. Cookie *values* are never recorded — only names.
        """);

    if (capturePostData)
    {
        Console.WriteLine("""

            WARNING: --capture-bodies stores POST bodies in the database in cleartext.
            Anything you type into a form during this session — passwords included —
            will be written to disk. Only use it on a site you are deliberately testing.
            """);
    }

    Console.WriteLine();

    using var inspectDb = BiggerBrotherDb.Open(dbPath);
    var inspectStore = new HttpRequestStore(inspectDb);
    var inspector = new CdpInspector(Enricher.Load(dataDir).Suffixes, inspectStore, capturePostData);

    using var browserProcess = CdpInspector.Launch(browser, cdpPort, profileDir, ArgValue("--url"));
    using var inspectCts = new CancellationTokenSource();
    Console.CancelKeyPress += (_, e) => { e.Cancel = true; inspectCts.Cancel(); };

    var endpoint = await CdpInspector.WaitForEndpointAsync(cdpPort, TimeSpan.FromSeconds(20), inspectCts.Token);
    if (endpoint is null)
    {
        Console.Error.WriteLine($"Could not reach the debugging port on {cdpPort}. Is another browser already using this profile?");
        return 1;
    }

    // The dashboard is useful here too — the Requests tab updates as you browse.
    var inspectUi = Dashboard.Build(dbPath, port, () => new HealthSnapshot(
        0, 0, 0, 0, "inspect mode", true, startedUtc));
    await inspectUi.StartAsync();
    Console.WriteLine($"Dashboard: http://127.0.0.1:{port}  (Requests tab)");

    try
    {
        await inspector.RunAsync(endpoint, Console.WriteLine, inspectCts.Token);
    }
    catch (OperationCanceledException) { }
    catch (WebSocketException e)
    {
        Console.Error.WriteLine($"Browser disconnected: {e.Message.Trim()}");
    }

    await inspectUi.StopAsync();
    Console.WriteLine($"\nRecorded {inspectStore.Count} requests to {dbPath}");
    return 0;
}

// Browsing already-captured data needs no ETW session and no elevation.
if (args.Contains("--dashboard"))
{
    // Apply schema and migrations before serving: a database written by an older
    // build is missing tables the dashboard queries, which would surface as a 500.
    using (BiggerBrotherDb.Open(dbPath)) { }

    var viewer = Dashboard.Build(dbPath, port, () => new HealthSnapshot(
        0, 0, 0, 0, Enricher.Load(dataDir).Status, Enricher.Load(dataDir).IsLoaded, startedUtc));

    Console.WriteLine($"Dashboard (read-only): http://127.0.0.1:{port}");
    Console.WriteLine("No capture is running — showing previously recorded data. Ctrl+C to stop.");
    await viewer.RunAsync();
    return 0;
}

if (!IsElevated())
{
    Console.Error.WriteLine(
        "BiggerBrother needs Administrator (or membership in 'Performance Log Users') " +
        "to open a real-time ETW session. Re-run this from an elevated prompt.");
    return 1;
}

// ETW sessions are machine-wide and outlive this process. If a previous run
// crashed, the session is still registered under our name and a fresh
// TraceEventSession(SessionName) will fail with "already exists" — so sweep it.
if (TraceEventSession.GetActiveSessionNames().Contains(SessionName))
{
    Console.WriteLine($"Found stale session '{SessionName}' from a previous run, stopping it...");
    using var stale = new TraceEventSession(SessionName, TraceEventSessionOptions.Attach);
    stale.Stop();
}

var processes = new ProcessRegistry();
processes.PrimeFromSnapshot();

var enricher = Enricher.Load(dataDir);
var dnsCache = new DnsResolutionCache();

using var db = BiggerBrotherDb.Open(dbPath);
await using var store = new EventStore(db, enricher);

Console.WriteLine($"Database:   {dbPath}");
Console.WriteLine($"Enrichment: {enricher.Status}");
if (!enricher.IsLoaded)
    Console.WriteLine("            (none loaded — run with --update-data to fetch them)");

using var session = new TraceEventSession(SessionName)
{
    StopOnDispose = true,
    BufferSizeMB = 64,
};

// EventsLost queries the live ETW session, so it must be sampled *before* the
// session is torn down — reading it afterwards throws ERROR_WMI_INSTANCE_NOT_FOUND.
long eventsLost = -1;

void StopSession()
{
    // Sample once. ProcessExit fires after the summary is printed, and re-reading
    // a closed session there would emit a spurious warning.
    if (eventsLost < 0)
        eventsLost = TryReadEventsLost();

    try
    {
        session.Stop();
    }
    catch (Exception e)
    {
        Console.Error.WriteLine($"(session already stopped: {e.Message.Trim()})");
    }
}

long TryReadEventsLost()
{
    try
    {
        return session.EventsLost;
    }
    catch (Exception e)
    {
        // A diagnostic must never take down the collector.
        Console.Error.WriteLine($"(could not read EventsLost: {e.Message.Trim()})");
        return -1;
    }
}

Console.CancelKeyPress += (_, e) =>
{
    e.Cancel = true;
    StopSession();
};
AppDomain.CurrentDomain.ProcessExit += (_, _) => StopSession();

// One session, multiple providers (§3.4).
//
// Process identity comes from the kernel process provider rather than the
// Microsoft-Windows-Kernel-Process manifest provider: the latter's ProcessStart
// event carries ImageName *after* a win:SID field, and TraceEvent's dynamic
// parser cannot decode a SID, so it truncates the payload and ImageName is
// unreachable via PayloadByName. The kernel provider has a typed parser that
// decodes ImageFileName directly.
var kernelProcessEnabled = false;
try
{
    session.EnableKernelProvider(KernelTraceEventParser.Keywords.Process, KernelTraceEventParser.Keywords.None);
    kernelProcessEnabled = true;
}
catch (Exception e)
{
    Console.Error.WriteLine(
        $"WARNING: could not enable kernel process provider ({e.Message.Trim()}). " +
        "Process names will fall back to live lookup and short-lived processes will be missed.");
}

session.EnableProvider(dnsClientProviderGuid);
session.EnableProvider(KernelNetworkEvent.ProviderGuid);

session.Source.Kernel.ProcessStart += data =>
    processes.Record(data.ProcessID, data.ImageFileName, data.TimeStamp.ToUniversalTime());
session.Source.Kernel.ProcessDCStart += data =>
    processes.RecordFromRundown(data.ProcessID, data.ImageFileName);
session.Source.Kernel.ProcessStop += data =>
    processes.MarkDead(data.ProcessID, data.TimeStamp.ToUniversalTime());

// Both remaining providers are manifest providers with no static parser, so they
// are dispatched dynamically on ProviderGuid + event ID.
var networkDecodeFailures = 0;
string? networkFieldNames = null;

long dnsEvents = 0;
long networkEvents = 0;
long bytesSent = 0;
long bytesRecv = 0;

session.Source.Dynamic.All += data =>
{
    if (data.ProviderGuid == dnsClientProviderGuid)
    {
        switch (data.ID)
        {
            case (TraceEventID)QueryIssued:
                if (!quiet)
                    PrintQueryIssued(data);
                break;
            case (TraceEventID)QueryCompleted:
                HandleQueryCompleted(data);
                break;
        }

        return;
    }

    if (data.ProviderGuid == KernelNetworkEvent.ProviderGuid)
        HandleNetworkEvent(data);
};

// Per-app blocking for the dashboard toggle. The rule is stored; the filter is
// not — it lives only in this process's dynamic WFP session.
using var appBlocker = AppBlocker.Create(db, IsElevated(), Console.WriteLine);

if (appBlocker.Available)
{
    Console.WriteLine("Per-app blocking: available (filters are removed when this process exits)");
    var restored = appBlocker.RestoreRules(Console.WriteLine);
    if (restored > 0)
        Console.WriteLine($"Re-applied {restored} block rule(s) you set previously.");
}
else
{
    Console.WriteLine($"Per-app blocking: unavailable ({appBlocker.UnavailableReason})");
}

// Loopback only — never a non-loopback interface, even behind auth (§10).
var dashboard = Dashboard.Build(dbPath, port, () => new HealthSnapshot(
    EventsLost: Math.Max(eventsLost, 0),
    QueueDropped: store.Dropped,
    DnsEvents: Interlocked.Read(ref dnsEvents),
    NetworkEvents: Interlocked.Read(ref networkEvents),
    EnrichmentStatus: enricher.Status,
    EnrichmentLoaded: enricher.IsLoaded,
    StartedUtc: startedUtc), appBlocker);

try
{
    await dashboard.StartAsync();
    Console.WriteLine($"Dashboard:  http://127.0.0.1:{port}");
}
catch (Exception e)
{
    Console.Error.WriteLine($"WARNING: dashboard could not start on port {port} ({e.Message.Trim()}). Capture continues.");
}

Console.WriteLine("\nBiggerBrother Phase 3 — capture + dashboard running. Ctrl+C to stop.\n");

// Network capture is otherwise invisible: it writes straight to the database and
// prints nothing. A capture tool that gives no sign it is capturing cannot be
// trusted, so report throughput on a heartbeat.
using var heartbeat = new Timer(_ =>
{
    var dns = Interlocked.Read(ref dnsEvents);
    var net = Interlocked.Read(ref networkEvents);
    var sent = Interlocked.Read(ref bytesSent);
    var recv = Interlocked.Read(ref bytesRecv);
    var dropped = store.Dropped;

    Console.WriteLine(
        $"[{DateTime.Now:HH:mm:ss}] captured: {dns} DNS · {net} net events · " +
        $"sent {Report.FormatBytes(sent)} · recv {Report.FormatBytes(recv)}" +
        (dropped > 0 ? $" · WARNING {dropped} dropped" : string.Empty));
}, null, TimeSpan.FromSeconds(10), TimeSpan.FromSeconds(10));

session.Source.Process();

// Process() returns once the session is stopped; by then eventsLost is already
// sampled. If we exited some other way, try once more while it may still be live.
if (eventsLost < 0)
    eventsLost = TryReadEventsLost();

await dashboard.StopAsync();
await store.DisposeAsync();

Console.Error.WriteLine(eventsLost switch
{
    > 0 => $"\nWARNING: ETW dropped {eventsLost} events during this run.",
    0 => "\nClean run: 0 events lost.",
    _ => "\nEvents-lost count unavailable (session already closed)."
});

Console.Error.WriteLine(processes.LearnedFromEtw == 0 && kernelProcessEnabled
    ? "WARNING: kernel process provider fed 0 process names — attribution fell back " +
      "to live lookup, so short-lived processes were missed."
    : $"Kernel process provider supplied {processes.LearnedFromEtw} process identities.");

if (store.Dropped > 0)
    Console.Error.WriteLine($"WARNING: write queue full — {store.Dropped} records dropped before reaching the database.");

if (networkDecodeFailures > 0)
    Console.Error.WriteLine(
        $"WARNING: {networkDecodeFailures} network events could not be decoded. " +
        $"Fields present: {networkFieldNames ?? "(none captured)"}");

return 0;

void PrintQueryIssued(TraceEvent data)
{
    var process = processes.Resolve(data.ProcessID, data.TimeStamp.ToUniversalTime());
    var queryName = data.PayloadStringByName("QueryName") ?? "?";
    Console.WriteLine($"{data.TimeStamp:HH:mm:ss.fff}  issued    {process.Name,-24} {queryName}");
}

void HandleQueryCompleted(TraceEvent data)
{
    var tsUtc = data.TimeStamp.ToUniversalTime();
    var process = processes.Resolve(data.ProcessID, tsUtc);
    var queryName = data.PayloadStringByName("QueryName") ?? "?";
    var status = Convert.ToInt64(data.PayloadByName("QueryStatus") ?? -1);
    var queryType = Convert.ToInt32(data.PayloadByName("QueryType") ?? 0);
    var rawResults = data.PayloadStringByName("QueryResults");
    var answers = status == 0 ? DnsQueryResultsParser.Parse(rawResults) : [];

    store.Post(new DnsEventRecord(
        ToUnixMs(tsUtc), process.Key, process.ExePath, queryName, queryType, status, rawResults, answers));
    Interlocked.Increment(ref dnsEvents);

    // Remember IP -> hostname so connections that carry no name can borrow one (§4.5).
    var unixMs = ToUnixMs(tsUtc);
    foreach (var answer in answers)
    {
        if (System.Net.IPAddress.TryParse(answer.Value, out _))
            dnsCache.Record(answer.Value, queryName, unixMs, data.ProcessID);
    }

    if (quiet)
        return;

    if (status != 0)
    {
        Console.WriteLine($"{data.TimeStamp:HH:mm:ss.fff}  failed    {process.Name,-24} {queryName} (status {status})");
        return;
    }

    var ips = answers.Where(a => a.Type is not "CNAME").Select(a => a.Value).ToList();
    var ipList = ips.Count > 0 ? string.Join(", ", ips) : "(no A/AAAA in result)";
    Console.WriteLine($"{data.TimeStamp:HH:mm:ss.fff}  resolved  {process.Name,-24} {queryName} -> {ipList}");
}

void HandleNetworkEvent(TraceEvent data)
{
    if (KernelNetworkEvent.Decode(data) is not { } decoded)
    {
        // Only count events we recognise but failed to read fields from.
        if (KernelNetworkEvent.IsHandled((int)data.ID))
        {
            networkDecodeFailures++;
            networkFieldNames ??= KernelNetworkEvent.PayloadFieldNames(data);
        }

        return;
    }

    var tsUtc = data.TimeStamp.ToUniversalTime();
    var process = processes.Resolve(decoded.Pid, tsUtc);

    Interlocked.Increment(ref networkEvents);
    if (decoded.Direction == KernelNetworkEvent.Direction.Sent)
        Interlocked.Add(ref bytesSent, decoded.Bytes);
    else if (decoded.Direction == KernelNetworkEvent.Direction.Received)
        Interlocked.Add(ref bytesRecv, decoded.Bytes);

    var unixMs = ToUnixMs(tsUtc);
    var resolved = dnsCache.Lookup(decoded.RemoteIp, unixMs, decoded.Pid);

    store.Post(new NetworkEventRecord(
        unixMs,
        process.Key,
        process.ExePath,
        decoded.Protocol,
        decoded.RemoteIp,
        decoded.RemotePort,
        decoded.LocalPort,
        decoded.Direction == KernelNetworkEvent.Direction.Sent ? decoded.Bytes : 0,
        decoded.Direction == KernelNetworkEvent.Direction.Received ? decoded.Bytes : 0,
        resolved?.Hostname,
        resolved?.Source,
        decoded.IsLoopback));
}

static long ToUnixMs(DateTime utc) => new DateTimeOffset(utc, TimeSpan.Zero).ToUnixTimeMilliseconds();

string? ArgValue(string name)
{
    var index = Array.IndexOf(args, name);
    return index >= 0 && index + 1 < args.Length ? args[index + 1] : null;
}

static bool IsElevated()
{
    using var identity = WindowsIdentity.GetCurrent();
    return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
}
