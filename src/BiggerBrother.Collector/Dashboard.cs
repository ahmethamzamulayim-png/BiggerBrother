using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using BiggerBrother.Core;
using BiggerBrother.Core.Enrichment;
using BiggerBrother.Core.Wfp;

namespace BiggerBrother.Collector;

/// <summary>
/// Read-only local dashboard. Binds to loopback only — never 0.0.0.0, not even
/// behind auth (§10) — and opens its own SQLite connections so queries never
/// contend with the writer.
/// </summary>
internal static class Dashboard
{
    public static WebApplication Build(string dbPath, int port, Func<HealthSnapshot> health, AppBlocker? blocker = null)
    {
        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls($"http://127.0.0.1:{port}");
        builder.Services.AddSingleton(new DashboardQueries(dbPath));

        var app = builder.Build();

        // A bare 500 tells the user nothing and leaves no trace, because logging is
        // off. The server binds to loopback only, so returning the actual exception
        // is safe here and turns an opaque failure into a fixable one.
        app.Use(async (context, next) =>
        {
            try
            {
                await next();
            }
            catch (Exception e)
            {
                context.Response.StatusCode = 500;
                context.Response.ContentType = "application/json";
                await context.Response.WriteAsJsonAsync(new
                {
                    error = e.GetType().FullName,
                    message = e.Message,
                    stack = e.StackTrace,
                });

                Console.Error.WriteLine($"dashboard {context.Request.Path} failed: {e}");
            }
        });

        var htmlPath = Path.Combine(AppContext.BaseDirectory, "dashboard.html");
        app.MapGet("/", () => File.Exists(htmlPath)
            ? Results.Content(File.ReadAllText(htmlPath), "text/html; charset=utf-8")
            : Results.Content("dashboard.html missing from the output directory", "text/plain"));

        app.MapGet("/api/summary", (DashboardQueries q) => Results.Json(q.Summary()));
        app.MapGet("/api/live", (DashboardQueries q, long? since) => Results.Json(q.Live(since ?? 0)));
        app.MapGet("/api/apps", (DashboardQueries q) => Results.Json(q.Applications()));
        app.MapGet("/api/orgs", (DashboardQueries q) => Results.Json(q.Organizations()));
        app.MapGet("/api/domains", (DashboardQueries q) => Results.Json(q.Domains()));
        app.MapGet("/api/newtoday", (DashboardQueries q) => Results.Json(q.NewToday()));
        app.MapGet("/api/private-dns", (DashboardQueries q) => Results.Json(q.PrivateDnsUsers()));
        app.MapGet("/api/requests", (DashboardQueries q) => Results.Json(q.Requests()));

        app.MapGet("/api/app", (DashboardQueries q, string path) =>
        {
            var detail = q.ApplicationDetail(path);
            var state = blocker?.State(path) ?? new BlockState(false, false, "blocking not enabled");

            // Live process instances of this executable, so a single one can be cut
            // without touching the others.
            var live = LiveInstances(path, blocker);

            return Results.Json(new
            {
                detail,
                blocked = state.Blocked,
                canBlock = state.Available,
                reason = state.Reason,
                instances = live,
            });
        });

        // Per-process controls. WFP cannot filter by pid, so these tear down the
        // process's TCP connections instead — a weaker guarantee, stated in the UI.
        app.MapPost("/api/process/cut", (ProcessRequest request) =>
        {
            if (blocker is null || !blocker.Available)
                return Results.Json(new { ok = false, error = "needs the elevated collector running" });

            var killed = blocker.CutNow(request.Pid);
            return Results.Json(new { ok = true, killed });
        });

        app.MapPost("/api/process/choke", (ProcessRequest request) =>
        {
            if (blocker is null || !blocker.Available)
                return Results.Json(new { ok = false, error = "needs the elevated collector running" });

            blocker.SetChoke(request.Pid, request.Enabled);
            var killed = request.Enabled ? blocker.CutNow(request.Pid) : 0;
            return Results.Json(new { ok = true, choked = request.Enabled, killed });
        });

        // Block one application's traffic to a single destination.
        app.MapPost("/api/app/block-destination", (DestinationRequest request) =>
        {
            if (blocker is null || !blocker.Available)
                return Results.Json(new { ok = false, error = "blocking not enabled" });

            if (!System.Net.IPAddress.TryParse(request.RemoteIp, out var address))
                return Results.Json(new { ok = false, error = $"not an IP address: {request.RemoteIp}" });

            if (address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
                return Results.Json(new { ok = false, error = "destination blocking currently supports IPv4 only" });

            try
            {
                blocker.SetDestination(request.Path, address, request.Blocked);
                return Results.Json(new { ok = true, blocked = request.Blocked });
            }
            catch (Exception e) when (e is FileNotFoundException or ArgumentException or WfpException)
            {
                return Results.Json(new { ok = false, error = e.Message });
            }
        });

        // Blocking is a state change, so it is POST — never reachable by following
        // a link or loading an image.
        app.MapPost("/api/app/block", (BlockRequest request) =>
        {
            if (blocker is null || !blocker.Available)
                return Results.Json(new { ok = false, error = blocker?.UnavailableReason ?? "blocking not enabled" });

            try
            {
                var state = blocker.Set(request.Path, request.Blocked);
                return Results.Json(new { ok = true, blocked = state.Blocked });
            }
            catch (Exception e) when (e is FileNotFoundException or ArgumentException or WfpException)
            {
                return Results.Json(new { ok = false, error = e.Message });
            }
        });
        app.MapGet("/api/health", (DashboardQueries q) => Results.Json(q.Health(health())));

        return app;
    }

    /// <summary>
    /// Processes of this executable running right now, with their live TCP
    /// connection counts. Read from the OS rather than the database, because the
    /// point is to act on what is running this second.
    /// </summary>
    private static object LiveInstances(string exePath, AppBlocker? blocker)
    {
        List<object> instances = [];

        if (string.IsNullOrWhiteSpace(exePath))
            return instances;

        var connectionsByPid = ProcessNetworkCutter.Connections()
            .Where(c => !System.Net.IPAddress.IsLoopback(c.Remote))
            .GroupBy(c => c.Pid)
            .ToDictionary(g => g.Key, g => g.Count());

        foreach (var process in System.Diagnostics.Process.GetProcesses())
        {
            try
            {
                if (!string.Equals(ProcessIdentity.TryGetImagePath(process.Id), exePath, StringComparison.OrdinalIgnoreCase))
                    continue;

                instances.Add(new
                {
                    pid = process.Id,
                    started = new DateTimeOffset(process.StartTime.ToUniversalTime()).ToUnixTimeMilliseconds(),
                    connections = connectionsByPid.GetValueOrDefault(process.Id, 0),
                    choked = blocker?.IsChoked(process.Id) ?? false,
                });
            }
            catch (Exception e) when (e is InvalidOperationException or System.ComponentModel.Win32Exception)
            {
                // Exited between enumeration and inspection.
            }
            finally
            {
                process.Dispose();
            }
        }

        return instances.OrderBy(i => ((dynamic)i).pid).ToList();
    }
}

internal sealed record BlockRequest(string Path, bool Blocked);

internal sealed record ProcessRequest(int Pid, bool Enabled);

internal sealed record DestinationRequest(string Path, string RemoteIp, bool Blocked);

/// <summary>Values the dashboard can only get from the live collector, not the database.</summary>
internal sealed record HealthSnapshot(
    long EventsLost,
    long QueueDropped,
    long DnsEvents,
    long NetworkEvents,
    string EnrichmentStatus,
    bool EnrichmentLoaded,
    DateTime StartedUtc);

internal sealed class DashboardQueries(string dbPath)
{
    private SqliteConnection Open()
    {
        var connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = dbPath,
            Mode = SqliteOpenMode.ReadWriteCreate,
        }.ToString());

        connection.Open();
        return connection;
    }

    public object Summary()
    {
        using var db = Open();
        return new
        {
            dnsEvents = Scalar(db, "SELECT COUNT(*) FROM dns_events;"),
            flows = Scalar(db, "SELECT COUNT(*) FROM connections;"),
            processes = Scalar(db, "SELECT COUNT(DISTINCT process_id) FROM connections;"),
            bytesSent = Scalar(db, "SELECT COALESCE(SUM(bytes_sent),0) FROM connections;"),
            bytesRecv = Scalar(db, "SELECT COALESCE(SUM(bytes_recv),0) FROM connections;"),
            trackerFlows = Scalar(db,
                """
                SELECT COUNT(*) FROM connections c
                LEFT JOIN domain_intel i ON i.domain = c.registrable_domain
                WHERE i.is_tracker = 1;
                """),
            firstTs = Scalar(db, "SELECT COALESCE(MIN(ts_utc),0) FROM connections;"),
            lastTs = Scalar(db, "SELECT COALESCE(MAX(ts_utc),0) FROM connections;"),
        };
    }

    /// <summary>Most recent activity, newest first. `since` lets the page fetch only new rows.</summary>
    public object Live(long since)
    {
        using var db = Open();
        return Query(db,
            """
            SELECT c.id, c.ts_utc, COALESCE(p.product_name, p.exe_path, 'pid ' || p.pid) AS app,
                   p.signer, p.signature_status, c.protocol, c.remote_ip, c.remote_port,
                   c.hostname, c.hostname_source, c.asn_org, c.country,
                   c.bytes_sent, c.bytes_recv,
                   COALESCE(i.owner_entity, '') AS owner, COALESCE(i.is_tracker, 0) AS tracker
            FROM connections c
            JOIN processes p ON p.id = c.process_id
            LEFT JOIN domain_intel i ON i.domain = c.registrable_domain
            WHERE c.id > $since
            ORDER BY c.id DESC LIMIT 200;
            """,
            ("$since", since));
    }

    /// <summary>
    /// One row per executable, not per process instance. Grouping by process id
    /// listed the same application several times — once per PID it had used.
    /// </summary>
    public object Applications()
    {
        using var db = Open();
        return Query(db,
            """
            SELECT COALESCE(p.product_name, p.exe_path, 'pid ' || p.pid) AS app,
                   COALESCE(p.exe_path, '') AS exePath,
                   MAX(p.signer) AS signer,
                   MAX(p.signature_status) AS signature_status,
                   COUNT(*) AS flows,
                   COUNT(DISTINCT p.id) AS instances,
                   COUNT(DISTINCT c.remote_ip) AS destinations,
                   SUM(c.bytes_sent) AS sent, SUM(c.bytes_recv) AS recv,
                   SUM(COALESCE(i.is_tracker,0)) AS trackerFlows,
                   -- Local-only processes (licence managers, proxy daemons) would be
                   -- invisible if loopback were filtered out here, so it is counted
                   -- and badged instead.
                   SUM(COALESCE(c.is_loopback,0)) AS loopbackFlows,
                   MAX(c.ts_utc) AS lastSeen,
                   COALESCE((SELECT r.blocked FROM app_rules r WHERE r.exe_path = p.exe_path), 0) AS blocked
            FROM connections c
            JOIN processes p ON p.id = c.process_id
            LEFT JOIN domain_intel i ON i.domain = c.registrable_domain
            GROUP BY COALESCE(p.exe_path, 'pid ' || p.pid)
            ORDER BY recv DESC LIMIT 200;
            """);
    }

    /// <summary>Everything known about one executable: identity, who it talked to,
    /// what it looked up, and when.</summary>
    public object ApplicationDetail(string exePath)
    {
        using var db = Open();

        var identity = Query(db,
            """
            SELECT MAX(COALESCE(p.product_name, p.exe_path)) AS app,
                   p.exe_path AS exePath, MAX(p.signer) AS signer,
                   MAX(p.signature_status) AS signatureStatus,
                   COUNT(DISTINCT p.id) AS instances,
                   GROUP_CONCAT(DISTINCT p.pid) AS pids,
                   MIN(p.start_time_utc) AS firstStart
            FROM processes p WHERE p.exe_path = $path;
            """,
            ("$path", exePath));

        var totals = Query(db,
            """
            SELECT COUNT(*) AS flows, COUNT(DISTINCT c.remote_ip) AS destinations,
                   COALESCE(SUM(c.bytes_sent),0) AS sent, COALESCE(SUM(c.bytes_recv),0) AS recv,
                   COALESCE(SUM(COALESCE(i.is_tracker,0)),0) AS trackerFlows,
                   MIN(c.ts_utc) AS firstSeen, MAX(c.ts_utc) AS lastSeen
            FROM connections c
            JOIN processes p ON p.id = c.process_id
            LEFT JOIN domain_intel i ON i.domain = c.registrable_domain
            WHERE p.exe_path = $path;
            """,
            ("$path", exePath));

        var destinations = Query(db,
            """
            SELECT COALESCE(c.hostname, c.remote_ip) AS target,
                   c.remote_ip AS ip, c.remote_port AS port, c.protocol AS proto,
                   c.hostname_source AS hostSource,
                   COALESCE(i.owner_entity, c.asn_org, '') AS owner,
                   COALESCE(i.category,'') AS category,
                   COALESCE(i.is_tracker,0) AS tracker,
                   c.country, c.asn_org AS asnOrg,
                   MAX(COALESCE(c.is_loopback,0)) AS loopback,
                   SUM(c.bytes_sent) AS sent, SUM(c.bytes_recv) AS recv,
                   COUNT(*) AS flows, MAX(c.ts_utc) AS lastSeen
            FROM connections c
            JOIN processes p ON p.id = c.process_id
            LEFT JOIN domain_intel i ON i.domain = c.registrable_domain
            WHERE p.exe_path = $path
            GROUP BY COALESCE(c.hostname, c.remote_ip), c.remote_port, c.protocol
            ORDER BY recv DESC LIMIT 200;
            """,
            ("$path", exePath));

        var owners = Query(db,
            """
            SELECT COALESCE(NULLIF(i.owner_entity,''), NULLIF(c.asn_org,''), 'Unknown') AS owner,
                   COUNT(*) AS flows, COUNT(DISTINCT c.remote_ip) AS ips,
                   SUM(c.bytes_recv) AS recv,
                   MAX(COALESCE(i.is_tracker,0)) AS tracker
            FROM connections c
            JOIN processes p ON p.id = c.process_id
            LEFT JOIN domain_intel i ON i.domain = c.registrable_domain
            WHERE p.exe_path = $path
            GROUP BY owner ORDER BY recv DESC LIMIT 50;
            """,
            ("$path", exePath));

        var lookups = Query(db,
            """
            SELECT d.query_name AS domain, COUNT(*) AS queries, MAX(d.ts_utc) AS lastSeen,
                   COALESCE(i.owner_entity,'') AS owner, COALESCE(i.is_tracker,0) AS tracker
            FROM dns_events d
            JOIN processes p ON p.id = d.process_id
            LEFT JOIN domain_intel i ON i.domain = d.registrable_domain
            WHERE p.exe_path = $path
            GROUP BY d.query_name ORDER BY queries DESC LIMIT 100;
            """,
            ("$path", exePath));

        // Hourly buckets, so the timeline shows when this application is busy —
        // overnight chatter is usually where the surprises are.
        var timeline = Query(db,
            """
            SELECT (c.ts_utc / 3600000) * 3600000 AS hour,
                   COUNT(*) AS flows, SUM(c.bytes_sent) AS sent, SUM(c.bytes_recv) AS recv
            FROM connections c
            JOIN processes p ON p.id = c.process_id
            WHERE p.exe_path = $path
            GROUP BY hour ORDER BY hour DESC LIMIT 48;
            """,
            ("$path", exePath));

        return new { identity, totals, destinations, owners, lookups, timeline };
    }

    /// <summary>The headline view: who ultimately owns the other end. Falls back to the
    /// ASN organisation when no tracker dataset knows the domain.</summary>
    public object Organizations()
    {
        using var db = Open();
        return Query(db,
            """
            SELECT COALESCE(NULLIF(i.owner_entity,''), NULLIF(c.asn_org,''), 'Unknown') AS org,
                   COUNT(*) AS flows,
                   COUNT(DISTINCT c.process_id) AS apps,
                   COUNT(DISTINCT c.remote_ip) AS ips,
                   GROUP_CONCAT(DISTINCT c.country) AS countries,
                   SUM(c.bytes_sent) AS sent, SUM(c.bytes_recv) AS recv,
                   MAX(COALESCE(i.is_tracker,0)) AS tracker
            FROM connections c
            LEFT JOIN domain_intel i ON i.domain = c.registrable_domain
            -- Loopback has no owning organisation; including it would invent one.
            WHERE COALESCE(c.is_loopback,0) = 0
            GROUP BY org
            ORDER BY recv DESC LIMIT 100;
            """);
    }

    public object Domains()
    {
        using var db = Open();
        return Query(db,
            """
            SELECT d.query_name AS domain, d.registrable_domain AS registrable,
                   COUNT(*) AS queries,
                   COALESCE(p.product_name, p.exe_path, 'pid ' || p.pid) AS app,
                   COALESCE(i.owner_entity,'') AS owner,
                   COALESCE(i.category,'') AS category,
                   COALESCE(i.is_tracker,0) AS tracker,
                   MAX(d.ts_utc) AS lastSeen
            FROM dns_events d
            JOIN processes p ON p.id = d.process_id
            LEFT JOIN domain_intel i ON i.domain = d.registrable_domain
            GROUP BY d.query_name, d.process_id
            ORDER BY queries DESC LIMIT 200;
            """);
    }

    /// <summary>What the browser actually sent, recorded from inside it by --inspect.</summary>
    public object Requests()
    {
        using var db = Open();
        return Query(db,
            """
            SELECT r.ts_utc, r.method, r.url, r.host, r.registrable_domain AS domain,
                   r.page_domain AS page, r.is_third_party AS thirdParty, r.resource_type AS type,
                   r.cookies_sent AS cookiesSent, r.cookie_count AS cookieCount,
                   r.set_cookie_names AS setCookies,
                   r.post_data_size AS postSize, r.status, r.mime_type AS mime,
                   r.response_size AS size,
                   COALESCE(i.owner_entity,'') AS owner, COALESCE(i.is_tracker,0) AS tracker
            FROM http_requests r
            LEFT JOIN domain_intel i ON i.domain = r.registrable_domain
            ORDER BY r.id DESC LIMIT 300;
            """);
    }

    public object NewToday()
    {
        using var db = Open();
        var since = DateTimeOffset.UtcNow.AddDays(-1).ToUnixTimeMilliseconds();
        return Query(db,
            """
            SELECT kind, value, first_ts_utc AS firstSeen
            FROM first_seen WHERE first_ts_utc >= $since
            ORDER BY first_ts_utc DESC LIMIT 200;
            """,
            ("$since", since));
    }

    /// <summary>
    /// Processes with plenty of connections but no DNS queries are resolving names
    /// somewhere we cannot see — DoH, or hardcoded IPs (§7).
    /// </summary>
    public object PrivateDnsUsers()
    {
        using var db = Open();
        return Query(db,
            """
            SELECT COALESCE(p.product_name, p.exe_path, 'pid ' || p.pid) AS app,
                   COUNT(DISTINCT c.remote_ip) AS destinations,
                   COUNT(*) AS flows,
                   (SELECT COUNT(*) FROM dns_events d WHERE d.process_id = p.id) AS dnsQueries,
                   SUM(c.bytes_recv) AS recv
            FROM connections c
            JOIN processes p ON p.id = c.process_id
            GROUP BY p.id
            HAVING dnsQueries = 0 AND destinations > 1
            ORDER BY recv DESC LIMIT 50;
            """);
    }

    public object Health(HealthSnapshot snapshot)
    {
        using var db = Open();
        var dbSize = File.Exists(dbPath) ? new FileInfo(dbPath).Length : 0;

        return new
        {
            eventsLost = snapshot.EventsLost,
            queueDropped = snapshot.QueueDropped,
            dnsEvents = snapshot.DnsEvents,
            networkEvents = snapshot.NetworkEvents,
            enrichment = snapshot.EnrichmentStatus,
            enrichmentLoaded = snapshot.EnrichmentLoaded,
            uptimeSeconds = (long)(DateTime.UtcNow - snapshot.StartedUtc).TotalSeconds,
            dbSizeBytes = dbSize,
            dbPath,
            // How much of the picture is guessed rather than observed.
            flowsWithHostname = Scalar(db, "SELECT COUNT(*) FROM connections WHERE hostname IS NOT NULL;"),
            flowsInferred = Scalar(db, "SELECT COUNT(*) FROM connections WHERE hostname_source = 'dns_inferred';"),
            flowsNoHostname = Scalar(db, "SELECT COUNT(*) FROM connections WHERE hostname IS NULL;"),
            flowsNoAsn = Scalar(db, "SELECT COUNT(*) FROM connections WHERE asn IS NULL AND COALESCE(is_loopback,0) = 0;"),
            flowsLoopback = Scalar(db, "SELECT COUNT(*) FROM connections WHERE is_loopback = 1;"),
        };
    }

    private static List<Dictionary<string, object?>> Query(
        SqliteConnection db, string sql, params (string Name, object Value)[] parameters)
    {
        using var cmd = db.CreateCommand();
        cmd.CommandText = sql;
        foreach (var (name, value) in parameters)
            cmd.Parameters.AddWithValue(name, value);

        using var reader = cmd.ExecuteReader();
        List<Dictionary<string, object?>> rows = [];

        while (reader.Read())
        {
            var row = new Dictionary<string, object?>(reader.FieldCount);
            for (var i = 0; i < reader.FieldCount; i++)
                row[reader.GetName(i)] = reader.IsDBNull(i) ? null : reader.GetValue(i);

            rows.Add(row);
        }

        return rows;
    }

    private static long Scalar(SqliteConnection db, string sql)
    {
        using var cmd = db.CreateCommand();
        cmd.CommandText = sql;
        return Convert.ToInt64(cmd.ExecuteScalar() ?? 0L);
    }
}

