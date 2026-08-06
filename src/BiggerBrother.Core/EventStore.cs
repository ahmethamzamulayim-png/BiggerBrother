using System.Diagnostics;
using System.Threading.Channels;
using Microsoft.Data.Sqlite;
using BiggerBrother.Core.Enrichment;

namespace BiggerBrother.Core;

/// <summary>A process as identified at event time. Keyed by (Pid, StartTimeUtc)
/// because Windows recycles PIDs aggressively — keying on PID alone would
/// silently misattribute traffic to whatever process inherited the number.</summary>
public readonly record struct ProcessKey(int Pid, long StartTimeUtc);

public sealed record DnsEventRecord(
    long TsUtc,
    ProcessKey Process,
    string? ExePath,
    string QueryName,
    int QueryType,
    long Status,
    string? ResultsRaw,
    IReadOnlyList<DnsAnswer> Answers);

public sealed record NetworkEventRecord(
    long TsUtc,
    ProcessKey Process,
    string? ExePath,
    string Protocol,
    string RemoteIp,
    int RemotePort,
    int LocalPort,
    long BytesSent,
    long BytesRecv,
    string? Hostname = null,
    string? HostnameSource = null,
    bool IsLoopback = false);

/// <summary>
/// Buffers events off the ETW callback thread and commits them in batches.
///
/// Blocking inside an ETW callback causes the session to drop events, so
/// callbacks only enqueue; all parsing-adjacent work, signature verification and
/// SQLite I/O happens on a single consumer task. One transaction per event
/// cannot keep up with real traffic, so writes commit every 500 records or 2
/// seconds, whichever comes first.
/// </summary>
public sealed class EventStore : IAsyncDisposable
{
    private const int BatchSize = 500;
    private static readonly TimeSpan FlushInterval = TimeSpan.FromSeconds(2);

    private readonly SqliteConnection _db;
    private readonly Enricher _enricher;
    private readonly Channel<object> _queue;
    private readonly CancellationTokenSource _shutdown = new();
    private readonly Task _consumer;

    // Consumer-thread state; no locking needed as only the consumer touches these.
    private readonly Dictionary<ProcessKey, long> _processIds = [];
    private readonly Dictionary<FlowKey, FlowState> _flows = [];
    private readonly HashSet<string> _knownDomains = new(StringComparer.OrdinalIgnoreCase);

    private readonly record struct FlowKey(long ProcessId, string Protocol, string RemoteIp, int RemotePort);

    private sealed class FlowState
    {
        public long RowId = -1;
        public long BytesSent;
        public long BytesRecv;
        public long FirstTsUtc;
        public int LocalPort;
        public bool Dirty;
        public int? Asn;
        public string? AsnOrg;
        public string? Country;
        public string? Hostname;
        public string? HostnameSource;
        public string? RegistrableDomain;
        public bool IsLoopback;
    }

    /// <summary>Records dropped because the queue was full. Surfaced in the UI —
    /// a monitor that quietly under-reports manufactures false confidence (§10).</summary>
    public long Dropped { get; private set; }

    public EventStore(SqliteConnection db, Enricher? enricher = null, int queueCapacity = 100_000)
    {
        _db = db;
        _enricher = enricher ?? Enricher.Empty();
        _queue = Channel.CreateBounded<object>(new BoundedChannelOptions(queueCapacity)
        {
            SingleReader = true,
            FullMode = BoundedChannelFullMode.DropWrite,
        });
        _consumer = Task.Run(ConsumeAsync);
    }

    /// <summary>Enqueue from an ETW callback. Never blocks.</summary>
    public void Post(DnsEventRecord record) => Enqueue(record);

    /// <summary>Enqueue from an ETW callback. Never blocks.</summary>
    public void Post(NetworkEventRecord record) => Enqueue(record);

    private void Enqueue(object record)
    {
        if (!_queue.Writer.TryWrite(record))
            Dropped++;
    }

    private async Task ConsumeAsync()
    {
        var reader = _queue.Reader;
        var batch = new List<object>(BatchSize);
        var sinceFlush = Stopwatch.StartNew();

        while (!_shutdown.IsCancellationRequested)
        {
            var ready = reader.WaitToReadAsync(CancellationToken.None).AsTask();
            var completed = await Task.WhenAny(ready, Task.Delay(FlushInterval)).ConfigureAwait(false);

            if (completed == ready && !await ready.ConfigureAwait(false))
                break; // channel completed

            while (batch.Count < BatchSize && reader.TryRead(out var record))
                batch.Add(record);

            if (batch.Count >= BatchSize || (batch.Count > 0 && sinceFlush.Elapsed >= FlushInterval))
            {
                Commit(batch);
                batch.Clear();
                sinceFlush.Restart();
            }
        }

        while (reader.TryRead(out var record))
        {
            batch.Add(record);
            if (batch.Count >= BatchSize)
            {
                Commit(batch);
                batch.Clear();
            }
        }

        Commit(batch);
    }

    private void Commit(List<object> batch)
    {
        var dirtyFlows = _flows.Values.Any(f => f.Dirty);
        if (batch.Count == 0 && !dirtyFlows)
            return;

        using var tx = _db.BeginTransaction();

        foreach (var record in batch)
        {
            switch (record)
            {
                case DnsEventRecord dns:
                    WriteDns(tx, dns);
                    break;
                case NetworkEventRecord net:
                    AccumulateFlow(tx, net);
                    break;
            }
        }

        FlushFlows(tx);
        tx.Commit();
    }

    private long EnsureProcess(SqliteTransaction tx, ProcessKey key, string? exePath)
    {
        if (_processIds.TryGetValue(key, out var existing))
            return existing;

        var identity = ProcessIdentity.Describe(exePath);

        using var cmd = _db.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText =
            """
            INSERT INTO processes (pid, start_time_utc, exe_path, product_name, signer, signature_status)
            VALUES ($pid, $start, $path, $product, $signer, $status)
            ON CONFLICT(pid, start_time_utc) DO UPDATE SET exe_path = excluded.exe_path
            RETURNING id;
            """;
        cmd.Parameters.AddWithValue("$pid", key.Pid);
        cmd.Parameters.AddWithValue("$start", key.StartTimeUtc);
        cmd.Parameters.AddWithValue("$path", (object?)identity.ExePath ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$product", (object?)identity.ProductName ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$signer", (object?)identity.Signer ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$status", identity.SignatureStatus);

        var id = Convert.ToInt64(cmd.ExecuteScalar());
        _processIds[key] = id;
        return id;
    }

    private void WriteDns(SqliteTransaction tx, DnsEventRecord dns)
    {
        var processId = EnsureProcess(tx, dns.Process, dns.ExePath);
        var registrable = _enricher.Suffixes.GetRegistrableDomain(dns.QueryName);

        using var cmd = _db.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText =
            """
            INSERT INTO dns_events (ts_utc, process_id, query_name, registrable_domain, query_type, status, results_raw)
            VALUES ($ts, $pid, $name, $registrable, $type, $status, $raw)
            RETURNING id;
            """;
        cmd.Parameters.AddWithValue("$ts", dns.TsUtc);
        cmd.Parameters.AddWithValue("$pid", processId);
        cmd.Parameters.AddWithValue("$name", dns.QueryName);
        cmd.Parameters.AddWithValue("$registrable", (object?)registrable ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$type", dns.QueryType);
        cmd.Parameters.AddWithValue("$status", dns.Status);
        cmd.Parameters.AddWithValue("$raw", (object?)dns.ResultsRaw ?? DBNull.Value);

        var eventId = Convert.ToInt64(cmd.ExecuteScalar());

        if (registrable is not null)
        {
            RecordDomainIntel(tx, registrable);
            RecordFirstSeen(tx, "domain", registrable, dns.TsUtc);
        }

        foreach (var answer in dns.Answers)
        {
            using var answerCmd = _db.CreateCommand();
            answerCmd.Transaction = tx;
            answerCmd.CommandText = "INSERT INTO dns_answers (dns_event_id, ip, record_type) VALUES ($id, $ip, $type);";
            answerCmd.Parameters.AddWithValue("$id", eventId);
            answerCmd.Parameters.AddWithValue("$ip", answer.Value);
            answerCmd.Parameters.AddWithValue("$type", answer.Type);
            answerCmd.ExecuteNonQuery();
        }
    }

    /// <summary>
    /// Send/recv events fire per transfer — storing one row each would produce
    /// millions of rows a day. Instead bytes accumulate per flow
    /// (process, protocol, remote endpoint) and the row is updated on flush.
    /// </summary>
    private void AccumulateFlow(SqliteTransaction tx, NetworkEventRecord net)
    {
        var processId = EnsureProcess(tx, net.Process, net.ExePath);
        var key = new FlowKey(processId, net.Protocol, net.RemoteIp, net.RemotePort);

        if (!_flows.TryGetValue(key, out var flow))
        {
            var asn = _enricher.Asn.Lookup(net.RemoteIp);
            flow = new FlowState
            {
                FirstTsUtc = net.TsUtc,
                LocalPort = net.LocalPort,
                Asn = asn?.Asn,
                AsnOrg = asn?.Organization,
                Country = asn?.Country,
                Hostname = net.Hostname,
                HostnameSource = net.HostnameSource,
                RegistrableDomain = _enricher.Suffixes.GetRegistrableDomain(net.Hostname),
                IsLoopback = net.IsLoopback,
            };
            _flows[key] = flow;
            RecordFirstSeen(tx, "ip", net.RemoteIp, net.TsUtc);
        }

        // A hostname may only become known after the flow started.
        if (flow.Hostname is null && net.Hostname is not null)
        {
            flow.Hostname = net.Hostname;
            flow.HostnameSource = net.HostnameSource;
            flow.RegistrableDomain = _enricher.Suffixes.GetRegistrableDomain(net.Hostname);
        }

        // Owner/tracker data is keyed by registrable domain, so the row must exist
        // for the dashboard's join to resolve.
        if (flow.RegistrableDomain is { } registrable)
            RecordDomainIntel(tx, registrable);

        flow.BytesSent += net.BytesSent;
        flow.BytesRecv += net.BytesRecv;
        if (net.LocalPort != 0)
            flow.LocalPort = net.LocalPort;
        flow.Dirty = true;
    }

    private void FlushFlows(SqliteTransaction tx)
    {
        foreach (var (key, flow) in _flows)
        {
            if (!flow.Dirty)
                continue;

            using var cmd = _db.CreateCommand();
            cmd.Transaction = tx;

            if (flow.RowId < 0)
            {
                cmd.CommandText =
                    """
                    INSERT INTO connections
                      (ts_utc, process_id, protocol, remote_ip, remote_port, local_port, bytes_sent, bytes_recv,
                       asn, asn_org, country, hostname, hostname_source, registrable_domain, is_loopback)
                    VALUES ($ts, $proc, $proto, $ip, $rport, $lport, $sent, $recv,
                            $asn, $org, $country, $host, $hostsrc, $registrable, $loopback)
                    RETURNING id;
                    """;
                cmd.Parameters.AddWithValue("$registrable", (object?)flow.RegistrableDomain ?? DBNull.Value);
                cmd.Parameters.AddWithValue("$loopback", flow.IsLoopback ? 1 : 0);
                cmd.Parameters.AddWithValue("$ts", flow.FirstTsUtc);
                cmd.Parameters.AddWithValue("$proc", key.ProcessId);
                cmd.Parameters.AddWithValue("$proto", key.Protocol);
                cmd.Parameters.AddWithValue("$ip", key.RemoteIp);
                cmd.Parameters.AddWithValue("$rport", key.RemotePort);
                cmd.Parameters.AddWithValue("$lport", flow.LocalPort);
                cmd.Parameters.AddWithValue("$sent", flow.BytesSent);
                cmd.Parameters.AddWithValue("$recv", flow.BytesRecv);
                cmd.Parameters.AddWithValue("$asn", (object?)flow.Asn ?? DBNull.Value);
                cmd.Parameters.AddWithValue("$org", (object?)flow.AsnOrg ?? DBNull.Value);
                cmd.Parameters.AddWithValue("$country", (object?)flow.Country ?? DBNull.Value);
                cmd.Parameters.AddWithValue("$host", (object?)flow.Hostname ?? DBNull.Value);
                cmd.Parameters.AddWithValue("$hostsrc", (object?)flow.HostnameSource ?? DBNull.Value);
                flow.RowId = Convert.ToInt64(cmd.ExecuteScalar());
            }
            else
            {
                cmd.CommandText =
                    """
                    UPDATE connections
                    SET bytes_sent = $sent, bytes_recv = $recv, local_port = $lport,
                        hostname = COALESCE(hostname, $host),
                        hostname_source = COALESCE(hostname_source, $hostsrc),
                        registrable_domain = COALESCE(registrable_domain, $registrable)
                    WHERE id = $id;
                    """;
                cmd.Parameters.AddWithValue("$registrable", (object?)flow.RegistrableDomain ?? DBNull.Value);
                cmd.Parameters.AddWithValue("$sent", flow.BytesSent);
                cmd.Parameters.AddWithValue("$recv", flow.BytesRecv);
                cmd.Parameters.AddWithValue("$lport", flow.LocalPort);
                cmd.Parameters.AddWithValue("$host", (object?)flow.Hostname ?? DBNull.Value);
                cmd.Parameters.AddWithValue("$hostsrc", (object?)flow.HostnameSource ?? DBNull.Value);
                cmd.Parameters.AddWithValue("$id", flow.RowId);
                cmd.ExecuteNonQuery();
            }

            flow.Dirty = false;
        }
    }

    private bool _disposed;

    /// <summary>Idempotent, as IAsyncDisposable requires: callers commonly drain
    /// explicitly to flush before reporting, and `await using` then disposes again.</summary>
    /// <summary>Cache the owning entity for a domain so the Organizations view is a
    /// plain join rather than a lookup against datasets at query time.</summary>
    private void RecordDomainIntel(SqliteTransaction tx, string registrableDomain)
    {
        if (!_knownDomains.Add(registrableDomain))
            return;

        var owner = _enricher.Intel.Lookup(registrableDomain);

        using var cmd = _db.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText =
            """
            INSERT INTO domain_intel (domain, owner_entity, category, is_tracker, source)
            VALUES ($domain, $owner, $category, $tracker, $source)
            ON CONFLICT(domain) DO UPDATE SET
              owner_entity = excluded.owner_entity,
              category = excluded.category,
              is_tracker = excluded.is_tracker,
              source = excluded.source;
            """;
        cmd.Parameters.AddWithValue("$domain", registrableDomain);
        cmd.Parameters.AddWithValue("$owner", (object?)owner.Entity ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$category", (object?)owner.Category ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$tracker", owner.IsTracker ? 1 : 0);
        cmd.Parameters.AddWithValue("$source", (object?)owner.Source ?? DBNull.Value);
        cmd.ExecuteNonQuery();
    }

    /// <summary>Feeds the "new today" view — the one worth checking daily.</summary>
    private void RecordFirstSeen(SqliteTransaction tx, string kind, string value, long tsUtc)
    {
        using var cmd = _db.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText =
            "INSERT INTO first_seen (kind, value, first_ts_utc) VALUES ($kind, $value, $ts) ON CONFLICT DO NOTHING;";
        cmd.Parameters.AddWithValue("$kind", kind);
        cmd.Parameters.AddWithValue("$value", value);
        cmd.Parameters.AddWithValue("$ts", tsUtc);
        cmd.ExecuteNonQuery();
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed)
            return;
        _disposed = true;

        _queue.Writer.TryComplete();
        _shutdown.Cancel();

        try
        {
            await _consumer.ConfigureAwait(false);
        }
        catch (OperationCanceledException) { }

        _shutdown.Dispose();
    }
}
