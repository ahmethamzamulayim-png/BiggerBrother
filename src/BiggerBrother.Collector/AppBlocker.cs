using System.Net;
using Microsoft.Data.Sqlite;
using BiggerBrother.Core.Wfp;

namespace BiggerBrother.Collector;

public sealed record BlockState(bool Blocked, bool Available, string? Reason);

/// <summary>
/// Turns an application's internet access on and off from the dashboard.
///
/// Two separate things are tracked deliberately:
///   the <em>rule</em> (your intent) lives in the database and survives a restart;
///   the <em>filter</em> (the enforcement) lives in a dynamic WFP session and never
///   survives this process exiting.
///
/// That split is the safety property. Killing the collector always restores every
/// application's network access, no matter what rules are stored.
/// </summary>
public sealed class AppBlocker : IDisposable
{
    private readonly SqliteConnection _db;
    private readonly WfpEngine? _engine;
    private readonly string? _unavailableReason;
    private readonly Dictionary<string, IReadOnlyList<Guid>> _filters = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _gate = new();

    private AppBlocker(SqliteConnection db, WfpEngine? engine, string? unavailableReason)
    {
        _db = db;
        _engine = engine;
        _unavailableReason = unavailableReason;
    }

    public bool Available => _engine is not null;

    public string? UnavailableReason => _unavailableReason;

    /// <summary>
    /// Opens a WFP session if possible. Blocking is a bonus capability — if it is
    /// not available the dashboard still works, it just cannot enforce.
    /// </summary>
    public static AppBlocker Create(SqliteConnection db, bool elevated, Action<string> log)
    {
        if (!elevated)
            return new AppBlocker(db, null, "needs Administrator");

        try
        {
            var engine = WfpEngine.OpenDynamic(new FilterJournal(FilterJournal.DefaultPath));

            // Anything left by a previous run goes before we add our own.
            var swept = engine.RemoveAll();
            if (swept > 0)
                log($"Swept {swept} leftover WFP filter(s) from a previous run.");

            return new AppBlocker(db, engine, null);
        }
        catch (Exception e) when (e is WfpException or DllNotFoundException or InvalidOperationException)
        {
            log($"Per-app blocking unavailable: {e.Message.Trim()}");
            return new AppBlocker(db, null, e.Message.Trim());
        }
    }

    /// <summary>
    /// Re-apply rules stored in the database. Called once at startup, and reported
    /// loudly — a block the user set yesterday taking effect silently today would
    /// be indistinguishable from the tool blocking things on its own.
    /// </summary>
    public int RestoreRules(Action<string> log)
    {
        if (_engine is null)
            return 0;

        var restored = 0;

        foreach (var path in StoredBlockedPaths())
        {
            if (!File.Exists(path))
            {
                log($"  skipped (file missing): {path}");
                continue;
            }

            try
            {
                Apply(path);
                restored++;
                log($"  blocking: {path}");
            }
            catch (Exception e) when (e is WfpException or FileNotFoundException)
            {
                log($"  FAILED to restore block for {path}: {e.Message.Trim()}");
            }
        }

        return restored;
    }

    public BlockState State(string exePath)
    {
        lock (_gate)
        {
            var blocked = _filters.ContainsKey(exePath) || IsRuleStored(exePath);
            return new BlockState(blocked, Available, _unavailableReason);
        }
    }

    // --- Per-process choke -----------------------------------------------------
    // WFP has no process-id condition, so a single PID cannot be filtered. These
    // PIDs have their TCP connections torn down repeatedly instead. It is a weaker
    // guarantee than a filter and the UI says so.
    private readonly HashSet<int> _choked = [];
    private Timer? _chokeTimer;

    public IReadOnlyCollection<int> ChokedPids
    {
        get { lock (_gate) { return _choked.ToArray(); } }
    }

    public bool IsChoked(int pid)
    {
        lock (_gate) { return _choked.Contains(pid); }
    }

    /// <summary>One-shot: kill this process's current TCP connections.</summary>
    public int CutNow(int pid) => ProcessNetworkCutter.Cut(pid);

    public void SetChoke(int pid, bool enabled)
    {
        lock (_gate)
        {
            if (enabled)
            {
                _choked.Add(pid);
                // 700ms is a compromise: often enough that most connections die
                // quickly, rarely enough not to burn CPU enumerating the TCP table.
                _chokeTimer ??= new Timer(_ => SweepChoked(), null, 0, 700);
            }
            else
            {
                _choked.Remove(pid);
            }
        }
    }

    private void SweepChoked()
    {
        int[] pids;
        lock (_gate) { pids = _choked.ToArray(); }

        foreach (var pid in pids)
        {
            try
            {
                ProcessNetworkCutter.Cut(pid);
            }
            catch (Exception e) when (e is InvalidOperationException or OutOfMemoryException)
            {
                // A dead PID is the normal case; keep sweeping the others.
            }
        }
    }

    /// <summary>Block one executable's traffic to a single destination address.</summary>
    public BlockState SetDestination(string exePath, IPAddress remote, bool blocked)
    {
        if (_engine is null)
            return new BlockState(false, false, _unavailableReason);

        var key = exePath + "|" + remote;

        lock (_gate)
        {
            if (blocked)
            {
                if (!File.Exists(exePath))
                    throw new FileNotFoundException($"Cannot block a path that does not exist: {exePath}");

                if (!_filters.ContainsKey(key))
                {
                    _filters[key] = _engine.BlockApplication(
                        exePath, remote, $"dashboard: {Path.GetFileName(exePath)} -> {remote}");
                }
            }
            else
            {
                Remove(key);
            }

            return new BlockState(blocked, true, null);
        }
    }

    public bool IsDestinationBlocked(string exePath, string remoteIp)
    {
        lock (_gate) { return _filters.ContainsKey(exePath + "|" + remoteIp); }
    }

    public BlockState Set(string exePath, bool blocked)
    {
        if (_engine is null)
            return new BlockState(false, false, _unavailableReason);

        if (string.IsNullOrWhiteSpace(exePath))
            throw new ArgumentException("An executable path is required.", nameof(exePath));

        lock (_gate)
        {
            if (blocked)
            {
                if (!File.Exists(exePath))
                    throw new FileNotFoundException($"Cannot block a path that does not exist: {exePath}");

                if (!_filters.ContainsKey(exePath))
                    Apply(exePath);
            }
            else
            {
                Remove(exePath);
            }

            StoreRule(exePath, blocked);
            return new BlockState(blocked, true, null);
        }
    }

    private void Apply(string exePath)
    {
        var keys = _engine!.BlockApplication(exePath, null, $"dashboard: {Path.GetFileName(exePath)}");
        _filters[exePath] = keys;
    }

    private void Remove(string exePath)
    {
        if (!_filters.Remove(exePath, out var keys))
            return;

        foreach (var key in keys)
        {
            try
            {
                _engine!.DeleteByKey(key);
            }
            catch (WfpException)
            {
                // Already gone; the dynamic session may have cleaned it up.
            }
        }
    }

    private IReadOnlyList<string> StoredBlockedPaths()
    {
        List<string> paths = [];

        using var cmd = _db.CreateCommand();
        cmd.CommandText = "SELECT exe_path FROM app_rules WHERE blocked = 1;";
        using var reader = cmd.ExecuteReader();

        while (reader.Read())
            paths.Add(reader.GetString(0));

        return paths;
    }

    private bool IsRuleStored(string exePath)
    {
        using var cmd = _db.CreateCommand();
        cmd.CommandText = "SELECT blocked FROM app_rules WHERE exe_path = $path;";
        cmd.Parameters.AddWithValue("$path", exePath);
        return Convert.ToInt64(cmd.ExecuteScalar() ?? 0L) == 1;
    }

    private void StoreRule(string exePath, bool blocked)
    {
        using var cmd = _db.CreateCommand();
        cmd.CommandText =
            """
            INSERT INTO app_rules (exe_path, blocked, created_ts_utc)
            VALUES ($path, $blocked, $ts)
            ON CONFLICT(exe_path) DO UPDATE SET blocked = excluded.blocked, created_ts_utc = excluded.created_ts_utc;
            """;
        cmd.Parameters.AddWithValue("$path", exePath);
        cmd.Parameters.AddWithValue("$blocked", blocked ? 1 : 0);
        cmd.Parameters.AddWithValue("$ts", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
        cmd.ExecuteNonQuery();
    }

    public void Dispose()
    {
        lock (_gate)
        {
            _chokeTimer?.Dispose();
            _choked.Clear();
            // Explicit teardown as well as the dynamic session's own, so the journal
            // records a clean shutdown rather than looking like a crash.
            _engine?.RemoveAll();
            _engine?.Dispose();
        }
    }
}
