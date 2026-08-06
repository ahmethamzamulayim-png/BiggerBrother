using System.Diagnostics;
using BiggerBrother.Core;

namespace BiggerBrother.Collector;

public sealed record ProcessInfo(string Name, string? ExePath, ProcessKey Key);

/// <summary>
/// Tracks live process identity so events can be attributed at event time.
///
/// ETW real-time buffers flush on a timer, so a callback commonly runs a second
/// or more after the event it carries. Looking a PID up at callback time misses
/// every short-lived process — exactly the ones worth seeing. Names are learned
/// as processes start and dead entries are kept for a grace period so
/// late-arriving events still resolve.
/// </summary>
internal sealed class ProcessRegistry
{
    private static readonly TimeSpan DeadEntryGrace = TimeSpan.FromMinutes(5);

    private sealed record Entry(ProcessInfo Info, DateTime? DiedAtUtc);

    // ponytail: plain Dictionary — TraceEvent dispatches real-time callbacks on a
    // single thread, so all mutation is serialized. Needs a concurrent map only if
    // parsing later moves onto worker tasks.
    private readonly Dictionary<int, Entry> _byPid = [];

    private DateTime _lastSweepUtc = DateTime.MinValue;

    /// <summary>Process identities learned from ETW. Zero at exit means the kernel
    /// process feed is not working and every name came from fallback lookup.</summary>
    public int LearnedFromEtw { get; private set; }

    /// <summary>Seed with processes already running when we started. Kernel rundown
    /// covers this too, but this closes the gap before the session warms up.</summary>
    public void PrimeFromSnapshot()
    {
        foreach (var p in Process.GetProcesses())
        {
            try
            {
                Store(p.Id, p.ProcessName + ".exe", StartTimeOf(p.Id), countAsEtw: false);
            }
            catch (InvalidOperationException)
            {
                // Raced with exit between enumeration and read; ignore.
            }
            finally
            {
                p.Dispose();
            }
        }
    }

    /// <summary>Record a process seen starting. <paramref name="startTimeUtc"/> must be
    /// the real start time — it is half the key that keeps recycled PIDs apart.</summary>
    public void Record(int pid, string? imageFileName, DateTime startTimeUtc)
    {
        if (string.IsNullOrEmpty(imageFileName))
            return;

        Store(pid, Path.GetFileName(imageFileName), startTimeUtc, countAsEtw: true);
    }

    /// <summary>Record a process discovered by rundown. The event timestamp is the
    /// session start, not the process start, so the real value is queried instead.</summary>
    public void RecordFromRundown(int pid, string? imageFileName)
    {
        if (string.IsNullOrEmpty(imageFileName))
            return;

        Store(pid, Path.GetFileName(imageFileName), StartTimeOf(pid), countAsEtw: true);
    }

    private void Store(int pid, string name, DateTime startTimeUtc, bool countAsEtw)
    {
        var path = ProcessIdentity.TryGetImagePath(pid);
        var key = new ProcessKey(pid, new DateTimeOffset(startTimeUtc, TimeSpan.Zero).ToUnixTimeMilliseconds());

        _byPid[pid] = new Entry(new ProcessInfo(name, path, key), null);
        if (countAsEtw)
            LearnedFromEtw++;
    }

    /// <summary>
    /// Note that a process exited. The entry is deliberately retained: events from
    /// its final moments are still in flight. The timestamp lets it be swept later
    /// so a recycled PID does not inherit a stale identity forever.
    /// </summary>
    public void MarkDead(int pid, DateTime diedAtUtc)
    {
        if (_byPid.TryGetValue(pid, out var existing))
            _byPid[pid] = existing with { DiedAtUtc = diedAtUtc };
    }

    /// <summary>Identity for a PID as of <paramref name="eventTimeUtc"/>. Returns a
    /// clearly marked placeholder rather than guessing when the process is unknown.</summary>
    public ProcessInfo Resolve(int pid, DateTime eventTimeUtc)
    {
        Sweep(eventTimeUtc);

        if (_byPid.TryGetValue(pid, out var entry))
            return entry.Info;

        // Not tracked (started before us and missed by both rundown and snapshot).
        // A live lookup is still worth one try.
        try
        {
            using var p = Process.GetProcessById(pid);
            Store(pid, p.ProcessName + ".exe", StartTimeOf(pid), countAsEtw: false);
            return _byPid[pid].Info;
        }
        catch (ArgumentException)
        {
            // StartTime 0 marks "identity unknown" rather than pretending it is known.
            return new ProcessInfo($"pid:{pid}(unknown)", null, new ProcessKey(pid, 0));
        }
    }

    private static DateTime StartTimeOf(int pid)
    {
        try
        {
            using var p = Process.GetProcessById(pid);
            return p.StartTime.ToUniversalTime();
        }
        catch (Exception e) when (e is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            return DateTime.UnixEpoch;
        }
    }

    private void Sweep(DateTime nowUtc)
    {
        if (nowUtc - _lastSweepUtc < DeadEntryGrace)
            return;
        _lastSweepUtc = nowUtc;

        var expired = _byPid
            .Where(kv => kv.Value.DiedAtUtc is { } died && nowUtc - died > DeadEntryGrace)
            .Select(kv => kv.Key)
            .ToList();

        foreach (var pid in expired)
            _byPid.Remove(pid);
    }
}
