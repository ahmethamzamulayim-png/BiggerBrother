using System.Globalization;

namespace BiggerBrother.Core.Wfp;

public sealed record JournalEntry(DateTime TimestampUtc, string Action, Guid FilterKey, string Layer, string Target);

/// <summary>
/// An append-only record of every filter BiggerBrother has ever asked the kernel to
/// install, written as plain text so it can be read and acted on without this
/// program — including from a recovery console.
///
/// The entry is written <em>before</em> the filter is added. Recording a filter
/// that failed to install is harmless; installing one that was never recorded is
/// how a machine ends up blocked with no way to find the cause.
/// </summary>
public sealed class FilterJournal(string path)
{
    public string Path => path;

    public static string DefaultPath => System.IO.Path.Combine(
        System.IO.Path.GetDirectoryName(BiggerBrotherDb.DefaultPath) ?? ".", "wfp-filters.journal");

    public void Record(string action, Guid filterKey, string layer, string target)
    {
        var directory = System.IO.Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(directory))
            Directory.CreateDirectory(directory);

        var line = string.Join('\t',
            DateTime.UtcNow.ToString("O", CultureInfo.InvariantCulture),
            action,
            filterKey.ToString("D"),
            layer,
            target.Replace('\t', ' '));

        File.AppendAllText(path, line + Environment.NewLine);
    }

    public IReadOnlyList<JournalEntry> Read()
    {
        if (!File.Exists(path))
            return [];

        List<JournalEntry> entries = [];

        foreach (var line in File.ReadAllLines(path))
        {
            var parts = line.Split('\t');
            if (parts.Length < 5)
                continue;

            if (!DateTime.TryParse(parts[0], CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var ts))
                continue;

            if (!Guid.TryParse(parts[2], out var key))
                continue;

            entries.Add(new JournalEntry(ts, parts[1], key, parts[3], parts[4]));
        }

        return entries;
    }

    /// <summary>
    /// Filter keys that were added and not subsequently recorded as removed — the
    /// set a teardown must delete.
    /// </summary>
    public IReadOnlyList<JournalEntry> OutstandingFilters()
    {
        Dictionary<Guid, JournalEntry> live = [];

        foreach (var entry in Read())
        {
            switch (entry.Action)
            {
                case "add":
                    live[entry.FilterKey] = entry;
                    break;
                case "remove":
                    live.Remove(entry.FilterKey);
                    break;
            }
        }

        return [.. live.Values];
    }
}
