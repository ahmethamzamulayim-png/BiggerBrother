namespace BiggerBrother.Core.Enrichment;

/// <summary>
/// Folds a hostname to its registrable domain using the Public Suffix List:
/// pagead2.googlesyndication.com -> googlesyndication.com, and correctly
/// bbc.co.uk -> bbc.co.uk rather than the naive co.uk.
///
/// Grouping is the whole point of the Organizations view, so a wrong fold here
/// silently merges or splits owners.
/// </summary>
public sealed class PublicSuffixList
{
    private readonly HashSet<string> _rules;
    private readonly HashSet<string> _wildcards;
    private readonly HashSet<string> _exceptions;

    private PublicSuffixList(HashSet<string> rules, HashSet<string> wildcards, HashSet<string> exceptions)
    {
        _rules = rules;
        _wildcards = wildcards;
        _exceptions = exceptions;
    }

    public static PublicSuffixList Parse(IEnumerable<string> lines)
    {
        HashSet<string> rules = new(StringComparer.OrdinalIgnoreCase);
        HashSet<string> wildcards = new(StringComparer.OrdinalIgnoreCase);
        HashSet<string> exceptions = new(StringComparer.OrdinalIgnoreCase);

        foreach (var raw in lines)
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith("//", StringComparison.Ordinal))
                continue;

            if (line.StartsWith('!'))
                exceptions.Add(line[1..]);
            else if (line.StartsWith("*.", StringComparison.Ordinal))
                wildcards.Add(line[2..]);
            else
                rules.Add(line);
        }

        return new PublicSuffixList(rules, wildcards, exceptions);
    }

    public static PublicSuffixList Load(string path) => Parse(File.ReadLines(path));

    /// <summary>Empty list — every fold degrades to "last two labels".</summary>
    public static PublicSuffixList Empty() => new([], [], []);

    public int RuleCount => _rules.Count + _wildcards.Count + _exceptions.Count;

    /// <summary>
    /// The registrable domain (public suffix plus one label), or the input itself
    /// when it is already a suffix or cannot be folded.
    /// </summary>
    public string? GetRegistrableDomain(string? host)
    {
        if (string.IsNullOrWhiteSpace(host))
            return null;

        host = host.Trim().TrimEnd('.').ToLowerInvariant();
        if (host.Length == 0 || !host.Contains('.'))
            return host.Length == 0 ? null : host;

        var labels = host.Split('.');

        // Exceptions win outright: "!www.ck" makes www.ck registrable even though
        // "*.ck" would otherwise make it a suffix.
        for (var i = 0; i < labels.Length; i++)
        {
            var candidate = string.Join('.', labels[i..]);
            if (_exceptions.Contains(candidate))
                return candidate;
        }

        var suffixLabels = MatchSuffixLength(labels);

        // A hostname that is exactly a public suffix has no registrable domain of
        // its own; return it unchanged rather than inventing one.
        if (suffixLabels >= labels.Length)
            return host;

        return string.Join('.', labels[^(suffixLabels + 1)..]);
    }

    private int MatchSuffixLength(string[] labels)
    {
        var longest = 0;

        for (var i = labels.Length - 1; i >= 0; i--)
        {
            var candidate = string.Join('.', labels[i..]);
            var length = labels.Length - i;

            if (_rules.Contains(candidate))
                longest = Math.Max(longest, length);

            // "*.foo" means any single label in front of foo is also a suffix.
            if (i > 0 && _wildcards.Contains(string.Join('.', labels[i..])))
                longest = Math.Max(longest, length + 1);
        }

        // Unlisted TLDs fall back to the implicit "*" rule: the last label.
        return longest == 0 ? 1 : longest;
    }
}
