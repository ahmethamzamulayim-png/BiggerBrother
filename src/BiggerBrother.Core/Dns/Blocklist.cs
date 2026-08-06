namespace BiggerBrother.Core.Dns;

public readonly record struct BlockDecision(bool Blocked, string? MatchedRule, string Source);

/// <summary>
/// Decides whether a name should be sinkholed.
///
/// A rule blocks the domain and everything under it — blocking doubleclick.net
/// must also stop stats.g.doubleclick.net — so lookups walk up the label chain.
/// Explicit user allows always win, so one bad entry in a downloaded list can
/// never permanently break a site with no way out.
/// </summary>
public sealed class Blocklist
{
    private readonly HashSet<string> _blocked;
    private readonly HashSet<string> _allowed;

    public Blocklist(IEnumerable<string>? blocked = null, IEnumerable<string>? allowed = null)
    {
        _blocked = new HashSet<string>(blocked ?? [], StringComparer.OrdinalIgnoreCase);
        _allowed = new HashSet<string>(allowed ?? [], StringComparer.OrdinalIgnoreCase);
    }

    public int BlockedCount => _blocked.Count;
    public int AllowedCount => _allowed.Count;

    public void Block(string domain) => _blocked.Add(Normalise(domain));

    public void Allow(string domain)
    {
        var normalised = Normalise(domain);
        _allowed.Add(normalised);
        _blocked.Remove(normalised);
    }

    public void Unblock(string domain) => _blocked.Remove(Normalise(domain));

    public BlockDecision Check(string? queryName)
    {
        if (string.IsNullOrWhiteSpace(queryName))
            return new BlockDecision(false, null, "none");

        var name = Normalise(queryName);
        var labels = name.Split('.');

        for (var i = 0; i < labels.Length; i++)
        {
            var candidate = string.Join('.', labels[i..]);

            // An allow anywhere up the chain wins outright.
            if (_allowed.Contains(candidate))
                return new BlockDecision(false, candidate, "allow-rule");

            if (_blocked.Contains(candidate))
                return new BlockDecision(true, candidate, candidate == name ? "exact" : "parent-domain");
        }

        return new BlockDecision(false, null, "none");
    }

    private static string Normalise(string domain) => domain.Trim().TrimEnd('.').ToLowerInvariant();

    /// <summary>
    /// Reads hosts-file format (`0.0.0.0 tracker.example`) and plain domain lists,
    /// which covers StevenBlack, oisd and most published blocklists.
    /// </summary>
    public static IEnumerable<string> ParseList(IEnumerable<string> lines)
    {
        foreach (var raw in lines)
        {
            var line = raw;

            var comment = line.IndexOf('#');
            if (comment >= 0)
                line = line[..comment];

            line = line.Trim();
            if (line.Length == 0)
                continue;

            var parts = line.Split((char[])[' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
            var domain = parts.Length switch
            {
                0 => null,
                1 => parts[0],
                _ => parts[1], // "0.0.0.0 domain" / "127.0.0.1 domain"
            };

            if (domain is null)
                continue;

            // Skip the loopback self-entries every hosts file starts with.
            if (domain is "localhost" or "localhost.localdomain" or "broadcasthost" or "local")
                continue;

            if (!domain.Contains('.') || domain.Contains('/'))
                continue;

            yield return Normalise(domain);
        }
    }
}
