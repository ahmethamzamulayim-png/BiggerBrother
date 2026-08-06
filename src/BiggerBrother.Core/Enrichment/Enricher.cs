namespace BiggerBrother.Core.Enrichment;

/// <summary>
/// Bundles the enrichment datasets. Each one is optional: without them the tool
/// still records process -> IP -> port, it just cannot name the owner. Missing
/// datasets are reported through <see cref="Status"/> rather than silently
/// producing blank columns.
/// </summary>
public sealed class Enricher
{
    public PublicSuffixList Suffixes { get; }
    public AsnDatabase Asn { get; }
    public DomainIntel Intel { get; }

    public Enricher(PublicSuffixList suffixes, AsnDatabase asn, DomainIntel intel)
    {
        Suffixes = suffixes;
        Asn = asn;
        Intel = intel;
    }

    public static Enricher Empty() => new(PublicSuffixList.Empty(), AsnDatabase.Empty(), DomainIntel.Empty());

    public static Enricher Load(string dataDir)
    {
        var pslPath = DatasetDownloader.PublicSuffixPath(dataDir);
        var asnPath = DatasetDownloader.AsnPath(dataDir);

        return new Enricher(
            File.Exists(pslPath) ? PublicSuffixList.Load(pslPath) : PublicSuffixList.Empty(),
            File.Exists(asnPath) ? AsnDatabase.Load(asnPath) : AsnDatabase.Empty(),
            DomainIntel.Load(DatasetDownloader.EntityMapPath(dataDir), DatasetDownloader.DisconnectPath(dataDir)));
    }

    public string Status =>
        $"public suffix rules: {Suffixes.RuleCount:N0} · ASN ranges: {Asn.Count:N0} · " +
        $"owner entities: {Intel.EntityCount:N0} · known trackers: {Intel.TrackerCount:N0}";

    public bool IsLoaded => Suffixes.RuleCount > 0 || Asn.Count > 0 || Intel.EntityCount > 0;
}

/// <summary>
/// Remembers which hostname resolved to which IP, so a connection with no
/// hostname of its own can borrow one (§4.5).
///
/// A borrowed hostname is a guess: several names can share an IP, especially
/// behind a CDN. Results are therefore labelled 'dns_direct' when the same
/// process resolved the name, 'dns_inferred' when another process did, and the
/// UI shows the difference — inference must never masquerade as fact.
/// </summary>
public sealed class DnsResolutionCache
{
    private readonly TimeSpan _window;
    private readonly Dictionary<string, Entry> _byIp = [];

    private readonly record struct Entry(string Domain, long ResolvedAtUnixMs, int Pid);

    public DnsResolutionCache(TimeSpan? window = null) => _window = window ?? TimeSpan.FromMinutes(10);

    public void Record(string ip, string domain, long resolvedAtUnixMs, int pid) =>
        _byIp[ip] = new Entry(domain, resolvedAtUnixMs, pid);

    /// <summary>Hostname for an IP, or null when nothing recent resolved to it.</summary>
    public (string Hostname, string Source)? Lookup(string ip, long nowUnixMs, int pid)
    {
        if (!_byIp.TryGetValue(ip, out var entry))
            return null;

        if (nowUnixMs - entry.ResolvedAtUnixMs > _window.TotalMilliseconds)
        {
            _byIp.Remove(ip);
            return null;
        }

        return (entry.Domain, entry.Pid == pid ? "dns_direct" : "dns_inferred");
    }

    public int Count => _byIp.Count;

    /// <summary>Drop entries older than the window so the map cannot grow without bound.</summary>
    public void Prune(long nowUnixMs)
    {
        var cutoff = nowUnixMs - (long)_window.TotalMilliseconds;
        var stale = _byIp.Where(kv => kv.Value.ResolvedAtUnixMs < cutoff).Select(kv => kv.Key).ToList();

        foreach (var ip in stale)
            _byIp.Remove(ip);
    }
}
