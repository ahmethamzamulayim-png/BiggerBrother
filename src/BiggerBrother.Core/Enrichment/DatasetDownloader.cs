using System.IO.Compression;

namespace BiggerBrother.Core.Enrichment;

/// <summary>
/// Fetches the enrichment datasets. These are the <em>only</em> outbound calls
/// BiggerBrother itself makes, they happen solely when the user asks for them, the
/// URLs are pinned here rather than configurable, and every request is appended
/// to a log the UI can display — a monitor should be auditable by its own
/// standards (§10).
/// </summary>
public static class DatasetDownloader
{
    public const string PublicSuffixUrl = "https://publicsuffix.org/list/public_suffix_list.dat";
    public const string AsnUrl = "https://iptoasn.com/data/ip2asn-combined.tsv.gz";
    public const string EntityMapUrl = "https://raw.githubusercontent.com/duckduckgo/tracker-radar/main/build-data/generated/entity_map.json";
    public const string DisconnectUrl = "https://raw.githubusercontent.com/disconnectme/disconnect-tracking-protection/master/services.json";

    /// <summary>StevenBlack's consolidated hosts list, used only by the sinkhole and
    /// only once the user turns blocking on.</summary>
    public const string BlocklistUrl = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts";

    public static string DefaultDirectory => Path.Combine(
        Path.GetDirectoryName(BiggerBrotherDb.DefaultPath) ?? ".", "data");

    public static string PublicSuffixPath(string dir) => Path.Combine(dir, "public_suffix_list.dat");
    public static string AsnPath(string dir) => Path.Combine(dir, "ip2asn-combined.tsv");
    public static string EntityMapPath(string dir) => Path.Combine(dir, "entity_map.json");
    public static string DisconnectPath(string dir) => Path.Combine(dir, "disconnect-services.json");
    public static string BlocklistPath(string dir) => Path.Combine(dir, "blocklist-hosts.txt");
    public static string AuditLogPath(string dir) => Path.Combine(dir, "outbound-calls.log");

    public static async Task<IReadOnlyList<string>> UpdateAllAsync(string dir, Action<string>? progress = null)
    {
        Directory.CreateDirectory(dir);
        List<string> results = [];

        results.Add(await FetchAsync(PublicSuffixUrl, PublicSuffixPath(dir), gzip: false, dir, progress));
        results.Add(await FetchAsync(AsnUrl, AsnPath(dir), gzip: true, dir, progress));
        results.Add(await FetchAsync(EntityMapUrl, EntityMapPath(dir), gzip: false, dir, progress));
        results.Add(await FetchAsync(DisconnectUrl, DisconnectPath(dir), gzip: false, dir, progress));
        results.Add(await FetchAsync(BlocklistUrl, BlocklistPath(dir), gzip: false, dir, progress));

        return results;
    }

    private static async Task<string> FetchAsync(string url, string destination, bool gzip, string dir, Action<string>? progress)
    {
        progress?.Invoke($"Downloading {url}");
        Audit(dir, $"GET {url}");

        try
        {
            using var client = new HttpClient { Timeout = TimeSpan.FromMinutes(5) };
            client.DefaultRequestHeaders.UserAgent.ParseAdd("BiggerBrother/0.1 (local traffic observatory)");

            await using var stream = await client.GetStreamAsync(url);
            // Write via a temp file so an interrupted download cannot leave a
            // half-written dataset that silently enriches everything wrongly.
            var temp = destination + ".tmp";

            await using (var output = File.Create(temp))
            {
                if (gzip)
                {
                    await using var decompressed = new GZipStream(stream, CompressionMode.Decompress);
                    await decompressed.CopyToAsync(output);
                }
                else
                {
                    await stream.CopyToAsync(output);
                }
            }

            File.Move(temp, destination, overwrite: true);

            var size = new FileInfo(destination).Length;
            var message = $"OK {Path.GetFileName(destination)} ({size / 1024:N0} KB)";
            Audit(dir, message);
            progress?.Invoke("  " + message);
            return message;
        }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException or IOException)
        {
            var message = $"FAILED {url}: {e.Message}";
            Audit(dir, message);
            progress?.Invoke("  " + message);
            return message;
        }
    }

    private static void Audit(string dir, string message)
    {
        try
        {
            File.AppendAllText(AuditLogPath(dir), $"{DateTime.UtcNow:O}\t{message}{Environment.NewLine}");
        }
        catch (IOException)
        {
            // Auditing must not break the download it records.
        }
    }
}
