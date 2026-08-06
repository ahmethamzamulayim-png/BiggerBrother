using System.Text.Json;
using Microsoft.Data.Sqlite;
using BiggerBrother.Core.Enrichment;

namespace BiggerBrother.Core;

public sealed record HttpRequestRecord(
    long TsUtc,
    string RequestId,
    string Method,
    string Url,
    string? Host,
    string? RegistrableDomain,
    string? PageDomain,
    bool IsThirdParty,
    string? ResourceType,
    string? Referer,
    long PostDataSize,
    string? PostData);

/// <summary>
/// Turns Chrome DevTools Protocol Network events into records.
///
/// Kept free of any browser or socket dependency so the shapes can be tested
/// against captured protocol payloads rather than a live browser.
/// </summary>
public static class CdpEventParser
{
    /// <summary>Parse a Network.requestWillBeSent params object.</summary>
    public static HttpRequestRecord? ParseRequestWillBeSent(
        JsonElement p, PublicSuffixList suffixes, long tsUtc, bool capturePostData)
    {
        if (!p.TryGetProperty("request", out var request))
            return null;

        var url = Str(request, "url");
        if (string.IsNullOrEmpty(url) || !Uri.TryCreate(url, UriKind.Absolute, out var uri))
            return null;

        // data:, blob: and extension URLs never leave the machine.
        if (uri.Scheme is not ("http" or "https"))
            return null;

        var host = uri.Host;
        var registrable = suffixes.GetRegistrableDomain(host);

        // documentURL is the page the request was made from; comparing registrable
        // domains is what distinguishes "this site" from "a third party on it".
        var pageDomain = Uri.TryCreate(Str(p, "documentURL"), UriKind.Absolute, out var doc)
            ? suffixes.GetRegistrableDomain(doc.Host)
            : null;

        var postData = capturePostData ? Str(request, "postData") : null;
        var postSize = request.TryGetProperty("postData", out var body) && body.ValueKind == JsonValueKind.String
            ? body.GetString()!.Length
            : 0;

        return new HttpRequestRecord(
            TsUtc: tsUtc,
            RequestId: Str(p, "requestId") ?? string.Empty,
            Method: Str(request, "method") ?? "GET",
            Url: url,
            Host: host,
            RegistrableDomain: registrable,
            PageDomain: pageDomain,
            IsThirdParty: pageDomain is not null && registrable is not null
                          && !string.Equals(pageDomain, registrable, StringComparison.OrdinalIgnoreCase),
            ResourceType: Str(p, "type"),
            Referer: request.TryGetProperty("headers", out var headers) ? Str(headers, "Referer") : null,
            PostDataSize: postSize,
            PostData: postData);
    }

    /// <summary>
    /// Cookie names sent with a request, from Network.requestWillBeSentExtraInfo.
    /// Names only — see the schema comment on why values are not kept.
    /// </summary>
    public static List<string> ParseSentCookieNames(JsonElement p)
    {
        List<string> names = [];

        if (!p.TryGetProperty("associatedCookies", out var cookies) || cookies.ValueKind != JsonValueKind.Array)
            return names;

        foreach (var entry in cookies.EnumerateArray())
        {
            // Cookies the browser considered but blocked are not "sent".
            if (entry.TryGetProperty("blockedReasons", out var blocked)
                && blocked.ValueKind == JsonValueKind.Array && blocked.GetArrayLength() > 0)
            {
                continue;
            }

            if (entry.TryGetProperty("cookie", out var cookie) && Str(cookie, "name") is { Length: > 0 } name)
                names.Add(name);
        }

        return names;
    }

    /// <summary>Set-Cookie names from Network.responseReceivedExtraInfo headers.</summary>
    public static List<string> ParseSetCookieNames(JsonElement p)
    {
        List<string> names = [];

        if (!p.TryGetProperty("headers", out var headers) || headers.ValueKind != JsonValueKind.Object)
            return names;

        foreach (var header in headers.EnumerateObject())
        {
            if (!header.Name.Equals("set-cookie", StringComparison.OrdinalIgnoreCase))
                continue;

            // Multiple Set-Cookie headers arrive newline-joined.
            foreach (var line in (header.Value.GetString() ?? string.Empty).Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                var name = line.Split('=')[0].Trim();
                if (name.Length > 0)
                    names.Add(name);
            }
        }

        return names;
    }

    private static string? Str(JsonElement element, string property) =>
        element.ValueKind == JsonValueKind.Object
        && element.TryGetProperty(property, out var value)
        && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;
}

/// <summary>
/// Writes browser requests. Volume is human-paced (hundreds, not millions), so
/// this inserts directly rather than batching like the ETW path.
/// </summary>
public sealed class HttpRequestStore(SqliteConnection db)
{
    private readonly Dictionary<string, long> _rowsByRequestId = [];

    public int Count { get; private set; }

    public void Insert(HttpRequestRecord record)
    {
        using var cmd = db.CreateCommand();
        cmd.CommandText =
            """
            INSERT INTO http_requests
              (ts_utc, request_id, method, url, host, registrable_domain, page_domain,
               is_third_party, resource_type, referer, post_data_size, post_data)
            VALUES ($ts, $rid, $method, $url, $host, $registrable, $page,
                    $third, $type, $referer, $postSize, $post)
            RETURNING id;
            """;
        cmd.Parameters.AddWithValue("$ts", record.TsUtc);
        cmd.Parameters.AddWithValue("$rid", record.RequestId);
        cmd.Parameters.AddWithValue("$method", record.Method);
        cmd.Parameters.AddWithValue("$url", record.Url);
        cmd.Parameters.AddWithValue("$host", (object?)record.Host ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$registrable", (object?)record.RegistrableDomain ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$page", (object?)record.PageDomain ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$third", record.IsThirdParty ? 1 : 0);
        cmd.Parameters.AddWithValue("$type", (object?)record.ResourceType ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$referer", (object?)record.Referer ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$postSize", record.PostDataSize);
        cmd.Parameters.AddWithValue("$post", (object?)record.PostData ?? DBNull.Value);

        var id = Convert.ToInt64(cmd.ExecuteScalar());
        if (record.RequestId.Length > 0)
            _rowsByRequestId[record.RequestId] = id;

        Count++;
    }

    public void SetCookiesSent(string requestId, IReadOnlyList<string> names)
    {
        if (names.Count == 0 || !_rowsByRequestId.TryGetValue(requestId, out var id))
            return;

        Update(id, "cookies_sent = $names, cookie_count = $count",
            ("$names", string.Join(", ", names)), ("$count", names.Count));
    }

    public void SetSetCookies(string requestId, IReadOnlyList<string> names)
    {
        if (names.Count == 0 || !_rowsByRequestId.TryGetValue(requestId, out var id))
            return;

        Update(id, "set_cookie_names = $names", ("$names", string.Join(", ", names)));
    }

    public void SetResponse(string requestId, int status, string? mimeType, long size)
    {
        if (!_rowsByRequestId.TryGetValue(requestId, out var id))
            return;

        Update(id, "status = $status, mime_type = $mime, response_size = $size",
            ("$status", status), ("$mime", (object?)mimeType ?? DBNull.Value), ("$size", size));
    }

    private void Update(long id, string setClause, params (string Name, object Value)[] parameters)
    {
        using var cmd = db.CreateCommand();
        cmd.CommandText = $"UPDATE http_requests SET {setClause} WHERE id = $id;";
        foreach (var (name, value) in parameters)
            cmd.Parameters.AddWithValue(name, value);

        cmd.Parameters.AddWithValue("$id", id);
        cmd.ExecuteNonQuery();
    }
}
