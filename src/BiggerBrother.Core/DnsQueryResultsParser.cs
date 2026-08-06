using System.Net;
using System.Net.Sockets;

namespace BiggerBrother.Core;

public readonly record struct DnsAnswer(string Type, string Value);

/// <summary>
/// Parses the QueryResults field of DNS-Client ETW event 3008. The field is an
/// undocumented, semicolon-delimited string that is either a bare list of IPs
/// ("1.2.3.4;5.6.7.8;") or a sequence of "type: N NAME record;value: X;" pairs
/// for CNAME chains. Both forms have been observed; this parser handles both
/// and falls back to inference for anything unrecognized rather than throwing.
///
/// Windows reports some A records as IPv4-mapped IPv6 literals ("::ffff:20.50.88.245")
/// and others as plain dotted quads, for the same query type. Mapped forms are
/// normalized back to IPv4 so the same host does not produce two distinct keys.
/// </summary>
public static class DnsQueryResultsParser
{
    public static IReadOnlyList<DnsAnswer> Parse(string? queryResults)
    {
        if (string.IsNullOrWhiteSpace(queryResults))
            return [];

        var tokens = queryResults.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var answers = new List<DnsAnswer>();
        string? pendingType = null;

        foreach (var token in tokens)
        {
            if (token.StartsWith("type:", StringComparison.OrdinalIgnoreCase))
            {
                pendingType = token["type:".Length..].Trim();
            }
            else if (token.StartsWith("value:", StringComparison.OrdinalIgnoreCase))
            {
                var value = Normalize(token["value:".Length..].Trim());
                answers.Add(new DnsAnswer(pendingType ?? "unknown", value));
                pendingType = null;
            }
            else
            {
                var value = Normalize(token);
                answers.Add(new DnsAnswer(InferType(value), value));
            }
        }

        return answers;
    }

    /// <summary>Convenience: just the resolved IP addresses, in order, skipping CNAME targets.</summary>
    public static IReadOnlyList<string> ExtractIpAddresses(string? queryResults) =>
        Parse(queryResults)
            .Where(a => IPAddress.TryParse(a.Value, out _))
            .Select(a => a.Value)
            .ToList();

    private static string Normalize(string value) =>
        IPAddress.TryParse(value, out var ip) && ip.IsIPv4MappedToIPv6
            ? ip.MapToIPv4().ToString()
            : value;

    private static string InferType(string value) =>
        IPAddress.TryParse(value, out var ip)
            ? ip.AddressFamily == AddressFamily.InterNetworkV6 ? "AAAA" : "A"
            : "CNAME";
}
