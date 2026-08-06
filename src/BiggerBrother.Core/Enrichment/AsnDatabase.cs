using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace BiggerBrother.Core.Enrichment;

public readonly record struct AsnInfo(int Asn, string Organization, string Country);

/// <summary>
/// Maps an IP to its owning network, from the iptoasn.com combined TSV
/// (range_start, range_end, ASN, country, description). No API key, works
/// entirely offline once downloaded.
///
/// Ranges are held in sorted arrays and found by binary search — a linear scan
/// over ~600k rows on every connection event would not keep up.
/// </summary>
public sealed class AsnDatabase
{
    private readonly uint[] _v4Starts;
    private readonly uint[] _v4Ends;
    private readonly AsnInfo[] _v4Info;

    private readonly UInt128[] _v6Starts;
    private readonly UInt128[] _v6Ends;
    private readonly AsnInfo[] _v6Info;

    private AsnDatabase(
        uint[] v4Starts, uint[] v4Ends, AsnInfo[] v4Info,
        UInt128[] v6Starts, UInt128[] v6Ends, AsnInfo[] v6Info)
    {
        _v4Starts = v4Starts;
        _v4Ends = v4Ends;
        _v4Info = v4Info;
        _v6Starts = v6Starts;
        _v6Ends = v6Ends;
        _v6Info = v6Info;
    }

    public static AsnDatabase Empty() => new([], [], [], [], [], []);

    public int Count => _v4Info.Length + _v6Info.Length;

    public static AsnDatabase Parse(IEnumerable<string> lines)
    {
        List<(uint Start, uint End, AsnInfo Info)> v4 = [];
        List<(UInt128 Start, UInt128 End, AsnInfo Info)> v6 = [];

        foreach (var line in lines)
        {
            if (line.Length == 0)
                continue;

            var parts = line.Split('\t');
            if (parts.Length < 5)
                continue;

            if (!IPAddress.TryParse(parts[0], out var start) || !IPAddress.TryParse(parts[1], out var end))
                continue;

            if (!int.TryParse(parts[2], NumberStyles.Integer, CultureInfo.InvariantCulture, out var asn))
                continue;

            // ASN 0 means "not routed / unassigned" in this dataset; keeping it
            // would label unallocated space with a bogus owner.
            if (asn == 0)
                continue;

            var info = new AsnInfo(asn, parts[4].Trim(), parts[3].Trim());

            if (start.AddressFamily == AddressFamily.InterNetwork && end.AddressFamily == AddressFamily.InterNetwork)
                v4.Add((ToUInt32(start), ToUInt32(end), info));
            else if (start.AddressFamily == AddressFamily.InterNetworkV6 && end.AddressFamily == AddressFamily.InterNetworkV6)
                v6.Add((ToUInt128(start), ToUInt128(end), info));
        }

        v4.Sort((a, b) => a.Start.CompareTo(b.Start));
        v6.Sort((a, b) => a.Start.CompareTo(b.Start));

        return new AsnDatabase(
            v4.Select(r => r.Start).ToArray(),
            v4.Select(r => r.End).ToArray(),
            v4.Select(r => r.Info).ToArray(),
            v6.Select(r => r.Start).ToArray(),
            v6.Select(r => r.End).ToArray(),
            v6.Select(r => r.Info).ToArray());
    }

    public static AsnDatabase Load(string path) => Parse(File.ReadLines(path));

    public AsnInfo? Lookup(string? ip) =>
        IPAddress.TryParse(ip, out var address) ? Lookup(address) : null;

    public AsnInfo? Lookup(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6)
            address = address.MapToIPv4();

        return address.AddressFamily switch
        {
            AddressFamily.InterNetwork => Find(_v4Starts, _v4Ends, _v4Info, ToUInt32(address)),
            AddressFamily.InterNetworkV6 => Find(_v6Starts, _v6Ends, _v6Info, ToUInt128(address)),
            _ => null,
        };
    }

    /// <summary>Rightmost range whose start is &lt;= value, then a containment check —
    /// ranges are disjoint, so at most one can match.</summary>
    private static AsnInfo? Find<T>(T[] starts, T[] ends, AsnInfo[] info, T value)
        where T : IComparable<T>
    {
        if (starts.Length == 0)
            return null;

        var index = Array.BinarySearch(starts, value);
        if (index < 0)
        {
            index = ~index - 1;
            if (index < 0)
                return null;
        }

        return value.CompareTo(ends[index]) <= 0 ? info[index] : null;
    }

    private static uint ToUInt32(IPAddress address)
    {
        Span<byte> bytes = stackalloc byte[4];
        address.TryWriteBytes(bytes, out _);
        return ((uint)bytes[0] << 24) | ((uint)bytes[1] << 16) | ((uint)bytes[2] << 8) | bytes[3];
    }

    private static UInt128 ToUInt128(IPAddress address)
    {
        Span<byte> bytes = stackalloc byte[16];
        address.TryWriteBytes(bytes, out _);

        UInt128 value = 0;
        foreach (var b in bytes)
            value = (value << 8) | b;

        return value;
    }
}
