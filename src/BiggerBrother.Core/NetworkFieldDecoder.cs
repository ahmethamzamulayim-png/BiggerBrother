using System.Net;
using System.Net.NetworkInformation;

namespace BiggerBrother.Core;

/// <summary>
/// Decodes the raw address and port fields of Kernel-Network events.
///
/// Both are reported in a form that looks plausible if misread: addresses arrive
/// as 32-bit integers (127.0.0.1 shows up as 16777343) and ports are in network
/// byte order (mDNS port 5353 shows up as 59668). Neither error is obvious in a
/// dashboard — they just produce confident nonsense — so the conversions live
/// here with tests.
/// </summary>
public static class NetworkFieldDecoder
{
    /// <summary>Ports are big-endian on the wire; x86 reads them byte-reversed.</summary>
    public static int PortFromNetworkOrder(long raw)
    {
        var value = raw & 0xFFFF;
        return (int)(((value & 0xFF) << 8) | ((value >> 8) & 0xFF));
    }

    /// <summary>
    /// Payload addresses appear as an IPAddress, a 4/16-byte blob (IPv6 events), or
    /// a 32-bit integer whose byte order already matches IPAddress(long).
    /// </summary>
    public static IPAddress? AddressFromPayload(object? raw) => raw switch
    {
        null => null,
        IPAddress address => address,
        byte[] bytes when bytes.Length is 4 or 16 => new IPAddress(bytes),
        string text => IPAddress.TryParse(text, out var parsed) ? parsed : null,
        _ => FromInteger(raw),
    };

    private static IPAddress? FromInteger(object raw)
    {
        try
        {
            return new IPAddress(Convert.ToInt64(raw) & 0xFFFFFFFFL);
        }
        catch (Exception e) when (e is FormatException or InvalidCastException or OverflowException or ArgumentOutOfRangeException)
        {
            return null;
        }
    }

    // ponytail: refreshed on a 1-minute interval rather than watching for network
    // change events — a VPN or Tor interface appearing mid-run is picked up within
    // a minute. Subscribe to NetworkChange if that latency ever matters.
    private static readonly TimeSpan LocalAddressTtl = TimeSpan.FromMinutes(1);
    private static HashSet<IPAddress> _localAddresses = LoadLocalAddresses();
    private static DateTime _loadedAtUtc = DateTime.UtcNow;

    /// <summary>Every address belonging to this machine. Used to decide which end of
    /// an event is the remote peer, rather than trusting field naming.</summary>
    public static HashSet<IPAddress> LocalAddresses
    {
        get
        {
            if (DateTime.UtcNow - _loadedAtUtc > LocalAddressTtl)
            {
                _localAddresses = LoadLocalAddresses();
                _loadedAtUtc = DateTime.UtcNow;
            }

            return _localAddresses;
        }
    }

    public static bool IsLocal(IPAddress address) =>
        IPAddress.IsLoopback(address) || LocalAddresses.Contains(address);

    private static HashSet<IPAddress> LoadLocalAddresses()
    {
        var set = new HashSet<IPAddress> { IPAddress.Loopback, IPAddress.IPv6Loopback };

        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                foreach (var addr in nic.GetIPProperties().UnicastAddresses)
                    set.Add(addr.Address);
            }
        }
        catch (NetworkInformationException)
        {
            // Keep loopback-only; the caller falls back to direction heuristics.
        }

        return set;
    }
}
