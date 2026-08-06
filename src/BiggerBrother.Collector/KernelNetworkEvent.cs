using System.Net;
using Microsoft.Diagnostics.Tracing;
using BiggerBrother.Core;

namespace BiggerBrother.Collector;

/// <summary>
/// Decodes Microsoft-Windows-Kernel-Network events into a protocol/direction plus
/// the *remote* endpoint.
///
/// Which of daddr/saddr is the remote peer is decided by checking which one is an
/// address of this machine, not by trusting the field names. Deriving it from
/// event direction instead put the send and receive halves of a single connection
/// into two different flow rows, each showing traffic in only one direction.
/// </summary>
internal static class KernelNetworkEvent
{
    public static readonly Guid ProviderGuid = new("7DD42A49-5329-4832-8DFD-43D979153A88");

    public enum Direction { Connect, Sent, Received }

    public readonly record struct Decoded(
        string Protocol,
        Direction Direction,
        string RemoteIp,
        int RemotePort,
        int LocalPort,
        long Bytes,
        int Pid,
        bool IsLoopback);

    /// <summary>Event IDs we consume. Retransmit (14/30) and "copied in protocol"
    /// (18/34) are deliberately excluded: they re-report bytes already counted by
    /// send/receive and would inflate totals.</summary>
    public static bool IsHandled(int eventId) =>
        eventId is 10 or 11 or 12 or 26 or 27 or 28 or 42 or 43 or 58 or 59;

    public static Decoded? Decode(TraceEvent data)
    {
        var (protocol, direction) = (int)data.ID switch
        {
            10 or 26 => ("TCP", Direction.Sent),
            11 or 27 => ("TCP", Direction.Received),
            12 or 28 => ("TCP", Direction.Connect),
            42 or 58 => ("UDP", Direction.Sent),
            43 or 59 => ("UDP", Direction.Received),
            _ => (null, default(Direction)),
        };

        if (protocol is null)
            return null;

        var daddr = NetworkFieldDecoder.AddressFromPayload(TryGetPayload(data, "daddr"));
        var saddr = NetworkFieldDecoder.AddressFromPayload(TryGetPayload(data, "saddr"));
        var dport = TryGetPort(data, "dport");
        var sport = TryGetPort(data, "sport");

        if (daddr is null || saddr is null || dport is null || sport is null)
            return null;

        var sourceIsLocal = NetworkFieldDecoder.IsLocal(saddr);
        var destIsLocal = NetworkFieldDecoder.IsLocal(daddr);

        // Both ends local: a process talking to another process on this machine —
        // a browser to its own proxy, or a licence manager to its daemon. It is
        // recorded and flagged rather than dropped, because silently discarding it
        // makes those processes invisible with no indication anything was skipped.
        var isLoopback = sourceIsLocal && destIsLocal;

        IPAddress remote;
        int remotePort, localPort;

        if (isLoopback)
            (remote, remotePort, localPort) = direction == Direction.Received
                ? (saddr, sport.Value, dport.Value)
                : (daddr, dport.Value, sport.Value);
        else if (sourceIsLocal)
            (remote, remotePort, localPort) = (daddr, dport.Value, sport.Value);
        else if (destIsLocal)
            (remote, remotePort, localPort) = (saddr, sport.Value, dport.Value);
        else
            // Neither matched a known local address (interface list may be stale).
            // Fall back to direction, which is right more often than not.
            (remote, remotePort, localPort) = direction == Direction.Received
                ? (saddr, sport.Value, dport.Value)
                : (daddr, dport.Value, sport.Value);

        var bytes = direction == Direction.Connect ? 0 : TryGetLong(data, "size") ?? 0;
        var pid = TryGetInt(data, "PID") ?? data.ProcessID;

        return new Decoded(protocol, direction, remote.ToString(), remotePort, localPort, bytes, pid, isLoopback);
    }

    /// <summary>Field names actually present on an event, for diagnostics when decoding fails.</summary>
    public static string PayloadFieldNames(TraceEvent data) => string.Join(", ", data.PayloadNames);

    private static object? TryGetPayload(TraceEvent data, string field)
    {
        try
        {
            return data.PayloadByName(field);
        }
        catch (Exception e) when (e is FormatException or InvalidCastException)
        {
            return null;
        }
    }

    private static int? TryGetPort(TraceEvent data, string field) =>
        TryGetLong(data, field) is { } raw ? NetworkFieldDecoder.PortFromNetworkOrder(raw) : null;

    private static int? TryGetInt(TraceEvent data, string field) =>
        TryGetLong(data, field) is { } value ? (int)value : null;

    private static long? TryGetLong(TraceEvent data, string field)
    {
        try
        {
            var raw = data.PayloadByName(field);
            return raw is null ? null : Convert.ToInt64(raw);
        }
        catch (Exception e) when (e is FormatException or InvalidCastException or OverflowException)
        {
            return null;
        }
    }
}
