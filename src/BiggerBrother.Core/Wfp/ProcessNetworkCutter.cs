using System.Net;
using System.Runtime.InteropServices;

namespace BiggerBrother.Core.Wfp;

public readonly record struct TcpConnection(int Pid, IPAddress Local, int LocalPort, IPAddress Remote, int RemotePort, uint State);

/// <summary>
/// Cuts a single process off the network by tearing down its TCP connections.
///
/// This exists because WFP cannot filter on process id: at the ALE_AUTH_CONNECT
/// layer the available conditions are executable path, user SID and app
/// container. Per-PID enforcement would need a kernel callout driver.
///
/// So instead of preventing connections, this destroys them — SetTcpEntry with
/// MIB_TCP_STATE_DELETE_TCB, the same mechanism TCPView's "close connection"
/// uses. Honest limits, which the UI states plainly:
///   * IPv4 TCP only. SetTcpEntry has no IPv6 or UDP equivalent, so QUIC and
///     DNS traffic are untouched.
///   * It does not prevent new connections. Continuous mode re-runs on a timer,
///     so a short request can still complete between sweeps.
/// For durable blocking use the executable-level WFP filter instead.
/// </summary>
public static class ProcessNetworkCutter
{
    private const int AF_INET = 2;
    private const int TCP_TABLE_OWNER_PID_ALL = 5;
    private const uint MIB_TCP_STATE_ESTAB = 5;
    private const uint MIB_TCP_STATE_DELETE_TCB = 12;

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCPROW_OWNER_PID
    {
        public uint state;
        public uint localAddr;
        public uint localPort;
        public uint remoteAddr;
        public uint remotePort;
        public uint owningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCPROW
    {
        public uint state;
        public uint localAddr;
        public uint localPort;
        public uint remoteAddr;
        public uint remotePort;
    }

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(
        IntPtr pTcpTable, ref int dwOutBufLen, bool sort, int ipVersion, int tableClass, uint reserved);

    [DllImport("iphlpapi.dll")]
    private static extern uint SetTcpEntry(ref MIB_TCPROW row);

    /// <summary>Every IPv4 TCP connection, with its owning process.</summary>
    public static IReadOnlyList<TcpConnection> Connections(int? pid = null)
    {
        List<TcpConnection> result = [];
        var size = 0;

        GetExtendedTcpTable(IntPtr.Zero, ref size, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
        if (size <= 0)
            return result;

        var buffer = Marshal.AllocHGlobal(size);

        try
        {
            if (GetExtendedTcpTable(buffer, ref size, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) != 0)
                return result;

            var count = Marshal.ReadInt32(buffer);
            var rowSize = Marshal.SizeOf<MIB_TCPROW_OWNER_PID>();
            var cursor = buffer + 4;

            for (var i = 0; i < count; i++)
            {
                var row = Marshal.PtrToStructure<MIB_TCPROW_OWNER_PID>(cursor + (i * rowSize));

                if (pid is not null && row.owningPid != pid.Value)
                    continue;

                result.Add(new TcpConnection(
                    (int)row.owningPid,
                    new IPAddress(row.localAddr), PortOf(row.localPort),
                    new IPAddress(row.remoteAddr), PortOf(row.remotePort),
                    row.state));
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }

        return result;
    }

    /// <summary>
    /// Tear down this process's established TCP connections. Returns how many were
    /// actually killed — loopback is skipped so local IPC is not disrupted.
    /// </summary>
    public static int Cut(int pid, bool includeLoopback = false)
    {
        var killed = 0;

        foreach (var connection in Connections(pid))
        {
            if (connection.State != MIB_TCP_STATE_ESTAB)
                continue;

            if (!includeLoopback && IPAddress.IsLoopback(connection.Remote))
                continue;

            var row = new MIB_TCPROW
            {
                state = MIB_TCP_STATE_DELETE_TCB,
                localAddr = ToUInt(connection.Local),
                localPort = ToNetworkPort(connection.LocalPort),
                remoteAddr = ToUInt(connection.Remote),
                remotePort = ToNetworkPort(connection.RemotePort),
            };

            // Returns ERROR_MR_MID_NOT_FOUND / access denied without elevation, and
            // simply fails for a connection that closed in the meantime.
            if (SetTcpEntry(ref row) == 0)
                killed++;
        }

        return killed;
    }

    private static int PortOf(uint raw) => (int)(((raw & 0xFF) << 8) | ((raw >> 8) & 0xFF));

    private static uint ToNetworkPort(int port) => (uint)(((port & 0xFF) << 8) | ((port >> 8) & 0xFF));

    private static uint ToUInt(IPAddress address)
    {
        Span<byte> bytes = stackalloc byte[4];
        return address.TryWriteBytes(bytes, out _)
            ? (uint)(bytes[0] | (bytes[1] << 8) | (bytes[2] << 16) | (bytes[3] << 24))
            : 0;
    }
}
