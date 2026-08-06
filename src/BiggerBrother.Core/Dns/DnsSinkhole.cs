using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using Microsoft.Data.Sqlite;
using BiggerBrother.Core.Enrichment;

namespace BiggerBrother.Core.Dns;

public sealed record SinkholeOptions(
    IPAddress BindAddress,
    int Port,
    string UpstreamDohUrl,
    bool LogAllowed);

/// <summary>
/// A local DNS resolver that refuses blocked names and forwards the rest over
/// DNS-over-HTTPS.
///
/// Allowed queries are relayed as opaque bytes (RFC 8484), so only the question
/// is ever parsed. Forwarding over DoH means switching the machine to this
/// resolver does not hand the ISP a plaintext log of every lookup.
/// </summary>
public sealed class DnsSinkhole(
    SinkholeOptions options,
    Blocklist blocklist,
    PublicSuffixList suffixes,
    SqliteConnection db)
{
    private readonly HttpClient _upstream = new()
    {
        Timeout = TimeSpan.FromSeconds(5),
        DefaultRequestHeaders = { { "Accept", "application/dns-message" } },
    };

    public long Queries { get; private set; }
    public long Blocked { get; private set; }
    public long UpstreamFailures { get; private set; }

    /// <summary>
    /// Identifies whatever already holds the port. Taking 53 clashes with Internet
    /// Connection Sharing and some VPN clients, and a silent bind failure would
    /// look exactly like "blocking does not work".
    /// </summary>
    public static string? DescribePortConflict(IPAddress address, int port)
    {
        var listeners = IPGlobalProperties.GetIPGlobalProperties().GetActiveUdpListeners();

        var conflict = listeners.FirstOrDefault(e =>
            e.Port == port && (e.Address.Equals(address) || e.Address.Equals(IPAddress.Any)));

        if (conflict is null)
            return null;

        var owner = FindUdpPortOwner(port);
        return owner is null
            ? $"UDP port {port} is already bound on {conflict.Address}"
            : $"UDP port {port} is already bound on {conflict.Address} by {owner}";
    }

    private static string? FindUdpPortOwner(int port)
    {
        // netstat is the only reliable way to map a UDP port to a PID on Windows
        // without P/Invoking GetExtendedUdpTable; this runs once at startup.
        try
        {
            using var process = Process.Start(new ProcessStartInfo("netstat", "-ano -p UDP")
            {
                RedirectStandardOutput = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            });

            if (process is null)
                return null;

            var output = process.StandardOutput.ReadToEnd();
            process.WaitForExit(3000);

            foreach (var line in output.Split('\n'))
            {
                var parts = line.Split((char[])[' '], StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length < 4 || !parts[1].EndsWith($":{port}", StringComparison.Ordinal))
                    continue;

                if (!int.TryParse(parts[^1], out var pid))
                    continue;

                try
                {
                    using var owner = Process.GetProcessById(pid);
                    return $"{owner.ProcessName} (pid {pid})";
                }
                catch (ArgumentException)
                {
                    return $"pid {pid}";
                }
            }
        }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException or IOException)
        {
            // Best effort only.
        }

        return null;
    }

    public async Task RunAsync(Action<string> log, CancellationToken ct)
    {
        if (DescribePortConflict(options.BindAddress, options.Port) is { } conflict)
            throw new InvalidOperationException(conflict);

        using var socket = new UdpClient(new IPEndPoint(options.BindAddress, options.Port));
        log($"DNS sinkhole listening on {options.BindAddress}:{options.Port}, upstream {options.UpstreamDohUrl}");

        while (!ct.IsCancellationRequested)
        {
            UdpReceiveResult request;
            try
            {
                request = await socket.ReceiveAsync(ct);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (SocketException)
            {
                continue; // ICMP port-unreachable from a previous reply; keep serving.
            }

            // One task per query so a slow upstream cannot stall other clients.
            _ = Task.Run(() => HandleAsync(socket, request, log, ct), ct);
        }
    }

    private async Task HandleAsync(UdpClient socket, UdpReceiveResult request, Action<string> log, CancellationToken ct)
    {
        try
        {
            var question = DnsWire.ReadQuestion(request.Buffer);
            if (question is null)
                return;

            var (name, type) = question.Value;
            Queries++;

            var decision = blocklist.Check(name);
            byte[] response;

            if (decision.Blocked)
            {
                Blocked++;
                response = DnsWire.BuildNxDomain(request.Buffer);
                log($"BLOCKED {name} (rule: {decision.MatchedRule}, {decision.Source})");
            }
            else
            {
                response = await ForwardAsync(request.Buffer, ct) ?? DnsWire.BuildServFail(request.Buffer);
            }

            await socket.SendAsync(response, response.Length, request.RemoteEndPoint);
            Record(name, type, decision);
        }
        catch (Exception e) when (e is SocketException or OperationCanceledException or ObjectDisposedException)
        {
            // Client vanished or shutdown; nothing to recover.
        }
    }

    private async Task<byte[]?> ForwardAsync(byte[] query, CancellationToken ct)
    {
        try
        {
            using var content = new ByteArrayContent(query);
            content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/dns-message");

            using var response = await _upstream.PostAsync(options.UpstreamDohUrl, content, ct);
            if (!response.IsSuccessStatusCode)
            {
                UpstreamFailures++;
                return null;
            }

            return await response.Content.ReadAsByteArrayAsync(ct);
        }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException)
        {
            UpstreamFailures++;
            return null;
        }
    }

    private void Record(string name, ushort type, BlockDecision decision)
    {
        if (!decision.Blocked && !options.LogAllowed)
            return;

        try
        {
            using var cmd = db.CreateCommand();
            cmd.CommandText =
                """
                INSERT INTO sinkhole_queries (ts_utc, query_name, registrable_domain, qtype, blocked, rule)
                VALUES ($ts, $name, $registrable, $type, $blocked, $rule);
                """;
            cmd.Parameters.AddWithValue("$ts", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
            cmd.Parameters.AddWithValue("$name", name);
            cmd.Parameters.AddWithValue("$registrable", (object?)suffixes.GetRegistrableDomain(name) ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$type", type);
            cmd.Parameters.AddWithValue("$blocked", decision.Blocked ? 1 : 0);
            cmd.Parameters.AddWithValue("$rule", (object?)decision.MatchedRule ?? DBNull.Value);
            cmd.ExecuteNonQuery();
        }
        catch (SqliteException)
        {
            // Logging must never break resolution — a failed write cannot be allowed
            // to take the machine's DNS down with it.
        }
    }
}
