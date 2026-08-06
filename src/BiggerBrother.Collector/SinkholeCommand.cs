using System.Diagnostics;
using System.Net;
using Microsoft.Data.Sqlite;
using BiggerBrother.Core;
using BiggerBrother.Core.Dns;
using BiggerBrother.Core.Enrichment;

namespace BiggerBrother.Collector;

/// <summary>
/// Wires the sinkhole to its rules and to the machine's DNS settings.
///
/// Pointing the system at a resolver that later dies would take the machine's
/// name resolution with it, so the previous servers are written to disk before
/// any change and restoring never depends on this process still being alive.
/// </summary>
internal static class SinkholeCommand
{
    public static readonly Dictionary<string, string> Upstreams = new(StringComparer.OrdinalIgnoreCase)
    {
        ["cloudflare"] = "https://cloudflare-dns.com/dns-query",
        ["google"] = "https://dns.google/dns-query",
        ["quad9"] = "https://dns.quad9.net/dns-query",
    };

    private static string BackupPath => Path.Combine(
        Path.GetDirectoryName(BiggerBrotherDb.DefaultPath) ?? ".", "dns-settings-backup.txt");

    /// <summary>Rules the user has explicitly set, plus any downloaded lists.</summary>
    public static Blocklist LoadRules(SqliteConnection db, string dataDir, Action<string> log)
    {
        var blocklist = new Blocklist();

        var listPath = Path.Combine(dataDir, "blocklist-hosts.txt");
        if (File.Exists(listPath))
        {
            var count = 0;
            foreach (var domain in Blocklist.ParseList(File.ReadLines(listPath)))
            {
                blocklist.Block(domain);
                count++;
            }

            log($"Loaded {count:N0} domains from {Path.GetFileName(listPath)}");
        }
        else
        {
            log("No downloaded blocklist present — only your own rules are active.");
        }

        using var cmd = db.CreateCommand();
        cmd.CommandText = "SELECT domain, action FROM block_rules;";
        using var reader = cmd.ExecuteReader();

        var userRules = 0;
        while (reader.Read())
        {
            var domain = reader.GetString(0);
            if (reader.GetString(1) == "allow")
                blocklist.Allow(domain);
            else
                blocklist.Block(domain);

            userRules++;
        }

        log($"Loaded {userRules} of your own rules ({blocklist.BlockedCount:N0} blocked, {blocklist.AllowedCount} allowed).");
        return blocklist;
    }

    public static void AddRule(SqliteConnection db, string domain, string action)
    {
        using var cmd = db.CreateCommand();
        cmd.CommandText =
            """
            INSERT INTO block_rules (domain, action, source, created_ts_utc)
            VALUES ($domain, $action, 'user', $ts)
            ON CONFLICT(domain) DO UPDATE SET action = excluded.action, created_ts_utc = excluded.created_ts_utc;
            """;
        cmd.Parameters.AddWithValue("$domain", domain.Trim().ToLowerInvariant());
        cmd.Parameters.AddWithValue("$action", action);
        cmd.Parameters.AddWithValue("$ts", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
        cmd.ExecuteNonQuery();
    }

    public static void RemoveRule(SqliteConnection db, string domain)
    {
        using var cmd = db.CreateCommand();
        cmd.CommandText = "DELETE FROM block_rules WHERE domain = $domain;";
        cmd.Parameters.AddWithValue("$domain", domain.Trim().ToLowerInvariant());
        cmd.ExecuteNonQuery();
    }

    /// <summary>Point every active interface at the local resolver, saving what was there.</summary>
    public static int SetSystemDns(Action<string> log)
    {
        var interfaces = ActiveInterfaces();
        if (interfaces.Count == 0)
        {
            log("No active network interfaces found.");
            return 1;
        }

        // Written before anything changes, so --restore-dns works even after a crash.
        var backup = interfaces.Select(i => $"{i}\t{GetDnsServers(i)}").ToList();
        File.WriteAllLines(BackupPath, backup);
        log($"Saved previous DNS settings to {BackupPath}");

        foreach (var name in interfaces)
        {
            Netsh($"interface ipv4 set dnsservers name=\"{name}\" source=static address=127.0.0.1 register=primary validate=no");
            log($"  {name} -> 127.0.0.1");
        }

        log("\nSystem DNS now points at BiggerBrother. Run --restore-dns to undo.");
        return 0;
    }

    public static int RestoreSystemDns(Action<string> log)
    {
        if (!File.Exists(BackupPath))
        {
            // Falling back to DHCP is the safe default: it restores working DNS
            // even with no backup to read.
            log("No backup found — resetting every interface to automatic (DHCP).");
            foreach (var name in ActiveInterfaces())
            {
                Netsh($"interface ipv4 set dnsservers name=\"{name}\" source=dhcp");
                log($"  {name} -> DHCP");
            }

            return 0;
        }

        foreach (var line in File.ReadAllLines(BackupPath))
        {
            var parts = line.Split('\t');
            if (parts.Length < 1)
                continue;

            var name = parts[0];
            var servers = parts.Length > 1 ? parts[1] : string.Empty;

            if (string.IsNullOrWhiteSpace(servers) || servers == "dhcp")
            {
                Netsh($"interface ipv4 set dnsservers name=\"{name}\" source=dhcp");
                log($"  {name} -> DHCP");
                continue;
            }

            var addresses = servers.Split(',', StringSplitOptions.RemoveEmptyEntries);
            Netsh($"interface ipv4 set dnsservers name=\"{name}\" source=static address={addresses[0]} register=primary validate=no");

            foreach (var extra in addresses.Skip(1))
                Netsh($"interface ipv4 add dnsservers name=\"{name}\" address={extra} index=2 validate=no");

            log($"  {name} -> {servers}");
        }

        File.Delete(BackupPath);
        log("\nDNS settings restored.");
        return 0;
    }

    private static List<string> ActiveInterfaces() =>
        System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == System.Net.NetworkInformation.OperationalStatus.Up
                        && n.NetworkInterfaceType != System.Net.NetworkInformation.NetworkInterfaceType.Loopback)
            .Select(n => n.Name)
            .ToList();

    private static string GetDnsServers(string interfaceName)
    {
        var nic = System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces()
            .FirstOrDefault(n => n.Name == interfaceName);

        if (nic is null)
            return "dhcp";

        var servers = nic.GetIPProperties().DnsAddresses
            .Where(a => a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
            .Select(a => a.ToString())
            .Where(a => a != "127.0.0.1")
            .ToList();

        return servers.Count == 0 ? "dhcp" : string.Join(',', servers);
    }

    private static void Netsh(string arguments)
    {
        using var process = Process.Start(new ProcessStartInfo("netsh", arguments)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
        });

        process?.WaitForExit(10000);
    }

    public static async Task<int> RunAsync(
        string dbPath, string dataDir, string upstreamKey, int dnsPort, bool logAllowed, CancellationToken ct)
    {
        var upstream = Upstreams.TryGetValue(upstreamKey, out var url) ? url : upstreamKey;

        using var db = BiggerBrotherDb.Open(dbPath);
        var blocklist = LoadRules(db, dataDir, System.Console.WriteLine);
        var suffixes = Enricher.Load(dataDir).Suffixes;

        var options = new SinkholeOptions(IPAddress.Loopback, dnsPort, upstream, logAllowed);

        if (DnsSinkhole.DescribePortConflict(IPAddress.Loopback, dnsPort) is { } conflict)
        {
            System.Console.Error.WriteLine($"""
                Cannot start: {conflict}

                Port 53 is commonly taken by Internet Connection Sharing, a VPN client, or
                another DNS tool. Stop that service, or run with --dns-port <n> and point a
                client at that port instead.
                """);
            return 1;
        }

        var sinkhole = new DnsSinkhole(options, blocklist, suffixes, db);

        System.Console.WriteLine($"""

            Blocking {blocklist.BlockedCount:N0} domains. Allowed queries are forwarded over
            DNS-over-HTTPS to {upstream}, so your ISP does not see them either.

            The machine is NOT using this resolver yet. To switch:  --set-dns
            To undo at any time:                                    --restore-dns
            """);

        await sinkhole.RunAsync(System.Console.WriteLine, ct);

        System.Console.WriteLine($"\n{sinkhole.Queries:N0} queries, {sinkhole.Blocked:N0} blocked, {sinkhole.UpstreamFailures:N0} upstream failures.");
        return 0;
    }
}
