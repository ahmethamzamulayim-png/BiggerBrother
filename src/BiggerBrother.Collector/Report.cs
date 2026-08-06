using Microsoft.Data.Sqlite;
using BiggerBrother.Core;

namespace BiggerBrother.Collector;

/// <summary>Reads back what was captured. Exists so the database can be inspected
/// without a sqlite3 CLI, and works while the collector is still running.</summary>
internal static class Report
{
    public static void Print(string dbPath)
    {
        if (!File.Exists(dbPath))
        {
            System.Console.Error.WriteLine($"No database at {dbPath}. Run the collector first.");
            return;
        }

        using var db = BiggerBrotherDb.Open(dbPath);

        System.Console.WriteLine($"Database: {dbPath}\n");

        var dnsCount = Scalar(db, "SELECT COUNT(*) FROM dns_events;");
        var flowCount = Scalar(db, "SELECT COUNT(*) FROM connections;");
        var procCount = Scalar(db, "SELECT COUNT(*) FROM processes;");
        var netProcCount = Scalar(db, "SELECT COUNT(DISTINCT process_id) FROM connections;");
        System.Console.WriteLine($"{dnsCount} DNS events · {flowCount} flows · {procCount} processes");

        if (dnsCount == 0 && flowCount == 0)
        {
            System.Console.WriteLine("\nNothing captured yet. If the collector is running, give it a few seconds to flush.");
            return;
        }

        // Capture window, so a small-looking result can be judged against how long
        // the collector actually watched.
        var first = Scalar(db,
            "SELECT MIN(t) FROM (SELECT MIN(ts_utc) t FROM dns_events UNION ALL SELECT MIN(ts_utc) FROM connections);");
        var last = Scalar(db,
            "SELECT MAX(t) FROM (SELECT MAX(ts_utc) t FROM dns_events UNION ALL SELECT MAX(ts_utc) FROM connections);");

        if (first > 0 && last >= first)
        {
            var from = DateTimeOffset.FromUnixTimeMilliseconds(first).LocalDateTime;
            var to = DateTimeOffset.FromUnixTimeMilliseconds(last).LocalDateTime;
            var span = to - from;
            System.Console.WriteLine(
                $"Captured {from:HH:mm:ss} → {to:HH:mm:ss} ({span.TotalMinutes:0.#} min) · " +
                $"{netProcCount} processes used the network");
        }

        System.Console.WriteLine(
            "\nNote: most processes never open a socket — a machine with ~280 processes and\n" +
            "~130 services typically has well under 25 that talk to the network.\n" +
            "Tables below show the top 15 of each.\n");

        Section(db, "TOP TALKERS (by bytes received)",
            """
            SELECT COALESCE(p.product_name, p.exe_path, 'pid ' || p.pid) AS app,
                   COALESCE(p.signer, '-') AS signer,
                   p.signature_status AS sig,
                   COUNT(*) AS flows,
                   SUM(c.bytes_sent) AS sent,
                   SUM(c.bytes_recv) AS recv
            FROM connections c JOIN processes p ON p.id = c.process_id
            GROUP BY c.process_id
            ORDER BY recv DESC LIMIT 15;
            """,
            ["app", "signer", "sig", "flows", "sent", "recv"]);

        Section(db, "TOP DESTINATIONS",
            """
            SELECT c.remote_ip AS remote, c.remote_port AS port, c.protocol AS proto,
                   COALESCE(p.product_name, p.exe_path, 'pid ' || p.pid) AS app,
                   SUM(c.bytes_sent) AS sent, SUM(c.bytes_recv) AS recv
            FROM connections c JOIN processes p ON p.id = c.process_id
            GROUP BY c.remote_ip, c.remote_port, c.protocol, c.process_id
            ORDER BY recv DESC LIMIT 15;
            """,
            ["remote", "port", "proto", "app", "sent", "recv"]);

        Section(db, "MOST QUERIED DOMAINS",
            """
            SELECT d.query_name AS domain,
                   COUNT(*) AS queries,
                   COALESCE(p.product_name, p.exe_path, 'pid ' || p.pid) AS app
            FROM dns_events d JOIN processes p ON p.id = d.process_id
            GROUP BY d.query_name, d.process_id
            ORDER BY queries DESC LIMIT 15;
            """,
            ["domain", "queries", "app"]);

        Section(db, "UNSIGNED OR UNVERIFIED EXECUTABLES WITH NETWORK ACTIVITY",
            """
            SELECT COALESCE(p.exe_path, 'pid ' || p.pid) AS exe,
                   p.signature_status AS sig,
                   COUNT(c.id) AS flows
            FROM processes p JOIN connections c ON c.process_id = p.id
            WHERE p.signature_status NOT IN ('valid')
            GROUP BY p.id ORDER BY flows DESC LIMIT 15;
            """,
            ["exe", "sig", "flows"]);
    }

    private static void Section(SqliteConnection db, string title, string sql, string[] columns)
    {
        using var cmd = db.CreateCommand();
        cmd.CommandText = sql;
        using var reader = cmd.ExecuteReader();

        var rows = new List<string[]>();
        while (reader.Read())
        {
            var row = new string[columns.Length];
            for (var i = 0; i < columns.Length; i++)
            {
                var value = reader.GetValue(i);
                row[i] = value is DBNull ? "-"
                    : columns[i] is "sent" or "recv" ? FormatBytes(Convert.ToInt64(value))
                    : value.ToString() ?? "-";
            }

            rows.Add(row);
        }

        System.Console.WriteLine($"── {title} ──");
        if (rows.Count == 0)
        {
            System.Console.WriteLine("  (none)\n");
            return;
        }

        var widths = columns
            .Select((c, i) => Math.Max(c.Length, rows.Max(r => r[i].Length)))
            .ToArray();

        // Keep the widest column from pushing the table off-screen.
        widths[0] = Math.Min(widths[0], 46);

        System.Console.WriteLine("  " + string.Join("  ", columns.Select((c, i) => c.ToUpperInvariant().PadRight(widths[i]))));
        foreach (var row in rows)
            System.Console.WriteLine("  " + string.Join("  ", row.Select((v, i) => Truncate(v, widths[i]).PadRight(widths[i]))));

        System.Console.WriteLine();
    }

    private static string Truncate(string value, int width) =>
        value.Length <= width ? value : value[..(width - 1)] + "…";

    public static string FormatBytes(long bytes) => bytes switch
    {
        < 1024 => $"{bytes} B",
        < 1024 * 1024 => $"{bytes / 1024.0:0.#} KB",
        < 1024L * 1024 * 1024 => $"{bytes / (1024.0 * 1024):0.#} MB",
        _ => $"{bytes / (1024.0 * 1024 * 1024):0.##} GB",
    };

    private static long Scalar(SqliteConnection db, string sql)
    {
        using var cmd = db.CreateCommand();
        cmd.CommandText = sql;
        return Convert.ToInt64(cmd.ExecuteScalar());
    }
}
