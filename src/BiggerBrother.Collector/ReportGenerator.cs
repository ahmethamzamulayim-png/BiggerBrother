using System.Text;
using Microsoft.Data.Sqlite;
using BiggerBrother.Core;

namespace BiggerBrother.Collector;

/// <summary>
/// Writes a standalone HTML report to disk.
///
/// The "last night" window is the interesting one: what a machine does while
/// nobody is using it says more than what it does while you browse. Reports are
/// self-contained files with no external references, so they open anywhere and
/// leak nothing when opened.
/// </summary>
internal static class ReportGenerator
{
    public static string DefaultDirectory => Path.Combine(
        Path.GetDirectoryName(BiggerBrotherDb.DefaultPath) ?? ".", "reports");

    public static string Generate(string dbPath, string outputDir, TimeSpan window, string title)
    {
        Directory.CreateDirectory(outputDir);

        using var db = BiggerBrotherDb.Open(dbPath);
        var since = DateTimeOffset.UtcNow.Subtract(window).ToUnixTimeMilliseconds();

        var html = new StringBuilder();
        html.Append(Header(title, window));

        html.Append(Section(db, "Applications that used the network", since,
            """
            SELECT COALESCE(p.product_name, p.exe_path, 'pid ' || p.pid) AS Application,
                   COALESCE(p.signer, '—') AS 'Signed by',
                   COUNT(DISTINCT c.remote_ip) AS Destinations,
                   SUM(c.bytes_sent) AS Sent, SUM(c.bytes_recv) AS Received
            FROM connections c JOIN processes p ON p.id = c.process_id
            WHERE c.ts_utc >= $since AND COALESCE(c.is_loopback,0) = 0
            GROUP BY COALESCE(p.exe_path, p.id)
            ORDER BY Received DESC LIMIT 40;
            """, ["Sent", "Received"]));

        html.Append(Section(db, "Organizations contacted", since,
            """
            SELECT COALESCE(NULLIF(i.owner_entity,''), NULLIF(c.asn_org,''), 'Unknown') AS Organization,
                   GROUP_CONCAT(DISTINCT c.country) AS Countries,
                   COUNT(DISTINCT c.remote_ip) AS IPs,
                   SUM(c.bytes_recv) AS Received
            FROM connections c
            LEFT JOIN domain_intel i ON i.domain = c.registrable_domain
            WHERE c.ts_utc >= $since AND COALESCE(c.is_loopback,0) = 0
            GROUP BY Organization ORDER BY Received DESC LIMIT 40;
            """, ["Received"]));

        html.Append(Section(db, "Known trackers contacted", since,
            """
            SELECT c.registrable_domain AS Domain, i.owner_entity AS Owner,
                   i.category AS Category, COUNT(*) AS Flows
            FROM connections c
            JOIN domain_intel i ON i.domain = c.registrable_domain
            WHERE c.ts_utc >= $since AND i.is_tracker = 1
            GROUP BY c.registrable_domain ORDER BY Flows DESC LIMIT 40;
            """, []));

        html.Append(Section(db, "Seen for the first time in this window", since,
            """
            SELECT kind AS Kind, value AS Value,
                   datetime(first_ts_utc / 1000, 'unixepoch', 'localtime') AS 'First seen'
            FROM first_seen WHERE first_ts_utc >= $since
            ORDER BY first_ts_utc DESC LIMIT 60;
            """, []));

        html.Append(Section(db, "Resolving names privately (no DNS through Windows)", since,
            """
            SELECT COALESCE(p.product_name, p.exe_path, 'pid ' || p.pid) AS Application,
                   COUNT(DISTINCT c.remote_ip) AS Destinations,
                   SUM(c.bytes_recv) AS Received
            FROM connections c JOIN processes p ON p.id = c.process_id
            WHERE c.ts_utc >= $since AND COALESCE(c.is_loopback,0) = 0
            GROUP BY p.id
            HAVING (SELECT COUNT(*) FROM dns_events d WHERE d.process_id = p.id) = 0
               AND Destinations > 1
            ORDER BY Received DESC LIMIT 20;
            """, ["Received"]));

        html.Append(Footer).Append("</body></html>");

        var name = $"{title.ToLowerInvariant().Replace(' ', '-')}-{DateTime.Now:yyyy-MM-dd-HHmm}.html";
        var path = Path.Combine(outputDir, name);
        File.WriteAllText(path, html.ToString(), Encoding.UTF8);
        return path;
    }

    private static string Section(SqliteConnection db, string heading, long since, string sql, string[] byteColumns)
    {
        using var cmd = db.CreateCommand();
        cmd.CommandText = sql;
        cmd.Parameters.AddWithValue("$since", since);

        using var reader = cmd.ExecuteReader();
        var columns = Enumerable.Range(0, reader.FieldCount).Select(reader.GetName).ToArray();

        var rows = new StringBuilder();
        var count = 0;

        while (reader.Read())
        {
            rows.Append("<tr>");
            for (var i = 0; i < reader.FieldCount; i++)
            {
                var raw = reader.IsDBNull(i) ? null : reader.GetValue(i);
                var isByte = byteColumns.Contains(columns[i]);
                var text = raw is null ? "—" : isByte ? Report.FormatBytes(Convert.ToInt64(raw)) : raw.ToString() ?? "—";
                rows.Append($"<td class=\"{(isByte || raw is long ? "num" : "")}\">{Escape(text)}</td>");
            }

            rows.Append("</tr>");
            count++;
        }

        var head = string.Concat(columns.Select(c => $"<th>{Escape(c)}</th>"));

        return count == 0
            ? $"<h2>{Escape(heading)}</h2><p class=\"empty\">Nothing recorded.</p>"
            : $"<h2>{Escape(heading)} <span class=\"count\">{count}</span></h2>" +
              $"<table><thead><tr>{head}</tr></thead><tbody>{rows}</tbody></table>";
    }

    private static string Header(string title, TimeSpan window) => $$"""
        <!doctype html><html lang="en"><head><meta charset="utf-8">
        <title>BiggerBrother — {{Escape(title)}}</title>
        <style>
          :root { color-scheme: dark light; }
          body { background:#0a0d13; color:#c8d3e3; font:14px/1.5 ui-sans-serif,"Segoe UI",system-ui,sans-serif;
                 margin:0; padding:32px; max-width:1100px; }
          h1 { color:#4ade80; font-size:19px; letter-spacing:.12em; text-transform:uppercase; margin:0 0 4px; }
          .sub { color:#7b8798; font-size:12px; margin-bottom:28px; }
          h2 { font-size:12px; text-transform:uppercase; letter-spacing:.08em; color:#7b8798;
               margin:30px 0 10px; font-weight:600; }
          .count { background:#161d2b; color:#c8d3e3; border-radius:10px; padding:1px 8px; font-size:11px; }
          table { border-collapse:collapse; width:100%; font-size:12.5px;
                  background:#111722; border:1px solid #232c3d; border-radius:7px; overflow:hidden; }
          th { text-align:left; padding:9px 12px; background:#161d2b; color:#7b8798; font-size:10px;
               text-transform:uppercase; letter-spacing:.07em; border-bottom:1px solid #232c3d; }
          td { padding:7px 12px; border-bottom:1px solid rgba(35,44,61,.5); }
          td.num { text-align:right; font-variant-numeric:tabular-nums; font-family:ui-monospace,Consolas,monospace; }
          .empty { color:#7b8798; font-size:12px; }
          footer { margin-top:40px; color:#7b8798; font-size:11px; border-top:1px solid #232c3d; padding-top:14px; }
        </style></head><body>
        <h1>BiggerBrother — {{Escape(title)}}</h1>
        <div class="sub">
          Window: last {{FormatWindow(window)}} · generated {{DateTime.Now:yyyy-MM-dd HH:mm}}<br>
          Loopback traffic is excluded from totals. Hostnames marked inferred elsewhere are a
          best guess, not an observation.
        </div>
        """;

    private const string Footer = """
        <footer>Generated locally by BiggerBrother. This file contains a record of your own
        machine's activity — treat it as you would your browser history.</footer>
        """;

    private static string FormatWindow(TimeSpan window) =>
        window.TotalDays >= 1 ? $"{window.TotalDays:0.#} days" : $"{window.TotalHours:0.#} hours";

    private static string Escape(string value) => value
        .Replace("&", "&amp;").Replace("<", "&lt;").Replace(">", "&gt;").Replace("\"", "&quot;");
}
