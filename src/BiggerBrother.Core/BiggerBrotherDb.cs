using Microsoft.Data.Sqlite;

namespace BiggerBrother.Core;

/// <summary>Opens the database and applies the schema. Schema lives here so the
/// collector and (later) the API agree on it without duplicating DDL.</summary>
public static class BiggerBrotherDb
{
    /// <summary>%ProgramData%\BiggerBrother\biggerbrother.db — the default location. This file is a
    /// complete record of the owner's browsing; the installer is responsible for the
    /// restrictive ACL (§10).</summary>
    public static string DefaultPath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "BiggerBrother",
        "biggerbrother.db");

    public static SqliteConnection Open(string path)
    {
        if (Path.GetDirectoryName(path) is { Length: > 0 } dir)
            Directory.CreateDirectory(dir);

        var connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = path,
            Mode = SqliteOpenMode.ReadWriteCreate,
        }.ToString());

        connection.Open();

        Execute(connection,
            """
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;
            """);

        Execute(connection, Schema);

        // Added after the first databases were created; CREATE TABLE IF NOT EXISTS
        // will not add it to an existing file.
        EnsureColumn(connection, "connections", "registrable_domain", "TEXT");

        // Loopback flows used to be discarded outright, which hid local licence
        // managers and proxy daemons. They are recorded and flagged now.
        EnsureColumn(connection, "connections", "is_loopback", "INTEGER DEFAULT 0");

        Execute(connection,
            "CREATE INDEX IF NOT EXISTS ix_connections_registrable ON connections(registrable_domain);");

        return connection;
    }

    private static void EnsureColumn(SqliteConnection connection, string table, string column, string type)
    {
        using var check = connection.CreateCommand();
        check.CommandText = $"SELECT COUNT(*) FROM pragma_table_info('{table}') WHERE name = $name;";
        check.Parameters.AddWithValue("$name", column);

        if (Convert.ToInt64(check.ExecuteScalar()) > 0)
            return;

        Execute(connection, $"ALTER TABLE {table} ADD COLUMN {column} {type};");
    }

    private const string Schema =
        """
        CREATE TABLE IF NOT EXISTS processes (
          id INTEGER PRIMARY KEY, pid INTEGER, start_time_utc INTEGER,
          exe_path TEXT, product_name TEXT, signer TEXT, signature_status TEXT,
          service_name TEXT, icon_hash TEXT,
          UNIQUE(pid, start_time_utc)
        );

        CREATE TABLE IF NOT EXISTS dns_events (
          id INTEGER PRIMARY KEY, ts_utc INTEGER NOT NULL, process_id INTEGER,
          query_name TEXT NOT NULL, registrable_domain TEXT,
          query_type INTEGER, status INTEGER, from_cache INTEGER,
          results_raw TEXT, blocked INTEGER DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS dns_answers (
          dns_event_id INTEGER, ip TEXT, record_type TEXT
        );

        CREATE TABLE IF NOT EXISTS connections (
          id INTEGER PRIMARY KEY, ts_utc INTEGER NOT NULL, process_id INTEGER,
          protocol TEXT, remote_ip TEXT, remote_port INTEGER, local_port INTEGER,
          bytes_sent INTEGER DEFAULT 0, bytes_recv INTEGER DEFAULT 0,
          asn INTEGER, asn_org TEXT, country TEXT,
          hostname TEXT, hostname_source TEXT, registrable_domain TEXT,
          is_loopback INTEGER DEFAULT 0,
          blocked INTEGER DEFAULT 0
        );

        -- Populated only by `--inspect`, which reads requests from inside the
        -- browser via the DevTools protocol. Cookie *values* are deliberately never
        -- stored: the names answer "who was told about me", the values are opaque
        -- session tokens whose theft would be the only consequence of keeping them.
        CREATE TABLE IF NOT EXISTS http_requests (
          id INTEGER PRIMARY KEY, ts_utc INTEGER NOT NULL, request_id TEXT,
          method TEXT, url TEXT, host TEXT, registrable_domain TEXT,
          page_domain TEXT, is_third_party INTEGER DEFAULT 0,
          resource_type TEXT, referer TEXT,
          cookies_sent TEXT, cookie_count INTEGER DEFAULT 0,
          post_data_size INTEGER DEFAULT 0, post_data TEXT,
          status INTEGER, mime_type TEXT, response_size INTEGER,
          set_cookie_names TEXT
        );

        CREATE INDEX IF NOT EXISTS ix_http_ts ON http_requests(ts_utc);
        CREATE INDEX IF NOT EXISTS ix_http_domain ON http_requests(registrable_domain);

        CREATE TABLE IF NOT EXISTS domain_intel (
          domain TEXT PRIMARY KEY, owner_entity TEXT, category TEXT,
          is_tracker INTEGER, source TEXT
        );

        -- Queries seen by the local resolver. Deliberately separate from dns_events:
        -- it is an independent view of DNS activity to cross-check ETW against (§6.1).
        CREATE TABLE IF NOT EXISTS sinkhole_queries (
          id INTEGER PRIMARY KEY, ts_utc INTEGER NOT NULL,
          query_name TEXT NOT NULL, registrable_domain TEXT,
          qtype INTEGER, blocked INTEGER DEFAULT 0, rule TEXT
        );

        CREATE INDEX IF NOT EXISTS ix_sinkhole_ts ON sinkhole_queries(ts_utc);

        -- Every rule is an explicit human decision; nothing is ever added here
        -- automatically (§10).
        CREATE TABLE IF NOT EXISTS block_rules (
          domain TEXT PRIMARY KEY, action TEXT NOT NULL,
          source TEXT, created_ts_utc INTEGER
        );

        -- Per-application internet blocks set from the dashboard. Storing the intent
        -- separately from the live WFP filter means a rule survives a restart while
        -- the filter itself never does (§6.2).
        CREATE TABLE IF NOT EXISTS app_rules (
          exe_path TEXT PRIMARY KEY COLLATE NOCASE,
          blocked INTEGER NOT NULL DEFAULT 0,
          created_ts_utc INTEGER
        );

        CREATE TABLE IF NOT EXISTS first_seen (
          kind TEXT, value TEXT, first_ts_utc INTEGER, PRIMARY KEY(kind, value)
        );

        CREATE TABLE IF NOT EXISTS hourly_rollup (
          hour_utc INTEGER, process_id INTEGER, registrable_domain TEXT,
          owner_entity TEXT, request_count INTEGER,
          bytes_sent INTEGER, bytes_recv INTEGER,
          PRIMARY KEY(hour_utc, process_id, registrable_domain)
        );

        CREATE INDEX IF NOT EXISTS ix_dns_events_ts ON dns_events(ts_utc);
        CREATE INDEX IF NOT EXISTS ix_dns_events_domain ON dns_events(registrable_domain);
        CREATE INDEX IF NOT EXISTS ix_connections_ts ON connections(ts_utc);
        CREATE INDEX IF NOT EXISTS ix_connections_remote_ip ON connections(remote_ip);
        """;

    private static void Execute(SqliteConnection connection, string sql)
    {
        using var cmd = connection.CreateCommand();
        cmd.CommandText = sql;
        cmd.ExecuteNonQuery();
    }
}
