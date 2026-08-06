using Microsoft.Data.Sqlite;
using BiggerBrother.Core;
using Xunit;

namespace BiggerBrother.Core.Tests;

public sealed class EventStoreTests : IDisposable
{
    private readonly string _dbPath = Path.Combine(Path.GetTempPath(), $"biggerbrother-test-{Guid.NewGuid():N}.db");

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        foreach (var suffix in new[] { "", "-wal", "-shm" })
        {
            try { File.Delete(_dbPath + suffix); } catch (IOException) { }
        }
    }

    private SqliteConnection OpenDb() => BiggerBrotherDb.Open(_dbPath);

    private static async Task DrainAsync(EventStore store) => await store.DisposeAsync();

    private static long ScalarLong(SqliteConnection db, string sql)
    {
        using var cmd = db.CreateCommand();
        cmd.CommandText = sql;
        return Convert.ToInt64(cmd.ExecuteScalar());
    }

    [Fact]
    public async Task Dns_event_and_answers_are_persisted()
    {
        using var db = OpenDb();
        var store = new EventStore(db);

        store.Post(new DnsEventRecord(
            TsUtc: 1_700_000_000_000,
            Process: new ProcessKey(1234, 5678),
            ExePath: null,
            QueryName: "api.anthropic.com",
            QueryType: 1,
            Status: 0,
            ResultsRaw: "::ffff:160.79.104.10;",
            Answers: DnsQueryResultsParser.Parse("::ffff:160.79.104.10;")));

        await DrainAsync(store);

        Assert.Equal(1, ScalarLong(db, "SELECT COUNT(*) FROM dns_events;"));
        Assert.Equal(1, ScalarLong(db, "SELECT COUNT(*) FROM dns_answers;"));
        Assert.Equal(1, ScalarLong(db,
            "SELECT COUNT(*) FROM dns_answers WHERE ip = '160.79.104.10' AND record_type = 'A';"));
    }

    /// <summary>Windows recycles PIDs. Two processes sharing a PID but with different
    /// start times must never collapse into one row, or traffic is misattributed.</summary>
    [Fact]
    public async Task Same_pid_with_different_start_times_yields_distinct_processes()
    {
        using var db = OpenDb();
        var store = new EventStore(db);

        store.Post(new DnsEventRecord(1, new ProcessKey(4242, 1000), null, "first.example", 1, 0, null, []));
        store.Post(new DnsEventRecord(2, new ProcessKey(4242, 2000), null, "second.example", 1, 0, null, []));

        await DrainAsync(store);

        Assert.Equal(2, ScalarLong(db, "SELECT COUNT(*) FROM processes WHERE pid = 4242;"));
        Assert.Equal(2, ScalarLong(db, "SELECT COUNT(DISTINCT process_id) FROM dns_events;"));
    }

    [Fact]
    public async Task Same_pid_and_start_time_reuses_one_process_row()
    {
        using var db = OpenDb();
        var store = new EventStore(db);

        store.Post(new DnsEventRecord(1, new ProcessKey(99, 500), null, "a.example", 1, 0, null, []));
        store.Post(new DnsEventRecord(2, new ProcessKey(99, 500), null, "b.example", 1, 0, null, []));

        await DrainAsync(store);

        Assert.Equal(1, ScalarLong(db, "SELECT COUNT(*) FROM processes;"));
        Assert.Equal(2, ScalarLong(db, "SELECT COUNT(*) FROM dns_events;"));
    }

    /// <summary>Send/recv events fire per transfer. They must aggregate into one flow
    /// row, not one row per packet, or the database grows without bound.</summary>
    [Fact]
    public async Task Network_events_aggregate_into_a_single_flow_row()
    {
        using var db = OpenDb();
        var store = new EventStore(db);
        var process = new ProcessKey(777, 1);

        for (var i = 0; i < 10; i++)
        {
            store.Post(new NetworkEventRecord(100 + i, process, null, "TCP", "160.79.104.10", 443, 50000, 100, 0));
            store.Post(new NetworkEventRecord(100 + i, process, null, "TCP", "160.79.104.10", 443, 50000, 0, 250));
        }

        await DrainAsync(store);

        Assert.Equal(1, ScalarLong(db, "SELECT COUNT(*) FROM connections;"));
        Assert.Equal(1000, ScalarLong(db, "SELECT bytes_sent FROM connections;"));
        Assert.Equal(2500, ScalarLong(db, "SELECT bytes_recv FROM connections;"));
    }

    [Fact]
    public async Task Distinct_remote_endpoints_get_distinct_flow_rows()
    {
        using var db = OpenDb();
        var store = new EventStore(db);
        var process = new ProcessKey(777, 1);

        store.Post(new NetworkEventRecord(1, process, null, "TCP", "1.1.1.1", 443, 5000, 10, 0));
        store.Post(new NetworkEventRecord(2, process, null, "TCP", "1.1.1.1", 80, 5001, 10, 0));
        store.Post(new NetworkEventRecord(3, process, null, "UDP", "1.1.1.1", 443, 5002, 10, 0));

        await DrainAsync(store);

        Assert.Equal(3, ScalarLong(db, "SELECT COUNT(*) FROM connections;"));
    }

    /// <summary>`await using` disposes again after an explicit drain; a second call
    /// must not throw on the already-disposed cancellation source.</summary>
    [Fact]
    public async Task Disposing_twice_is_safe()
    {
        using var db = OpenDb();
        var store = new EventStore(db);

        store.Post(new DnsEventRecord(1, new ProcessKey(5, 5), null, "x.example", 1, 0, null, []));

        await store.DisposeAsync();
        await store.DisposeAsync();

        Assert.Equal(1, ScalarLong(db, "SELECT COUNT(*) FROM dns_events;"));
    }

    [Fact]
    public async Task Batches_larger_than_the_commit_threshold_all_persist()
    {
        using var db = OpenDb();
        var store = new EventStore(db);

        for (var i = 0; i < 1200; i++)
            store.Post(new DnsEventRecord(i, new ProcessKey(1, 1), null, $"host{i}.example", 1, 0, null, []));

        await DrainAsync(store);

        Assert.Equal(1200, ScalarLong(db, "SELECT COUNT(*) FROM dns_events;"));
    }
}
