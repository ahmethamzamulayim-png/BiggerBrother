using System.Net;
using BiggerBrother.Core.Enrichment;
using Xunit;

namespace BiggerBrother.Core.Tests;

public class PublicSuffixListTests
{
    // A realistic slice: simple TLDs, multi-label suffixes, a wildcard and an exception.
    private static readonly PublicSuffixList List = PublicSuffixList.Parse(
    [
        "// ===BEGIN ICANN DOMAINS===",
        "com",
        "net",
        "org",
        "uk",
        "co.uk",
        "ac.uk",
        "jp",
        "ne.jp",
        "*.ck",
        "!www.ck",
        "github.io",
    ]);

    [Theory]
    [InlineData("pagead2.googlesyndication.com", "googlesyndication.com")]
    [InlineData("api.anthropic.com", "anthropic.com")]
    [InlineData("a.b.c.d.example.com", "example.com")]
    [InlineData("example.com", "example.com")]
    public void Folds_simple_domains(string host, string expected)
    {
        Assert.Equal(expected, List.GetRegistrableDomain(host));
    }

    /// <summary>The case a naive "last two labels" implementation gets wrong.</summary>
    [Theory]
    [InlineData("www.bbc.co.uk", "bbc.co.uk")]
    [InlineData("bbc.co.uk", "bbc.co.uk")]
    [InlineData("foo.bar.ac.uk", "bar.ac.uk")]
    [InlineData("something.ne.jp", "something.ne.jp")]
    public void Respects_multi_label_suffixes(string host, string expected)
    {
        Assert.Equal(expected, List.GetRegistrableDomain(host));
    }

    [Fact]
    public void Wildcard_rule_consumes_an_extra_label()
    {
        // *.ck means foo.ck is itself a suffix, so the registrable domain needs one more label.
        Assert.Equal("bar.foo.ck", List.GetRegistrableDomain("bar.foo.ck"));
    }

    [Fact]
    public void Exception_rule_overrides_its_wildcard()
    {
        Assert.Equal("www.ck", List.GetRegistrableDomain("www.ck"));
    }

    [Fact]
    public void Private_suffixes_are_honoured()
    {
        Assert.Equal("myproject.github.io", List.GetRegistrableDomain("pages.myproject.github.io"));
    }

    [Theory]
    [InlineData("unknown-tld-xyz", "unknown-tld-xyz")]
    [InlineData("localhost", "localhost")]
    public void Single_label_hosts_pass_through(string host, string expected)
    {
        Assert.Equal(expected, List.GetRegistrableDomain(host));
    }

    [Fact]
    public void Unlisted_tld_falls_back_to_last_two_labels()
    {
        Assert.Equal("example.invalidtld", List.GetRegistrableDomain("a.b.example.invalidtld"));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void Empty_input_returns_null(string? host)
    {
        Assert.Null(List.GetRegistrableDomain(host));
    }

    [Fact]
    public void Trailing_dot_and_case_are_normalised()
    {
        Assert.Equal("example.com", List.GetRegistrableDomain("WWW.Example.COM."));
    }

    [Fact]
    public void Empty_list_still_degrades_to_last_two_labels()
    {
        Assert.Equal("example.com", PublicSuffixList.Empty().GetRegistrableDomain("a.b.example.com"));
    }
}

public class AsnDatabaseTests
{
    private static readonly AsnDatabase Db = AsnDatabase.Parse(
    [
        "1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET",
        "8.8.8.0\t8.8.8.255\t15169\tUS\tGOOGLE",
        "16.0.0.0\t16.255.255.255\t0\tNone\tNot routed",
        "160.79.104.0\t160.79.104.255\t399358\tUS\tANTHROPIC",
        "2606:4700::\t2606:4700:ffff:ffff:ffff:ffff:ffff:ffff\t13335\tUS\tCLOUDFLARENET",
    ]);

    [Fact]
    public void Finds_the_containing_range()
    {
        var info = Db.Lookup("8.8.8.8");

        Assert.NotNull(info);
        Assert.Equal(15169, info.Value.Asn);
        Assert.Equal("GOOGLE", info.Value.Organization);
        Assert.Equal("US", info.Value.Country);
    }

    [Theory]
    [InlineData("1.0.0.0")]     // first address in range
    [InlineData("1.0.0.255")]   // last address in range
    public void Range_boundaries_are_inclusive(string ip)
    {
        Assert.Equal(13335, Db.Lookup(ip)!.Value.Asn);
    }

    [Theory]
    [InlineData("0.255.255.255")] // just below the lowest range
    [InlineData("1.0.1.0")]       // just above a range
    [InlineData("9.9.9.9")]       // between ranges
    public void Addresses_outside_every_range_return_null(string ip)
    {
        Assert.Null(Db.Lookup(ip));
    }

    [Fact]
    public void Unrouted_asn_zero_rows_are_skipped()
    {
        // Keeping ASN 0 would label unallocated space with a bogus owner.
        Assert.Null(Db.Lookup("16.1.2.3"));
    }

    [Fact]
    public void Ipv6_lookup_works()
    {
        var info = Db.Lookup("2606:4700:4700::1111");

        Assert.NotNull(info);
        Assert.Equal(13335, info.Value.Asn);
    }

    [Fact]
    public void Ipv4_mapped_ipv6_resolves_as_ipv4()
    {
        var info = Db.Lookup(IPAddress.Parse("::ffff:160.79.104.10"));

        Assert.NotNull(info);
        Assert.Equal("ANTHROPIC", info.Value.Organization);
    }

    [Fact]
    public void Malformed_lines_are_ignored_not_fatal()
    {
        var db = AsnDatabase.Parse(["garbage", "1.2.3.4", "", "1.0.0.0\t1.0.0.255\t1\tUS\tOK"]);

        Assert.Equal(1, db.Count);
    }

    [Fact]
    public void Empty_database_returns_null_rather_than_throwing()
    {
        Assert.Null(AsnDatabase.Empty().Lookup("8.8.8.8"));
    }

    [Fact]
    public void Unparseable_input_returns_null()
    {
        Assert.Null(Db.Lookup("not-an-ip"));
    }
}

public class DomainIntelTests
{
    /// <summary>
    /// The real file is keyed by owning company with domains in "properties" — the
    /// shape below is copied from the actual download. An earlier version of this
    /// test invented a domain-keyed layout, passed happily, and hid the fact that
    /// nothing ever matched.
    /// </summary>
    [Fact]
    public void Parses_tracker_radar_entity_map()
    {
        const string json = """
            {
              "Google LLC": {
                "aliases": ["Google LLC"],
                "properties": ["google.com", "doubleclick.net"],
                "displayName": "Google"
              },
              "Meta Platforms, Inc.": {
                "properties": ["facebook.com"],
                "displayName": "Meta"
              }
            }
            """;

        var map = DomainIntel.ParseEntityMap(json);

        Assert.Equal("Google", map["doubleclick.net"]);
        Assert.Equal("Google", map["google.com"]);
        Assert.Equal("Meta", map["facebook.com"]);
    }

    [Fact]
    public void Entity_map_falls_back_to_the_company_key_without_a_display_name()
    {
        const string json = """{ "Some Company Ltd": { "properties": ["example.com"] } }""";

        Assert.Equal("Some Company Ltd", DomainIntel.ParseEntityMap(json)["example.com"]);
    }

    [Fact]
    public void Legacy_domain_keyed_entity_map_still_parses()
    {
        const string json = """{ "doubleclick.net": { "entityName": "Google LLC" } }""";

        Assert.Equal("Google LLC", DomainIntel.ParseEntityMap(json)["doubleclick.net"]);
    }

    [Fact]
    public void Parses_disconnect_services()
    {
        const string json = """
            {
              "categories": {
                "Advertising": [ { "Google": { "http://google.com": ["doubleclick.net", "googlesyndication.com"] } } ],
                "Analytics":   [ { "Google": { "http://google.com": ["google-analytics.com"] } } ]
              }
            }
            """;

        var map = DomainIntel.ParseDisconnect(json);

        Assert.Equal(("Advertising", "Google"), map["doubleclick.net"]);
        Assert.Equal(("Analytics", "Google"), map["google-analytics.com"]);
    }

    [Fact]
    public void Lookup_combines_both_sources()
    {
        var intel = BuildIntel();

        var owner = intel.Lookup("doubleclick.net");

        Assert.Equal("Google LLC", owner.Entity);
        Assert.Equal("Advertising", owner.Category);
        Assert.True(owner.IsTracker);
    }

    [Fact]
    public void Non_tracker_with_known_owner_is_not_flagged()
    {
        var intel = BuildIntel();

        var owner = intel.Lookup("facebook.com");

        Assert.Equal("Meta Platforms, Inc.", owner.Entity);
        Assert.False(owner.IsTracker);
    }

    [Fact]
    public void Unknown_domain_returns_empty_not_a_guess()
    {
        var owner = BuildIntel().Lookup("some-random-domain.example");

        Assert.Null(owner.Entity);
        Assert.False(owner.IsTracker);
    }

    private static DomainIntel BuildIntel()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"biggerbrother-intel-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);

        var entityPath = Path.Combine(dir, "entity_map.json");
        var disconnectPath = Path.Combine(dir, "disconnect.json");

        File.WriteAllText(entityPath, """
            { "Google LLC": { "displayName": "Google LLC", "properties": ["doubleclick.net"] },
              "Meta Platforms, Inc.": { "displayName": "Meta Platforms, Inc.", "properties": ["facebook.com"] } }
            """);
        File.WriteAllText(disconnectPath, """
            { "categories": { "Advertising": [ { "Google": { "http://google.com": ["doubleclick.net"] } } ] } }
            """);

        try
        {
            return DomainIntel.Load(entityPath, disconnectPath);
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }
}

public class DnsResolutionCacheTests
{
    [Fact]
    public void Same_process_resolution_is_marked_direct()
    {
        var cache = new DnsResolutionCache();
        cache.Record("1.2.3.4", "example.com", 1000, pid: 42);

        var result = cache.Lookup("1.2.3.4", 2000, pid: 42);

        Assert.Equal(("example.com", "dns_direct"), result);
    }

    /// <summary>A different process borrowing the name is a guess, and must say so.</summary>
    [Fact]
    public void Other_process_resolution_is_marked_inferred()
    {
        var cache = new DnsResolutionCache();
        cache.Record("1.2.3.4", "example.com", 1000, pid: 42);

        var result = cache.Lookup("1.2.3.4", 2000, pid: 99);

        Assert.Equal(("example.com", "dns_inferred"), result);
    }

    [Fact]
    public void Resolutions_outside_the_window_are_not_used()
    {
        var cache = new DnsResolutionCache(TimeSpan.FromMinutes(10));
        cache.Record("1.2.3.4", "example.com", 0, pid: 42);

        Assert.Null(cache.Lookup("1.2.3.4", TimeSpan.FromMinutes(11).Ticks / TimeSpan.TicksPerMillisecond, 42));
    }

    [Fact]
    public void Unknown_ip_returns_null()
    {
        Assert.Null(new DnsResolutionCache().Lookup("9.9.9.9", 1000, 1));
    }

    [Fact]
    public void Prune_drops_stale_entries()
    {
        var cache = new DnsResolutionCache(TimeSpan.FromMinutes(10));
        cache.Record("1.2.3.4", "example.com", 0, pid: 1);
        cache.Record("5.6.7.8", "other.com", 60_000_000, pid: 1);

        cache.Prune(60_000_000);

        Assert.Equal(1, cache.Count);
    }
}
