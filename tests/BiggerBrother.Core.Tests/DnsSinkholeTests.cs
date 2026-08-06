using BiggerBrother.Core.Dns;
using Xunit;

namespace BiggerBrother.Core.Tests;

public class DnsWireTests
{
    /// <summary>A standard A query for www.example.com, built by hand.</summary>
    private static byte[] Query(string name, ushort type = 1, ushort id = 0x1234)
    {
        List<byte> message =
        [
            (byte)(id >> 8), (byte)(id & 0xFF),
            0x01, 0x00,             // RD=1
            0x00, 0x01,             // QDCOUNT=1
            0x00, 0x00,             // ANCOUNT
            0x00, 0x00,             // NSCOUNT
            0x00, 0x00,             // ARCOUNT
        ];

        foreach (var label in name.Split('.'))
        {
            message.Add((byte)label.Length);
            message.AddRange(System.Text.Encoding.ASCII.GetBytes(label));
        }

        message.Add(0);
        message.AddRange([(byte)(type >> 8), (byte)(type & 0xFF), 0x00, 0x01]);
        return [.. message];
    }

    [Fact]
    public void Reads_question_name_and_type()
    {
        var question = DnsWire.ReadQuestion(Query("www.example.com"));

        Assert.NotNull(question);
        Assert.Equal("www.example.com", question.Value.Name);
        Assert.Equal(1, question.Value.Type);
    }

    [Fact]
    public void Question_name_is_lowercased()
    {
        Assert.Equal("www.example.com", DnsWire.ReadQuestion(Query("WWW.EXAMPLE.COM"))!.Value.Name);
    }

    [Fact]
    public void Reads_aaaa_query_type()
    {
        Assert.Equal(28, DnsWire.ReadQuestion(Query("example.com", type: 28))!.Value.Type);
    }

    [Theory]
    [InlineData(0)]   // empty
    [InlineData(5)]   // shorter than a header
    [InlineData(12)]  // header only, no question
    public void Truncated_messages_return_null(int length)
    {
        Assert.Null(DnsWire.ReadQuestion(new byte[length]));
    }

    [Fact]
    public void Compression_pointer_in_question_is_refused()
    {
        var message = Query("example.com");
        message[12] = 0xC0; // label length byte replaced with a pointer
        message[13] = 0x0C;

        Assert.Null(DnsWire.ReadQuestion(message));
    }

    [Fact]
    public void Label_length_running_past_the_buffer_returns_null()
    {
        var message = Query("example.com");
        message[12] = 200; // claims a 200-byte label

        Assert.Null(DnsWire.ReadQuestion(message));
    }

    [Fact]
    public void Nxdomain_response_preserves_id_and_question()
    {
        var query = Query("tracker.example", id: 0xBEEF);

        var response = DnsWire.BuildNxDomain(query);

        // The client matches replies by transaction id; a wrong id is silently ignored.
        Assert.Equal(0xBEEF, DnsWire.ReadId(response));
        Assert.Equal("tracker.example", DnsWire.ReadQuestion(response)!.Value.Name);
    }

    [Fact]
    public void Nxdomain_response_sets_the_right_flags()
    {
        var response = DnsWire.BuildNxDomain(Query("tracker.example"));

        Assert.Equal(0x80, response[2] & 0x80);   // QR = response
        Assert.Equal(0x01, response[2] & 0x01);   // RD preserved from the query
        Assert.Equal(3, response[3] & 0x0F);      // RCODE = NXDOMAIN
        Assert.Equal(0, (response[6] << 8) | response[7]); // no answers
    }

    [Fact]
    public void Servfail_uses_rcode_two()
    {
        var response = DnsWire.BuildServFail(Query("example.com"));

        Assert.Equal(2, response[3] & 0x0F);
    }
}

public class BlocklistTests
{
    [Fact]
    public void Exact_domain_is_blocked()
    {
        var list = new Blocklist(["doubleclick.net"]);

        var decision = list.Check("doubleclick.net");

        Assert.True(decision.Blocked);
        Assert.Equal("exact", decision.Source);
    }

    /// <summary>Blocking a domain must stop its subdomains, or every tracker escapes
    /// by moving to a new hostname.</summary>
    [Theory]
    [InlineData("stats.g.doubleclick.net")]
    [InlineData("ad.doubleclick.net")]
    public void Subdomains_are_blocked_by_a_parent_rule(string host)
    {
        var decision = new Blocklist(["doubleclick.net"]).Check(host);

        Assert.True(decision.Blocked);
        Assert.Equal("doubleclick.net", decision.MatchedRule);
        Assert.Equal("parent-domain", decision.Source);
    }

    [Fact]
    public void Unrelated_domains_are_not_blocked()
    {
        Assert.False(new Blocklist(["doubleclick.net"]).Check("example.com").Blocked);
    }

    /// <summary>A domain that merely ends with the rule text is a different domain.</summary>
    [Fact]
    public void Suffix_lookalikes_are_not_blocked()
    {
        Assert.False(new Blocklist(["click.net"]).Check("doubleclick.net").Blocked);
    }

    [Fact]
    public void Allow_rule_overrides_a_block()
    {
        var list = new Blocklist(["doubleclick.net"], ["stats.g.doubleclick.net"]);

        Assert.False(list.Check("stats.g.doubleclick.net").Blocked);
        Assert.True(list.Check("ad.doubleclick.net").Blocked);
    }

    [Fact]
    public void Allow_removes_an_existing_block()
    {
        var list = new Blocklist(["permutive.com"]);
        list.Allow("permutive.com");

        Assert.False(list.Check("permutive.com").Blocked);
    }

    [Fact]
    public void Unblock_removes_the_rule()
    {
        var list = new Blocklist(["permutive.com"]);
        list.Unblock("permutive.com");

        Assert.False(list.Check("permutive.com").Blocked);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void Empty_query_is_not_blocked(string? name)
    {
        Assert.False(new Blocklist(["x.com"]).Check(name).Blocked);
    }

    [Fact]
    public void Trailing_dot_and_case_do_not_evade_a_rule()
    {
        var list = new Blocklist(["doubleclick.net"]);

        Assert.True(list.Check("Stats.DoubleClick.NET.").Blocked);
    }

    [Fact]
    public void Parses_hosts_file_format()
    {
        string[] lines =
        [
            "# Title: test list",
            "127.0.0.1 localhost",
            "0.0.0.0 doubleclick.net",
            "0.0.0.0 permutive.com # inline comment",
            "",
            "the-ozone-project.com",
            "0.0.0.0 broadcasthost",
            "not-a-domain",
        ];

        var domains = Blocklist.ParseList(lines).ToList();

        Assert.Equal(["doubleclick.net", "permutive.com", "the-ozone-project.com"], domains);
    }

    [Fact]
    public void Parsed_list_blocks_as_expected()
    {
        var list = new Blocklist(Blocklist.ParseList(["0.0.0.0 permutive.com"]));

        Assert.True(list.Check("api.permutive.com").Blocked);
    }
}
