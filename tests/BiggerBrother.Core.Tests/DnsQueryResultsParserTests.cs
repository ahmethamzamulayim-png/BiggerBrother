using BiggerBrother.Core;
using Xunit;

namespace BiggerBrother.Core.Tests;

public class DnsQueryResultsParserTests
{
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void Parse_EmptyOrNull_ReturnsEmpty(string? input)
    {
        Assert.Empty(DnsQueryResultsParser.Parse(input));
    }

    [Fact]
    public void Parse_SingleBareIPv4_ReturnsOneAAnswer()
    {
        var answers = DnsQueryResultsParser.Parse("172.217.14.196;");

        var answer = Assert.Single(answers);
        Assert.Equal("A", answer.Type);
        Assert.Equal("172.217.14.196", answer.Value);
    }

    [Fact]
    public void Parse_MultipleBareIPv4_ReturnsAllInOrder()
    {
        var answers = DnsQueryResultsParser.Parse("1.1.1.1;1.0.0.1;");

        Assert.Equal(2, answers.Count);
        Assert.Equal("1.1.1.1", answers[0].Value);
        Assert.Equal("1.0.0.1", answers[1].Value);
    }

    [Fact]
    public void Parse_BareIPv6_ReturnsAaaaAnswer()
    {
        var answers = DnsQueryResultsParser.Parse("2606:4700:4700::1111;");

        var answer = Assert.Single(answers);
        Assert.Equal("AAAA", answer.Type);
    }

    [Fact]
    public void Parse_TypedCnameChain_ReturnsCnameThenA()
    {
        const string raw = "type: 5 CNAME record;value: e13678.dspb.akamaiedge.net;type: 1 A record;value: 23.216.147.64;";

        var answers = DnsQueryResultsParser.Parse(raw);

        Assert.Equal(2, answers.Count);
        Assert.Equal("5 CNAME record", answers[0].Type);
        Assert.Equal("e13678.dspb.akamaiedge.net", answers[0].Value);
        Assert.Equal("1 A record", answers[1].Type);
        Assert.Equal("23.216.147.64", answers[1].Value);
    }

    [Fact]
    public void Parse_NoTrailingSemicolon_StillParsesLastToken()
    {
        var answers = DnsQueryResultsParser.Parse("10.0.0.5");

        var answer = Assert.Single(answers);
        Assert.Equal("10.0.0.5", answer.Value);
    }

    [Fact]
    public void ExtractIpAddresses_SkipsCnameTargets()
    {
        const string raw = "type: 5 CNAME record;value: sub.example.net;type: 1 A record;value: 23.216.147.64;";

        var ips = DnsQueryResultsParser.ExtractIpAddresses(raw);

        var ip = Assert.Single(ips);
        Assert.Equal("23.216.147.64", ip);
    }

    [Fact]
    public void ExtractIpAddresses_BareList_ReturnsAll()
    {
        var ips = DnsQueryResultsParser.ExtractIpAddresses("1.1.1.1;1.0.0.1;");

        Assert.Equal(["1.1.1.1", "1.0.0.1"], ips);
    }

    // Captured from a real run: Windows reports some A records as IPv4-mapped
    // IPv6 literals, so the same host would otherwise key twice.
    [Fact]
    public void Parse_Ipv4MappedIpv6_NormalizedToDottedQuadTypedA()
    {
        var answers = DnsQueryResultsParser.Parse("::ffff:20.50.88.245;");

        var answer = Assert.Single(answers);
        Assert.Equal("A", answer.Type);
        Assert.Equal("20.50.88.245", answer.Value);
    }

    [Fact]
    public void Parse_MixedMappedList_AllNormalized()
    {
        var ips = DnsQueryResultsParser.ExtractIpAddresses("::ffff:23.48.23.39;::ffff:2.21.20.136;::ffff:2.21.20.144;");

        Assert.Equal(["23.48.23.39", "2.21.20.136", "2.21.20.144"], ips);
    }

    [Fact]
    public void Parse_GenuineIpv6_NotAlteredAndStillAaaa()
    {
        var answers = DnsQueryResultsParser.Parse("2606:4700:4700::1111;");

        var answer = Assert.Single(answers);
        Assert.Equal("AAAA", answer.Type);
        Assert.Equal("2606:4700:4700::1111", answer.Value);
    }

    [Fact]
    public void Parse_MappedValueInTypedForm_NormalizedButKeepsDeclaredType()
    {
        var answers = DnsQueryResultsParser.Parse("type: 1 A record;value: ::ffff:160.79.104.10;");

        var answer = Assert.Single(answers);
        Assert.Equal("1 A record", answer.Type);
        Assert.Equal("160.79.104.10", answer.Value);
    }
}
