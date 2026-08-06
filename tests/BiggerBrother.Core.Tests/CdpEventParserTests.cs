using System.Text.Json;
using BiggerBrother.Core;
using BiggerBrother.Core.Enrichment;
using Xunit;

namespace BiggerBrother.Core.Tests;

public class CdpEventParserTests
{
    private static readonly PublicSuffixList Suffixes =
        PublicSuffixList.Parse(["com", "net", "uk", "co.uk"]);

    private static JsonElement Json(string json) => JsonDocument.Parse(json).RootElement.Clone();

    private const string ThirdPartyRequest = """
        {
          "requestId": "1000.5",
          "documentURL": "https://www.bbc.co.uk/news",
          "type": "Script",
          "request": {
            "url": "https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js",
            "method": "GET",
            "headers": { "Referer": "https://www.bbc.co.uk/news" }
          }
        }
        """;

    [Fact]
    public void Parses_url_method_and_domain()
    {
        var record = CdpEventParser.ParseRequestWillBeSent(Json(ThirdPartyRequest), Suffixes, 123, false);

        Assert.NotNull(record);
        Assert.Equal("GET", record.Method);
        Assert.Equal("pagead2.googlesyndication.com", record.Host);
        Assert.Equal("googlesyndication.com", record.RegistrableDomain);
        Assert.Equal("https://www.bbc.co.uk/news", record.Referer);
        Assert.Equal(123, record.TsUtc);
    }

    /// <summary>The distinction the whole view rests on: a request to a domain other
    /// than the page's own registrable domain is a third party.</summary>
    [Fact]
    public void Detects_third_party_requests()
    {
        var record = CdpEventParser.ParseRequestWillBeSent(Json(ThirdPartyRequest), Suffixes, 0, false);

        Assert.Equal("bbc.co.uk", record!.PageDomain);
        Assert.True(record.IsThirdParty);
    }

    [Fact]
    public void Subdomains_of_the_page_are_first_party()
    {
        const string json = """
            {
              "requestId": "1",
              "documentURL": "https://www.bbc.co.uk/news",
              "request": { "url": "https://static.bbc.co.uk/logo.png", "method": "GET" }
            }
            """;

        var record = CdpEventParser.ParseRequestWillBeSent(Json(json), Suffixes, 0, false);

        Assert.False(record!.IsThirdParty);
    }

    [Theory]
    [InlineData("data:image/png;base64,AAAA")]
    [InlineData("blob:https://example.com/abc")]
    [InlineData("chrome-extension://abcdef/background.js")]
    public void Non_network_schemes_are_skipped(string url)
    {
        var json = $$"""{ "requestId": "1", "request": { "url": "{{url}}", "method": "GET" } }""";

        Assert.Null(CdpEventParser.ParseRequestWillBeSent(Json(json), Suffixes, 0, false));
    }

    [Fact]
    public void Post_size_is_recorded_but_body_withheld_by_default()
    {
        const string json = """
            {
              "requestId": "1",
              "documentURL": "https://example.com/",
              "request": { "url": "https://example.com/login", "method": "POST", "postData": "user=me&pass=secret" }
            }
            """;

        var record = CdpEventParser.ParseRequestWillBeSent(Json(json), Suffixes, 0, capturePostData: false);

        Assert.Equal(19, record!.PostDataSize);
        Assert.Null(record.PostData);
    }

    [Fact]
    public void Post_body_captured_only_when_explicitly_enabled()
    {
        const string json = """
            {
              "requestId": "1",
              "documentURL": "https://example.com/",
              "request": { "url": "https://example.com/login", "method": "POST", "postData": "a=1" }
            }
            """;

        var record = CdpEventParser.ParseRequestWillBeSent(Json(json), Suffixes, 0, capturePostData: true);

        Assert.Equal("a=1", record!.PostData);
    }

    [Fact]
    public void Reads_sent_cookie_names()
    {
        const string json = """
            {
              "requestId": "1",
              "associatedCookies": [
                { "cookie": { "name": "_ga",  "value": "GA1.2.999" }, "blockedReasons": [] },
                { "cookie": { "name": "sid",  "value": "abc" } }
              ]
            }
            """;

        var names = CdpEventParser.ParseSentCookieNames(Json(json));

        Assert.Equal(["_ga", "sid"], names);
    }

    /// <summary>Cookies the browser blocked were not actually sent, so counting them
    /// would overstate what the site received.</summary>
    [Fact]
    public void Blocked_cookies_are_not_counted_as_sent()
    {
        const string json = """
            {
              "requestId": "1",
              "associatedCookies": [
                { "cookie": { "name": "tracker" }, "blockedReasons": ["ThirdPartyPhaseout"] },
                { "cookie": { "name": "kept" },    "blockedReasons": [] }
              ]
            }
            """;

        Assert.Equal(["kept"], CdpEventParser.ParseSentCookieNames(Json(json)));
    }

    [Fact]
    public void Reads_set_cookie_names_including_multiple_headers()
    {
        const string json = """
            { "headers": { "set-cookie": "a=1; Path=/\nb=2; HttpOnly", "content-type": "text/html" } }
            """;

        Assert.Equal(["a", "b"], CdpEventParser.ParseSetCookieNames(Json(json)));
    }

    [Fact]
    public void Missing_fields_do_not_throw()
    {
        Assert.Null(CdpEventParser.ParseRequestWillBeSent(Json("{}"), Suffixes, 0, false));
        Assert.Empty(CdpEventParser.ParseSentCookieNames(Json("{}")));
        Assert.Empty(CdpEventParser.ParseSetCookieNames(Json("{}")));
    }
}
