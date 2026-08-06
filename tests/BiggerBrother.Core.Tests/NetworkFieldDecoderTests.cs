using System.Net;
using BiggerBrother.Core;
using Xunit;

namespace BiggerBrother.Core.Tests;

/// <summary>
/// Values here come from a real capture. Both encodings produce plausible-looking
/// nonsense when misread, which is why they are pinned.
/// </summary>
public class NetworkFieldDecoderTests
{
    // Bonjour was seen sending to port -5868. As unsigned that is 0xE914; the real
    // mDNS port is 5353 (0x14E9), which is the same value byte-reversed.
    [Fact]
    public void Port_is_byte_swapped_from_network_order()
    {
        Assert.Equal(5353, NetworkFieldDecoder.PortFromNetworkOrder(-5868));
    }

    [Theory]
    [InlineData(0xBB01, 443)]   // 443 stored big-endian
    [InlineData(0x5000, 80)]    // 80 stored big-endian
    [InlineData(0x3500, 53)]    // 53 stored big-endian
    public void Well_known_ports_round_trip(long raw, int expected)
    {
        Assert.Equal(expected, NetworkFieldDecoder.PortFromNetworkOrder(raw));
    }

    [Fact]
    public void Port_never_returns_negative()
    {
        foreach (var raw in new long[] { -1, -17663, -5868, -32768, 65535 })
            Assert.InRange(NetworkFieldDecoder.PortFromNetworkOrder(raw), 0, 65535);
    }

    // 16777343 == 0x0100007F, which is 127.0.0.1 — it appeared in the report as a
    // bare integer and slipped past the loopback filter.
    [Fact]
    public void Integer_address_decodes_to_ipv4()
    {
        Assert.Equal(IPAddress.Parse("127.0.0.1"), NetworkFieldDecoder.AddressFromPayload(16777343));
    }

    [Fact]
    public void Negative_integer_address_decodes_without_overflow()
    {
        var address = NetworkFieldDecoder.AddressFromPayload(-1392400192);

        Assert.NotNull(address);
        Assert.Equal(System.Net.Sockets.AddressFamily.InterNetwork, address.AddressFamily);
    }

    [Fact]
    public void Byte_blob_decodes_to_ipv6()
    {
        var bytes = IPAddress.Parse("2606:4700:4700::1111").GetAddressBytes();

        Assert.Equal(IPAddress.Parse("2606:4700:4700::1111"), NetworkFieldDecoder.AddressFromPayload(bytes));
    }

    [Fact]
    public void Existing_ipaddress_passes_through()
    {
        var address = IPAddress.Parse("1.1.1.1");

        Assert.Equal(address, NetworkFieldDecoder.AddressFromPayload(address));
    }

    [Fact]
    public void Null_payload_returns_null()
    {
        Assert.Null(NetworkFieldDecoder.AddressFromPayload(null));
    }

    [Fact]
    public void Loopback_counts_as_local()
    {
        Assert.True(NetworkFieldDecoder.IsLocal(IPAddress.Parse("127.0.0.1")));
        Assert.True(NetworkFieldDecoder.IsLocal(IPAddress.IPv6Loopback));
    }

    [Fact]
    public void A_public_address_is_not_local()
    {
        Assert.False(NetworkFieldDecoder.IsLocal(IPAddress.Parse("160.79.104.10")));
    }

    [Fact]
    public void Local_address_set_includes_a_real_interface_address()
    {
        // Sanity check that interface enumeration actually returned something;
        // if it silently failed, remote/local attribution degrades to guessing.
        Assert.NotEmpty(NetworkFieldDecoder.LocalAddresses);
    }
}
