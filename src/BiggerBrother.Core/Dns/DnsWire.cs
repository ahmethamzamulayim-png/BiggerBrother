namespace BiggerBrother.Core.Dns;

/// <summary>
/// The minimum of DNS wire format needed to sinkhole: read the question, and
/// synthesise a refusal.
///
/// Allowed queries are relayed to the upstream resolver as opaque bytes, so
/// there is deliberately no full message parser or serialiser here — less code
/// to get wrong, and no risk of mangling a response we do not understand.
/// </summary>
public static class DnsWire
{
    public const int HeaderLength = 12;

    /// <summary>Question name and type, or null if the message is malformed.</summary>
    public static (string Name, ushort Type)? ReadQuestion(ReadOnlySpan<byte> message)
    {
        if (message.Length < HeaderLength)
            return null;

        var questionCount = (message[4] << 8) | message[5];
        if (questionCount < 1)
            return null;

        var labels = new List<string>();
        var offset = HeaderLength;

        while (true)
        {
            if (offset >= message.Length)
                return null;

            var length = message[offset];

            if (length == 0)
            {
                offset++;
                break;
            }

            // Compression pointers are not legal in a question; refuse rather than
            // chase an offset that could loop.
            if ((length & 0xC0) != 0)
                return null;

            offset++;
            if (offset + length > message.Length)
                return null;

            labels.Add(System.Text.Encoding.ASCII.GetString(message.Slice(offset, length)));
            offset += length;
        }

        if (offset + 4 > message.Length)
            return null;

        var type = (ushort)((message[offset] << 8) | message[offset + 1]);
        return (string.Join('.', labels).ToLowerInvariant(), type);
    }

    /// <summary>
    /// An NXDOMAIN answer to the given query. NXDOMAIN is used rather than
    /// 0.0.0.0 so clients fail fast and cleanly instead of trying to open a
    /// connection to a black hole and stalling.
    /// </summary>
    public static byte[] BuildNxDomain(ReadOnlySpan<byte> query)
    {
        var response = query.ToArray();
        if (response.Length < HeaderLength)
            return response;

        response[2] = (byte)((response[2] & 0x01) | 0x80); // QR=1, keep RD, opcode 0
        response[3] = 0x80 | 0x03;                          // RA=1, RCODE=3 (NXDOMAIN)

        // No answer, authority or additional records.
        response[6] = response[7] = 0;
        response[8] = response[9] = 0;
        response[10] = response[11] = 0;

        // Drop anything after the question so no stale records survive.
        var end = QuestionEnd(response);
        return end > 0 && end < response.Length ? response[..end] : response;
    }

    /// <summary>A SERVFAIL, for when the upstream resolver cannot be reached.</summary>
    public static byte[] BuildServFail(ReadOnlySpan<byte> query)
    {
        var response = BuildNxDomain(query);
        if (response.Length >= HeaderLength)
            response[3] = 0x80 | 0x02; // RCODE=2 (SERVFAIL)

        return response;
    }

    private static int QuestionEnd(ReadOnlySpan<byte> message)
    {
        var offset = HeaderLength;

        while (offset < message.Length)
        {
            var length = message[offset];
            if (length == 0)
                return offset + 1 + 4 <= message.Length ? offset + 5 : -1;

            if ((length & 0xC0) != 0)
                return -1;

            offset += length + 1;
        }

        return -1;
    }

    /// <summary>Transaction id, used to correlate logs.</summary>
    public static ushort ReadId(ReadOnlySpan<byte> message) =>
        message.Length >= 2 ? (ushort)((message[0] << 8) | message[1]) : (ushort)0;
}
