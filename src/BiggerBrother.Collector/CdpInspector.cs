using System.Diagnostics;
using System.Net.WebSockets;
using System.Text;
using System.Text.Json;
using BiggerBrother.Core;
using BiggerBrother.Core.Enrichment;

namespace BiggerBrother.Collector;

/// <summary>
/// Records what the browser actually sends, by attaching to the Chrome DevTools
/// Protocol — the same channel the F12 Network tab uses.
///
/// This reads requests inside the browser, before TLS, so it needs no proxy, no
/// root certificate and no weakening of transport security. The cost is that the
/// browser must be started with a debugging port, which is a full remote-control
/// channel: it therefore runs only for an explicitly launched, separate profile
/// and only while inspection is active.
/// </summary>
internal sealed class CdpInspector(PublicSuffixList suffixes, HttpRequestStore store, bool capturePostData)
{
    private static readonly string[] BrowserCandidates =
    [
        @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        @"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        @"C:\Program Files\Google\Chrome\Application\chrome.exe",
        @"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    ];

    public static string? FindBrowser() => BrowserCandidates.FirstOrDefault(File.Exists);

    public static Process? Launch(string browserPath, int port, string profileDir, string? startUrl)
    {
        Directory.CreateDirectory(profileDir);

        // A separate --user-data-dir is mandatory: Chromium refuses remote debugging
        // on the default profile precisely to stop malware doing this silently.
        var arguments = new List<string>
        {
            $"--remote-debugging-port={port}",
            $"--user-data-dir=\"{profileDir}\"",
            "--no-first-run",
            "--no-default-browser-check",
        };

        if (!string.IsNullOrWhiteSpace(startUrl))
            arguments.Add($"\"{startUrl}\"");

        return Process.Start(new ProcessStartInfo(browserPath, string.Join(' ', arguments)) { UseShellExecute = false });
    }

    /// <summary>Resolve the browser-level WebSocket endpoint, retrying while the browser boots.</summary>
    public static async Task<string?> WaitForEndpointAsync(int port, TimeSpan timeout, CancellationToken ct)
    {
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(2) };
        var deadline = DateTime.UtcNow + timeout;

        while (DateTime.UtcNow < deadline && !ct.IsCancellationRequested)
        {
            try
            {
                using var doc = JsonDocument.Parse(await http.GetStringAsync($"http://127.0.0.1:{port}/json/version", ct));
                if (doc.RootElement.TryGetProperty("webSocketDebuggerUrl", out var url))
                    return url.GetString();
            }
            catch (Exception e) when (e is HttpRequestException or TaskCanceledException or JsonException)
            {
                await Task.Delay(300, ct);
            }
        }

        return null;
    }

    private int _nextId = 1;
    private readonly Dictionary<string, string> _pendingCookies = [];

    public async Task RunAsync(string endpoint, Action<string> log, CancellationToken ct)
    {
        using var socket = new ClientWebSocket();
        await socket.ConnectAsync(new Uri(endpoint), ct);

        // Flat auto-attach delivers every tab's events over this one connection,
        // including tabs opened later.
        await SendAsync(socket, "Target.setAutoAttach", new
        {
            autoAttach = true,
            waitForDebuggerOnStart = false,
            flatten = true,
        }, null, ct);

        log("Attached. Browse normally — every request is recorded. Ctrl+C to stop.");

        var buffer = new byte[64 * 1024];
        var message = new StringBuilder();

        while (socket.State == WebSocketState.Open && !ct.IsCancellationRequested)
        {
            WebSocketReceiveResult result;
            message.Clear();

            do
            {
                result = await socket.ReceiveAsync(buffer, ct);
                if (result.MessageType == WebSocketMessageType.Close)
                    return;

                message.Append(Encoding.UTF8.GetString(buffer, 0, result.Count));
            }
            while (!result.EndOfMessage);

            try
            {
                await HandleMessageAsync(socket, message.ToString(), ct);
            }
            catch (JsonException)
            {
                // A malformed frame must not end the session.
            }
        }
    }

    private async Task HandleMessageAsync(ClientWebSocket socket, string json, CancellationToken ct)
    {
        using var document = JsonDocument.Parse(json);
        var root = document.RootElement;

        if (!root.TryGetProperty("method", out var methodElement))
            return;

        var method = methodElement.GetString();
        var sessionId = root.TryGetProperty("sessionId", out var s) ? s.GetString() : null;
        var p = root.TryGetProperty("params", out var parameters) ? parameters : default;

        switch (method)
        {
            // Each new tab/frame needs Network enabled on its own session.
            case "Target.attachedToTarget":
                if (sessionId is not null || p.TryGetProperty("sessionId", out _))
                {
                    var newSession = p.TryGetProperty("sessionId", out var sid) ? sid.GetString() : sessionId;
                    await SendAsync(socket, "Network.enable", new { }, newSession, ct);
                }

                break;

            case "Network.requestWillBeSent":
                var record = CdpEventParser.ParseRequestWillBeSent(
                    p, suffixes, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), capturePostData);

                if (record is not null)
                {
                    store.Insert(record);

                    // ExtraInfo sometimes arrives before the request event.
                    if (_pendingCookies.Remove(record.RequestId, out var pending))
                        store.SetCookiesSent(record.RequestId, pending.Split(", "));
                }

                break;

            case "Network.requestWillBeSentExtraInfo":
                var names = CdpEventParser.ParseSentCookieNames(p);
                if (names.Count > 0 && p.TryGetProperty("requestId", out var reqId))
                {
                    var id = reqId.GetString()!;
                    store.SetCookiesSent(id, names);
                    _pendingCookies[id] = string.Join(", ", names);
                }

                break;

            case "Network.responseReceivedExtraInfo":
                var setCookies = CdpEventParser.ParseSetCookieNames(p);
                if (setCookies.Count > 0 && p.TryGetProperty("requestId", out var respId))
                    store.SetSetCookies(respId.GetString()!, setCookies);

                break;

            case "Network.responseReceived":
                if (p.TryGetProperty("response", out var response) && p.TryGetProperty("requestId", out var rid))
                {
                    store.SetResponse(
                        rid.GetString()!,
                        response.TryGetProperty("status", out var st) ? st.GetInt32() : 0,
                        response.TryGetProperty("mimeType", out var mime) ? mime.GetString() : null,
                        response.TryGetProperty("encodedDataLength", out var len) ? (long)len.GetDouble() : 0);
                }

                break;
        }
    }

    private async Task SendAsync(ClientWebSocket socket, string method, object parameters, string? sessionId, CancellationToken ct)
    {
        var payload = JsonSerializer.Serialize(sessionId is null
            ? new { id = _nextId++, method, @params = parameters }
            : (object)new { id = _nextId++, method, @params = parameters, sessionId });

        await socket.SendAsync(Encoding.UTF8.GetBytes(payload), WebSocketMessageType.Text, true, ct);
    }
}
