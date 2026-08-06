using System.Diagnostics;
using System.Net.Http;

namespace BiggerBrother.App;

/// <summary>
/// Runs the capture engine as a child process.
///
/// Kept separate rather than hosted in-process so a fault in capture cannot take
/// the window down, and — more importantly — so closing the app reliably ends
/// capture. Killing this child tears down its dynamic WFP session, which is what
/// restores network access for anything that was blocked.
/// </summary>
internal sealed class CollectorProcess : IDisposable
{
    private readonly string _exePath;
    private readonly string _dataDir;
    private readonly int _port;
    private Process? _process;

    public CollectorProcess(int port)
    {
        _port = port;
        // The engine lives in its own directory. Sharing one with the app would mean
        // sharing framework assemblies, and two self-contained builds overwriting
        // each other's copies breaks whichever loads second.
        _exePath = new[]
        {
            Path.Combine(AppContext.BaseDirectory, "engine", "BiggerBrother.Collector.exe"),
            Path.Combine(AppContext.BaseDirectory, "BiggerBrother.Collector.exe"),
        }.FirstOrDefault(File.Exists) ?? Path.Combine(AppContext.BaseDirectory, "engine", "BiggerBrother.Collector.exe");
        _dataDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "BiggerBrother", "data");
    }

    public string DashboardUrl => $"http://127.0.0.1:{_port}/";
    public string DataDirectory => _dataDir;
    public bool CollectorPresent => File.Exists(_exePath);
    public bool Running => _process is { HasExited: false };

    public string? LastError { get; private set; }

    public bool Start()
    {
        if (Running)
            return true;

        if (!CollectorPresent)
        {
            LastError = $"Capture engine not found at {_exePath}.";
            return false;
        }

        try
        {
            _process = Process.Start(new ProcessStartInfo(_exePath)
            {
                Arguments = $"--quiet --port {_port} --data \"{_dataDir}\"",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            });

            // Drain the pipes so the child cannot block on a full buffer, and keep
            // the last few stderr lines: when capture refuses to start, the child
            // has already explained why and that beats a generic timeout.
            if (_process is not null)
            {
                _process.OutputDataReceived += (_, _) => { };
                _process.ErrorDataReceived += (_, e) =>
                {
                    if (!string.IsNullOrWhiteSpace(e.Data))
                        RecordStderr(e.Data);
                };
                _process.BeginOutputReadLine();
                _process.BeginErrorReadLine();
            }

            lock (_stderrGate)
                _stderr.Clear();

            LastError = null;
            return _process is not null;
        }
        catch (Exception e)
        {
            LastError = e.Message;
            return false;
        }
    }

    public void Stop()
    {
        if (_process is null)
            return;

        try
        {
            if (!_process.HasExited)
            {
                _process.Kill(entireProcessTree: true);
                _process.WaitForExit(5000);
            }
        }
        catch (Exception e) when (e is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            // Already gone.
        }
        finally
        {
            _process.Dispose();
            _process = null;
        }
    }

    private readonly List<string> _stderr = [];
    private readonly object _stderrGate = new();

    private void RecordStderr(string line)
    {
        lock (_stderrGate)
        {
            _stderr.Add(line.Trim());
            if (_stderr.Count > 8)
                _stderr.RemoveAt(0);
        }
    }

    /// <summary>What the collector said before giving up, or null if it said nothing.</summary>
    public string? ExitMessage
    {
        get
        {
            lock (_stderrGate)
                return _stderr.Count == 0 ? null : string.Join("\n", _stderr);
        }
    }

    /// <summary>
    /// Wait until the dashboard answers. Returns as soon as the child exits rather
    /// than burning the whole timeout — a collector that refuses to start does so
    /// immediately, and it has already printed the reason.
    /// </summary>
    public async Task<bool> WaitForDashboardAsync(TimeSpan timeout)
    {
        using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(2) };
        var deadline = DateTime.UtcNow + timeout;

        while (DateTime.UtcNow < deadline)
        {
            if (_process is { HasExited: true })
            {
                LastError = ExitMessage ?? $"Capture exited immediately (code {_process.ExitCode}).";
                return false;
            }

            try
            {
                using var response = await client.GetAsync(DashboardUrl + "api/summary");
                if (response.IsSuccessStatusCode)
                    return true;
            }
            catch (Exception e) when (e is HttpRequestException or TaskCanceledException)
            {
                await Task.Delay(400);
            }
        }

        LastError = ExitMessage ?? "Capture did not start in time.";
        return false;
    }

    public void Dispose() => Stop();
}
