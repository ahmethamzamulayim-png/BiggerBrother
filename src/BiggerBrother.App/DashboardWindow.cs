using System.Diagnostics;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace BiggerBrother.App;

/// <summary>The application window. Hosts the dashboard so there is no browser to open.</summary>
internal sealed class DashboardWindow : Form
{
    private const string WebView2DownloadUrl = "https://developer.microsoft.com/microsoft-edge/webview2/";

    private readonly CollectorProcess _collector;
    private WebView2? _web;
    private Label? _status;

    public DashboardWindow(CollectorProcess collector)
    {
        _collector = collector;

        Text = "BiggerBrother";
        Width = 1280;
        Height = 820;
        MinimumSize = new Size(900, 600);
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = Color.FromArgb(0x0A, 0x0D, 0x13);
        Icon = EyeIcon.Create(EyeIcon.Mood.Capturing);
    }

    /// <summary>
    /// Checks for the WebView2 runtime before anything tries to use it. It is not
    /// guaranteed to be present on a clean Windows install — it often arrives with
    /// some other application — so its absence gets a plain explanation and a link,
    /// not a stack trace.
    /// </summary>
    public static bool EnsureWebView2Runtime(IWin32Window? owner = null)
    {
        try
        {
            var version = CoreWebView2Environment.GetAvailableBrowserVersionString();
            if (!string.IsNullOrEmpty(version))
                return true;
        }
        catch (WebView2RuntimeNotFoundException) { }
        catch (DllNotFoundException) { }

        var answer = MessageBox.Show(
            owner,
            """
            The Microsoft Edge WebView2 Runtime is not installed.

            BiggerBrother uses it to display its dashboard inside this window. It is a
            free Microsoft component and is separate from the Edge browser — a clean
            Windows install does not always have it.

            Open the download page now?

            (You can also skip this and use the dashboard in any browser at
            http://127.0.0.1:7654 while BiggerBrother is running.)
            """,
            "WebView2 Runtime required",
            MessageBoxButtons.YesNo,
            MessageBoxIcon.Warning);

        if (answer == DialogResult.Yes)
            OpenUrl(WebView2DownloadUrl);

        return false;
    }

    protected override async void OnLoad(EventArgs e)
    {
        base.OnLoad(e);

        _status = new Label
        {
            Dock = DockStyle.Fill,
            TextAlign = ContentAlignment.MiddleCenter,
            ForeColor = Color.FromArgb(0x7B, 0x87, 0x98),
            BackColor = Color.FromArgb(0x0A, 0x0D, 0x13),
            Font = new Font("Segoe UI", 10f),
            Text = "Starting capture…",
        };
        Controls.Add(_status);

        if (!_collector.Running && !_collector.Start())
        {
            _status.Text = $"Could not start capture.\n\n{_collector.LastError}";
            return;
        }

        if (!await _collector.WaitForDashboardAsync(TimeSpan.FromSeconds(30)))
        {
            // Show what the collector actually said rather than a generic timeout.
            _status.Text =
                "Capture could not start.\n\n" +
                (_collector.LastError ?? "No reason reported.") +
                "\n\nRight-click the tray icon to restart as Administrator.";
            return;
        }

        _web = new WebView2 { Dock = DockStyle.Fill };
        Controls.Add(_web);
        _web.BringToFront();

        try
        {
            // Keep the browser profile out of Program Files and away from the user's
            // own Edge profile.
            var profile = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "BiggerBrother", "webview");

            var environment = await CoreWebView2Environment.CreateAsync(null, profile);
            await _web.EnsureCoreWebView2Async(environment);

            _web.CoreWebView2.Settings.AreDefaultContextMenusEnabled = false;
            _web.CoreWebView2.Settings.IsStatusBarEnabled = false;
            _web.CoreWebView2.Settings.AreDevToolsEnabled = true;

            // The dashboard is local; anything else opens in the real browser rather
            // than turning this window into an unrestricted browser.
            _web.CoreWebView2.NewWindowRequested += (_, args) =>
            {
                args.Handled = true;
                OpenUrl(args.Uri);
            };

            _web.CoreWebView2.Navigate(_collector.DashboardUrl);
            _status.Visible = false;
        }
        catch (Exception ex)
        {
            _status.Text = $"WebView2 failed to start.\n\n{ex.Message}";
            _status.Visible = true;
            _web?.Dispose();
            _web = null;
        }
    }

    public void Reload() => _web?.CoreWebView2?.Reload();

    /// <summary>Closing the window hides it; the tray icon keeps capture running.</summary>
    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        if (e.CloseReason == CloseReason.UserClosing)
        {
            e.Cancel = true;
            Hide();
            return;
        }

        base.OnFormClosing(e);
    }

    public static void OpenUrl(string url)
    {
        try
        {
            Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
        }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            // No default handler; nothing useful to do.
        }
    }
}
