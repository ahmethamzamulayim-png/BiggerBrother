using System.Diagnostics;
using System.Security.Principal;

namespace BiggerBrother.App;

/// <summary>
/// The tray icon and its menu. The application lives here rather than in a window,
/// so closing the window leaves capture running — which is what a monitor should do.
/// </summary>
internal sealed class TrayApplicationContext : ApplicationContext
{
    private readonly NotifyIcon _tray;
    private readonly CollectorProcess _collector;
    private readonly System.Windows.Forms.Timer _poll;
    private DashboardWindow? _window;

    public TrayApplicationContext(int port)
    {
        _collector = new CollectorProcess(port);

        _tray = new NotifyIcon
        {
            Icon = EyeIcon.Create(EyeIcon.Mood.Idle),
            Text = "BiggerBrother — starting…",
            Visible = true,
            ContextMenuStrip = BuildMenu(),
        };

        _tray.DoubleClick += (_, _) => ShowWindow();

        if (!IsElevated())
        {
            _tray.ShowBalloonTip(
                8000,
                "Running without Administrator",
                "Capture needs Administrator for the ETW session. Right-click the tray icon and choose "
                + "\"Restart as Administrator\".",
                ToolTipIcon.Warning);
        }

        _poll = new System.Windows.Forms.Timer { Interval = 3000 };
        _poll.Tick += (_, _) => UpdateStatus();
        _poll.Start();

        ShowWindow();
    }

    private ContextMenuStrip BuildMenu()
    {
        var menu = new ContextMenuStrip();

        menu.Items.Add("Open BiggerBrother", null, (_, _) => ShowWindow());
        menu.Items.Add("Open dashboard in browser", null, (_, _) => DashboardWindow.OpenUrl(_collector.DashboardUrl));
        menu.Items.Add(new ToolStripSeparator());

        var capture = new ToolStripMenuItem("Pause capture");
        capture.Click += (_, _) =>
        {
            if (_collector.Running)
            {
                _collector.Stop();
                capture.Text = "Resume capture";
            }
            else
            {
                _collector.Start();
                capture.Text = "Pause capture";
            }

            UpdateStatus();
        };
        menu.Items.Add(capture);

        if (!IsElevated())
            menu.Items.Add("Restart as Administrator", null, (_, _) => RestartElevated());

        menu.Items.Add("Open data folder", null, (_, _) =>
            DashboardWindow.OpenUrl(Path.GetDirectoryName(_collector.DataDirectory) ?? _collector.DataDirectory));

        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Exit (stops capture and unblocks everything)", null, (_, _) => ExitApp());

        return menu;
    }

    private void ShowWindow()
    {
        if (!DashboardWindow.EnsureWebView2Runtime())
        {
            // Without the runtime there is no window, but capture and the browser
            // dashboard still work, so the app keeps running in the tray.
            _collector.Start();
            return;
        }

        if (_window is null || _window.IsDisposed)
            _window = new DashboardWindow(_collector);

        _window.Show();
        _window.WindowState = FormWindowState.Normal;
        _window.Activate();
    }

    private void UpdateStatus()
    {
        var running = _collector.Running;
        _tray.Icon = EyeIcon.Create(running ? EyeIcon.Mood.Capturing : EyeIcon.Mood.Idle);
        _tray.Text = running
            ? "BiggerBrother — capturing"
            : "BiggerBrother — capture stopped";
    }

    private void RestartElevated()
    {
        var exe = Environment.ProcessPath;
        if (exe is null)
            return;

        try
        {
            Process.Start(new ProcessStartInfo(exe) { UseShellExecute = true, Verb = "runas" });
            ExitApp();
        }
        catch (System.ComponentModel.Win32Exception)
        {
            // User declined the UAC prompt; carry on unelevated.
        }
    }

    private void ExitApp()
    {
        _poll.Stop();
        _tray.Visible = false;

        // Stopping the collector tears down its dynamic WFP session, which restores
        // network access to anything that was blocked.
        _collector.Stop();
        _collector.Dispose();
        _tray.Dispose();

        ExitThread();
    }

    private static bool IsElevated()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }
}
