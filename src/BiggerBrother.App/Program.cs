using System.Diagnostics;

namespace BiggerBrother.App;

internal static class Program
{
    private const int DashboardPort = 7654;

    [STAThread]
    private static void Main(string[] args)
    {
        ApplicationConfiguration.Initialize();

        // One instance only: two collectors would fight over the ETW session name
        // and the dashboard port.
        using var single = new Mutex(true, @"Local\BiggerBrother.SingleInstance", out var isFirst);
        if (!isFirst)
        {
            MessageBox.Show(
                "BiggerBrother is already running — look for the eye in the notification area.",
                "BiggerBrother",
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
            return;
        }

        var port = args.Length > 1 && args[0] == "--port" && int.TryParse(args[1], out var p) ? p : DashboardPort;

        Application.Run(new TrayApplicationContext(port));
    }
}
