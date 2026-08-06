using System.Security.Principal;
using BiggerBrother.Core.Wfp;

// biggerbrother-unblock — the recovery tool.
//
// Removes every WFP filter BiggerBrother ever installed, and restores DNS if BiggerBrother
// changed it. Deliberately a separate executable with no database, no ETW and no
// network use, so it still runs when the main program will not. Run it if
// anything on this machine has stopped reaching the network.

Console.WriteLine("biggerbrother-unblock — removes all BiggerBrother network filters\n");

if (!IsElevated())
{
    Console.Error.WriteLine("This needs Administrator. Right-click and 'Run as administrator', then try again.");
    return 1;
}

var journalPath = args.FirstOrDefault(a => a.StartsWith("--journal=", StringComparison.Ordinal))?["--journal=".Length..]
                  ?? FilterJournal.DefaultPath;

var journal = new FilterJournal(journalPath);
Console.WriteLine($"Journal: {journalPath}");

var outstanding = journal.OutstandingFilters();
Console.WriteLine(outstanding.Count == 0
    ? "Journal lists no outstanding filters."
    : $"Journal lists {outstanding.Count} filter(s) that were never recorded as removed:");

foreach (var entry in outstanding)
    Console.WriteLine($"  {entry.TimestampUtc:u}  {entry.Layer}  {entry.Target}");

Console.WriteLine();

var exitCode = 0;

try
{
    using var engine = WfpEngine.OpenForCleanup(journal);

    // Asks the kernel directly as well as reading the journal, so filters left by
    // a build whose journal was lost are still found.
    var removed = engine.RemoveAll(Console.WriteLine);

    Console.WriteLine(removed == 0
        ? "\nNo BiggerBrother filters were present. Nothing to undo."
        : $"\nRemoved {removed} filter(s).");
}
catch (WfpException e)
{
    Console.Error.WriteLine($"\nWFP cleanup failed: {e.Message}");
    Console.Error.WriteLine("If the network is still broken, see the manual recovery steps below.");
    exitCode = 1;
}
catch (DllNotFoundException)
{
    Console.Error.WriteLine("fwpuclnt.dll not found — this tool only runs on Windows.");
    return 1;
}

// DNS is the other thing BiggerBrother can change, and a machine pointed at a dead
// resolver looks exactly like a machine with no network.
var dnsBackup = Path.Combine(Path.GetDirectoryName(journalPath) ?? ".", "dns-settings-backup.txt");
if (File.Exists(dnsBackup))
{
    Console.WriteLine($"\nBiggerBrother has also changed your DNS settings (backup at {dnsBackup}).");
    Console.WriteLine("Run:  biggerbrother --restore-dns");
    Console.WriteLine("Or reset every adapter to automatic:");
    Console.WriteLine("  netsh interface ipv4 set dnsservers name=\"Wi-Fi\" source=dhcp");
}

Console.WriteLine("""

    If anything is still blocked, none of it came from BiggerBrother's own session — a
    dynamic WFP session is torn down by the kernel when the process exits, so
    nothing survives a crash. Check Windows Firewall and any other filtering tool:

      netsh wfp show filters file=filters.xml     (dump every filter on the system)
      netsh advfirewall reset                      (resets Windows Firewall to defaults)
    """);

return exitCode;

static bool IsElevated()
{
    using var identity = WindowsIdentity.GetCurrent();
    return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
}
