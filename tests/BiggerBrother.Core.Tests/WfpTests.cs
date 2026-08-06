using BiggerBrother.Core.Wfp;
using Xunit;

namespace BiggerBrother.Core.Tests;

/// <summary>
/// The interop layout cannot be checked at compile time and a wrong offset does
/// not throw — it hands the kernel a malformed filter. These sizes come from the
/// documented x64 layout of the WFP structures.
/// </summary>
public class WfpLayoutTests
{
    [Fact]
    public void Struct_sizes_match_the_documented_x64_layout()
    {
        foreach (var (name, actual, expected) in WfpLayout.Check())
            Assert.True(actual == expected, $"{name} is {actual} bytes, expected {expected}");
    }

    [Fact]
    public void Verify_does_not_throw_on_this_platform()
    {
        WfpLayout.Verify();
    }

    [Fact]
    public void Provider_key_is_fixed()
    {
        // Changing this orphans every filter installed by an earlier build — the
        // sweep would no longer be able to find them.
        Assert.Equal(new Guid("6f1c9f9e-6b2a-4a1f-9a55-3f6d5a1e7b40"), WfpEngine.ProviderKey);
    }
}

public sealed class FilterJournalTests : IDisposable
{
    private readonly string _path = Path.Combine(Path.GetTempPath(), $"biggerbrother-journal-{Guid.NewGuid():N}.txt");

    public void Dispose()
    {
        try { File.Delete(_path); } catch (IOException) { }
    }

    [Fact]
    public void Records_and_reads_back_an_entry()
    {
        var journal = new FilterJournal(_path);
        var key = Guid.NewGuid();

        journal.Record("add", key, "ALE_AUTH_CONNECT_V4", @"C:\app.exe");

        var entry = Assert.Single(journal.Read());
        Assert.Equal("add", entry.Action);
        Assert.Equal(key, entry.FilterKey);
        Assert.Equal(@"C:\app.exe", entry.Target);
    }

    [Fact]
    public void Outstanding_excludes_filters_that_were_removed()
    {
        var journal = new FilterJournal(_path);
        var removed = Guid.NewGuid();
        var stillThere = Guid.NewGuid();

        journal.Record("add", removed, "V4", "a.exe");
        journal.Record("add", stillThere, "V4", "b.exe");
        journal.Record("remove", removed, "V4", "deleted");

        var outstanding = journal.OutstandingFilters();

        Assert.Single(outstanding);
        Assert.Equal(stillThere, outstanding[0].FilterKey);
    }

    /// <summary>The teardown path reads this file; a crash mid-write must not make
    /// the rest of it unreadable.</summary>
    [Fact]
    public void Corrupt_lines_are_skipped_not_fatal()
    {
        var good = Guid.NewGuid();
        File.WriteAllLines(_path,
        [
            "this is not a journal line",
            "\t\t\t\t",
            $"{DateTime.UtcNow:O}\tadd\t{good}\tV4\tC:\\ok.exe",
            "2020-01-01\tadd\tnot-a-guid\tV4\tx",
        ]);

        var entries = new FilterJournal(_path).Read();

        Assert.Single(entries);
        Assert.Equal(good, entries[0].FilterKey);
    }

    [Fact]
    public void Missing_journal_reads_as_empty()
    {
        Assert.Empty(new FilterJournal(Path.Combine(Path.GetTempPath(), "does-not-exist.journal")).Read());
        Assert.Empty(new FilterJournal(Path.Combine(Path.GetTempPath(), "does-not-exist.journal")).OutstandingFilters());
    }

    [Fact]
    public void Tabs_in_a_target_cannot_break_the_format()
    {
        var journal = new FilterJournal(_path);
        journal.Record("add", Guid.NewGuid(), "V4", "C:\\weird\tpath.exe");

        var entry = Assert.Single(journal.Read());
        Assert.Equal("C:\\weird path.exe", entry.Target);
    }

    /// <summary>
    /// A hard kill leaves an "add" with no matching "remove", because the process
    /// died before it could write one. Recording the reconciliation must clear it,
    /// or the warning becomes permanent noise.
    /// </summary>
    [Fact]
    public void Reconciliation_entry_clears_an_orphaned_add()
    {
        var journal = new FilterJournal(_path);
        var key = Guid.NewGuid();

        journal.Record("add", key, "ALE_AUTH_CONNECT_V4", @"C:\Windows\System32\notepad.exe");
        Assert.Single(journal.OutstandingFilters());

        journal.Record("remove", key, "ALE_AUTH_CONNECT_V4", "reconciled: kernel confirms absent");

        Assert.Empty(journal.OutstandingFilters());
    }

    [Fact]
    public void Re_adding_a_key_after_removal_counts_as_outstanding_again()
    {
        var journal = new FilterJournal(_path);
        var key = Guid.NewGuid();

        journal.Record("add", key, "V4", "a.exe");
        journal.Record("remove", key, "V4", "deleted");
        journal.Record("add", key, "V4", "a.exe");

        Assert.Single(journal.OutstandingFilters());
    }
}
