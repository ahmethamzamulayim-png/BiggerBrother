using BiggerBrother.Core;
using Xunit;

namespace BiggerBrother.Core.Tests;

/// <summary>
/// These guard the P/Invoke layer. A wrong struct layout in the WinVerifyTrust
/// interop does not fail gracefully — it corrupts the stack or returns nonsense,
/// so the value here is that a real Windows binary goes through the whole path.
/// </summary>
public class ProcessIdentityTests
{
    private static readonly string[] KnownStatuses =
        ["valid", "unsigned", "expired", "untrusted-root", "tampered", "unreadable", "unknown"];

    [Fact]
    public void Describe_of_null_path_is_unknown_not_a_crash()
    {
        var identity = ProcessIdentity.Describe(null);

        Assert.Equal("unknown", identity.SignatureStatus);
        Assert.Null(identity.Signer);
    }

    [Theory]
    [InlineData(@"C:\Windows\System32\kernel32.dll")]
    [InlineData(@"C:\Windows\System32\svchost.exe")]
    [InlineData(@"C:\Windows\explorer.exe")]
    public void Describe_of_system_binaries_returns_a_recognized_status(string path)
    {
        if (!File.Exists(path))
            return; // not present on this machine

        var identity = ProcessIdentity.Describe(path);

        // Either a known status, or an explicit invalid(0x...) — never a crash and
        // never an unexplained blank.
        Assert.True(
            KnownStatuses.Contains(identity.SignatureStatus) || identity.SignatureStatus.StartsWith("invalid(0x"),
            $"unexpected signature status '{identity.SignatureStatus}' for {path}");
    }

    [Fact]
    public void Describe_never_reports_a_signer_without_a_verified_status()
    {
        // Showing "Signed by Microsoft" for a binary whose signature does not
        // validate would actively mislead, so a signer must always come with a
        // status the caller can act on.
        var identity = ProcessIdentity.Describe(@"C:\Windows\System32\kernel32.dll");

        if (identity.Signer is not null)
            Assert.NotEqual("unknown", identity.SignatureStatus);
    }

    [Fact]
    public void TryGetImagePath_resolves_the_current_process()
    {
        var path = ProcessIdentity.TryGetImagePath(Environment.ProcessId);

        Assert.NotNull(path);
        Assert.True(File.Exists(path), $"returned path does not exist: {path}");
    }

    [Fact]
    public void TryGetImagePath_of_a_bogus_pid_returns_null()
    {
        Assert.Null(ProcessIdentity.TryGetImagePath(0x7FFFFFFF));
    }
}
