using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace BiggerBrother.Core;

public sealed record ExecutableIdentity(
    string? ExePath,
    string? ProductName,
    string? Signer,
    string SignatureStatus);

/// <summary>
/// Resolves an executable's path, product name and Authenticode status.
///
/// The signature is *verified*, not merely read: a tampered or expired binary
/// still carries a publisher name in its certificate, and displaying
/// "Signed by Microsoft" for a binary whose signature does not validate would
/// actively mislead. Results are cached per path — verification touches the
/// filesystem and does crypto work, far too slow for the event path.
/// </summary>
public static class ProcessIdentity
{
    private static readonly Dictionary<string, ExecutableIdentity> Cache = new(StringComparer.OrdinalIgnoreCase);
    private static readonly object CacheLock = new();

    /// <summary>Full image path for a live PID. Uses QueryFullProcessImageName, which
    /// works across bitness and needs only PROCESS_QUERY_LIMITED_INFORMATION — unlike
    /// Process.MainModule, which fails on many system processes.</summary>
    public static string? TryGetImagePath(int pid)
    {
        var handle = OpenProcess(ProcessQueryLimitedInformation, false, pid);
        if (handle == IntPtr.Zero)
            return null;

        try
        {
            var buffer = new char[1024];
            var size = buffer.Length;
            return QueryFullProcessImageName(handle, 0, buffer, ref size)
                ? new string(buffer, 0, size)
                : null;
        }
        finally
        {
            CloseHandle(handle);
        }
    }

    public static ExecutableIdentity Describe(string? exePath)
    {
        if (string.IsNullOrEmpty(exePath))
            return new ExecutableIdentity(null, null, null, "unknown");

        lock (CacheLock)
        {
            if (Cache.TryGetValue(exePath, out var cached))
                return cached;
        }

        var identity = Inspect(exePath);

        lock (CacheLock)
        {
            Cache[exePath] = identity;
        }

        return identity;
    }

    private static ExecutableIdentity Inspect(string exePath)
    {
        string? productName = null;
        try
        {
            var info = FileVersionInfo.GetVersionInfo(exePath);
            productName = string.IsNullOrWhiteSpace(info.ProductName)
                ? info.FileDescription
                : info.ProductName;
        }
        catch (FileNotFoundException) { }
        catch (IOException) { }

        var (signer, status) = VerifySignature(exePath);
        return new ExecutableIdentity(exePath, productName?.Trim(), signer, status);
    }

    private static (string? Signer, string Status) VerifySignature(string exePath)
    {
        string? signer = null;
        try
        {
            using var cert = new X509Certificate2(X509Certificate.CreateFromSignedFile(exePath));
            // "CN=Valve Corp, O=..." -> "Valve Corp"
            signer = cert.GetNameInfo(X509NameType.SimpleName, forIssuer: false);
        }
        catch (CryptographicException)
        {
            return (null, "unsigned");
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return (null, "unreadable");
        }

        return (signer, WinVerifyTrustStatus(exePath));
    }

    /// <summary>Ask Windows whether the Authenticode signature actually validates.</summary>
    private static string WinVerifyTrustStatus(string exePath)
    {
        var fileInfo = new WinTrustFileInfo
        {
            cbStruct = Marshal.SizeOf<WinTrustFileInfo>(),
            pcwszFilePath = Marshal.StringToCoTaskMemUni(exePath),
            hFile = IntPtr.Zero,
            pgKnownSubject = IntPtr.Zero,
        };

        var fileInfoPtr = Marshal.AllocCoTaskMem(Marshal.SizeOf<WinTrustFileInfo>());
        Marshal.StructureToPtr(fileInfo, fileInfoPtr, false);

        var data = new WinTrustData
        {
            cbStruct = Marshal.SizeOf<WinTrustData>(),
            dwUIChoice = WtdUiNone,
            fdwRevocationChecks = WtdRevokeNone,
            dwUnionChoice = WtdChoiceFile,
            pFile = fileInfoPtr,
            dwStateAction = WtdStateActionIgnore,
            dwProvFlags = WtdSafer | WtdCacheOnlyUrlRetrieval,
        };

        try
        {
            var actionId = WintrustActionGenericVerifyV2;
            var result = WinVerifyTrust(IntPtr.Zero, ref actionId, ref data);
            return result switch
            {
                0 => "valid",
                unchecked((int)0x800B0100) => "unsigned",
                unchecked((int)0x800B0101) => "expired",
                unchecked((int)0x800B0109) => "untrusted-root",
                unchecked((int)0x80096010) => "tampered",
                _ => $"invalid(0x{result:X8})",
            };
        }
        finally
        {
            Marshal.FreeCoTaskMem(fileInfo.pcwszFilePath);
            Marshal.FreeCoTaskMem(fileInfoPtr);
        }
    }

    private const uint ProcessQueryLimitedInformation = 0x1000;
    private const uint WtdUiNone = 2;
    private const uint WtdRevokeNone = 0;
    private const uint WtdChoiceFile = 1;
    private const uint WtdStateActionIgnore = 0;
    private const uint WtdSafer = 0x100;
    private const uint WtdCacheOnlyUrlRetrieval = 0x1000;
    private static Guid WintrustActionGenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    [StructLayout(LayoutKind.Sequential)]
    private struct WinTrustFileInfo
    {
        public int cbStruct;
        public IntPtr pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WinTrustData
    {
        public int cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pFile;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false)]
    private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid pgActionID, ref WinTrustData pWVTData);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageName(IntPtr hProcess, uint dwFlags, char[] lpExeName, ref int lpdwSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);
}
