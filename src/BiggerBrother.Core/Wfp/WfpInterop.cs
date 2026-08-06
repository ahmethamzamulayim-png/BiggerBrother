using System.Runtime.InteropServices;

namespace BiggerBrother.Core.Wfp;

/// <summary>
/// P/Invoke surface for the Windows Filtering Platform.
///
/// Struct layouts here are load-bearing: a field at the wrong offset does not
/// throw, it corrupts memory or silently installs a filter that blocks something
/// other than what was asked. <see cref="WfpLayout.Verify"/> checks the sizes
/// against the documented x64 layout and is exercised by a unit test.
/// </summary>
internal static class WfpNative
{
    public const uint RPC_C_AUTHN_WINNT = 10;

    /// <summary>Filters in a dynamic session are destroyed when the process exits —
    /// the single most important safety property in this file.</summary>
    public const uint FWPM_SESSION_FLAG_DYNAMIC = 0x00000001;

    public const uint FWP_ACTION_FLAG_TERMINATING = 0x00001000;
    public const uint FWP_ACTION_BLOCK = 0x00000001 | FWP_ACTION_FLAG_TERMINATING;
    public const uint FWP_ACTION_PERMIT = 0x00000002 | FWP_ACTION_FLAG_TERMINATING;

    public const uint FWP_EMPTY = 0;
    public const uint FWP_UINT8 = 1;
    public const uint FWP_UINT32 = 4;
    public const uint FWP_BYTE_BLOB_TYPE = 9;
    public const uint FWP_V6_ADDR_MASK = 12;

    public const uint FWP_MATCH_EQUAL = 0;

    public static readonly Guid FWPM_LAYER_ALE_AUTH_CONNECT_V4 = new("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    public static readonly Guid FWPM_LAYER_ALE_AUTH_CONNECT_V6 = new("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
    public static readonly Guid FWPM_CONDITION_ALE_APP_ID = new("d78e1e87-8644-4ea5-9437-d809ecefc971");
    public static readonly Guid FWPM_CONDITION_IP_REMOTE_ADDRESS = new("b235ae9a-1d64-49b8-a44c-5ff3d9095045");

    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_DISPLAY_DATA0
    {
        public IntPtr name;
        public IntPtr description;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWP_BYTE_BLOB
    {
        public uint size;
        public IntPtr data;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWP_VALUE0
    {
        public uint type;
        public IntPtr value;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWP_CONDITION_VALUE0
    {
        public uint type;
        public IntPtr value;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_FILTER_CONDITION0
    {
        public Guid fieldKey;
        public uint matchType;
        public FWP_CONDITION_VALUE0 conditionValue;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_ACTION0
    {
        public uint type;
        public Guid filterOrCalloutKey;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_SESSION0
    {
        public Guid sessionKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public uint txnWaitTimeoutInMSec;
        public uint processId;
        public IntPtr sid;
        public IntPtr username;
        [MarshalAs(UnmanagedType.Bool)] public bool kernelMode;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_PROVIDER0
    {
        public Guid providerKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public FWP_BYTE_BLOB providerData;
        public IntPtr serviceName;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_FILTER0
    {
        public Guid filterKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public IntPtr providerKey;
        public FWP_BYTE_BLOB providerData;
        public Guid layerKey;
        public Guid subLayerKey;
        public FWP_VALUE0 weight;
        public uint numFilterConditions;
        public IntPtr filterCondition;
        public FWPM_ACTION0 action;

        // Union of UINT64 rawContext and GUID providerContextKey. Declared as two
        // ulongs so the 8-byte alignment of the union is preserved — a Guid here
        // would align to 4 and shift every later field.
        public ulong contextLow;
        public ulong contextHigh;

        public IntPtr reserved;
        public ulong filterId;
        public FWP_VALUE0 effectiveWeight;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_FILTER_ENUM_TEMPLATE0
    {
        public IntPtr providerKey;
        public Guid layerKey;
        public uint enumType;
        public uint flags;
        public IntPtr providerContextTemplate;
        public uint numFilterConditions;
        public IntPtr filterCondition;
        public uint actionMask;
        public IntPtr calloutKey;
    }

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmEngineOpen0(
        [MarshalAs(UnmanagedType.LPWStr)] string? serverName, uint authnService,
        IntPtr authIdentity, ref FWPM_SESSION0 session, out IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmEngineClose0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmProviderAdd0(IntPtr engineHandle, ref FWPM_PROVIDER0 provider, IntPtr sd);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmProviderDeleteByKey0(IntPtr engineHandle, ref Guid key);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmFilterAdd0(IntPtr engineHandle, ref FWPM_FILTER0 filter, IntPtr sd, out ulong id);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmFilterDeleteById0(IntPtr engineHandle, ulong id);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmFilterDeleteByKey0(IntPtr engineHandle, ref Guid key);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmFilterCreateEnumHandle0(
        IntPtr engineHandle, IntPtr enumTemplate, out IntPtr enumHandle);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmFilterEnum0(
        IntPtr engineHandle, IntPtr enumHandle, uint numEntriesRequested,
        out IntPtr entries, out uint numEntriesReturned);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmFilterDestroyEnumHandle0(IntPtr engineHandle, IntPtr enumHandle);

    [DllImport("fwpuclnt.dll")]
    public static extern void FwpmFreeMemory0(ref IntPtr p);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmGetAppIdFromFileName0(
        [MarshalAs(UnmanagedType.LPWStr)] string fileName, out IntPtr appId);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmTransactionBegin0(IntPtr engineHandle, uint flags);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmTransactionCommit0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmTransactionAbort0(IntPtr engineHandle);
}

/// <summary>
/// Self-check for the interop layout. Sizes are the documented x64 values; if one
/// drifts, every filter built from it would be malformed, so this fails loudly
/// rather than letting a corrupt filter reach the kernel.
/// </summary>
public static class WfpLayout
{
    public static IReadOnlyList<(string Struct, int Actual, int Expected)> Check()
    {
        if (!Environment.Is64BitProcess)
            return [];

        return
        [
            ("FWP_BYTE_BLOB", Marshal.SizeOf<WfpNative.FWP_BYTE_BLOB>(), 16),
            ("FWP_VALUE0", Marshal.SizeOf<WfpNative.FWP_VALUE0>(), 16),
            ("FWPM_FILTER_CONDITION0", Marshal.SizeOf<WfpNative.FWPM_FILTER_CONDITION0>(), 40),
            ("FWPM_ACTION0", Marshal.SizeOf<WfpNative.FWPM_ACTION0>(), 20),
            ("FWPM_FILTER0", Marshal.SizeOf<WfpNative.FWPM_FILTER0>(), 200),
        ];
    }

    /// <summary>Throws if any struct size is wrong. Called before the engine is opened.</summary>
    public static void Verify()
    {
        var wrong = Check().Where(c => c.Actual != c.Expected).ToList();
        if (wrong.Count == 0)
            return;

        var detail = string.Join("; ", wrong.Select(w => $"{w.Struct} is {w.Actual}, expected {w.Expected}"));
        throw new InvalidOperationException(
            $"WFP struct layout mismatch ({detail}). Refusing to install filters with a layout that " +
            "would be misinterpreted by the kernel.");
    }
}
