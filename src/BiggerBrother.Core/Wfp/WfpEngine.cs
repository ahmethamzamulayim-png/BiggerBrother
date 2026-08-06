using System.Net;
using System.Runtime.InteropServices;
using static BiggerBrother.Core.Wfp.WfpNative;

namespace BiggerBrother.Core.Wfp;

/// <summary>
/// Installs and removes BiggerBrother's WFP block filters.
///
/// Safety rules enforced here, in order of importance:
///   1. The engine session is DYNAMIC, so every filter dies with this process.
///   2. Every filter carries our provider GUID, so a sweep can find them all.
///   3. A filter with no conditions is refused — that is a block-everything rule.
///   4. Filter keys are journalled before install, so teardown never depends on
///      this process still running.
/// </summary>
public sealed class WfpEngine : IDisposable
{
    /// <summary>Identifies every filter BiggerBrother creates. Never change it — an old
    /// build's filters would become unfindable by a new one.</summary>
    public static readonly Guid ProviderKey = new("6f1c9f9e-6b2a-4a1f-9a55-3f6d5a1e7b40");

    private const string ProviderName = "BiggerBrother";

    private IntPtr _engine;
    private readonly FilterJournal _journal;
    private readonly List<IntPtr> _allocations = [];

    private WfpEngine(IntPtr engine, FilterJournal journal)
    {
        _engine = engine;
        _journal = journal;
    }

    public static bool IsSupported => OperatingSystem.IsWindows();

    /// <summary>
    /// Opens a dynamic session. Filters added through it are removed by the kernel
    /// when this process exits — including on a crash or a kill.
    /// </summary>
    public static WfpEngine OpenDynamic(FilterJournal journal)
    {
        WfpLayout.Verify();

        var session = new FWPM_SESSION0
        {
            flags = FWPM_SESSION_FLAG_DYNAMIC,
            txnWaitTimeoutInMSec = 5000,
        };

        var status = FwpmEngineOpen0(null, RPC_C_AUTHN_WINNT, IntPtr.Zero, ref session, out var handle);
        if (status != 0)
            throw new WfpException("FwpmEngineOpen0", status);

        var engine = new WfpEngine(handle, journal);
        engine.RegisterProvider();
        return engine;
    }

    /// <summary>
    /// Opens a non-dynamic session, used only to find and delete leftovers. It
    /// never adds filters.
    /// </summary>
    public static WfpEngine OpenForCleanup(FilterJournal journal)
    {
        WfpLayout.Verify();

        var session = new FWPM_SESSION0 { txnWaitTimeoutInMSec = 5000 };
        var status = FwpmEngineOpen0(null, RPC_C_AUTHN_WINNT, IntPtr.Zero, ref session, out var handle);
        if (status != 0)
            throw new WfpException("FwpmEngineOpen0", status);

        return new WfpEngine(handle, journal);
    }

    private void RegisterProvider()
    {
        var namePtr = Marshal.StringToHGlobalUni(ProviderName);
        var descPtr = Marshal.StringToHGlobalUni("Local traffic observatory — per-application block rules");
        _allocations.Add(namePtr);
        _allocations.Add(descPtr);

        var provider = new FWPM_PROVIDER0
        {
            providerKey = ProviderKey,
            displayData = new FWPM_DISPLAY_DATA0 { name = namePtr, description = descPtr },

            // Deliberately NOT persistent: a provider that survives reboot invites
            // filters that survive uninstall.
            flags = 0,
        };

        var status = FwpmProviderAdd0(_engine, ref provider, IntPtr.Zero);

        // FWP_E_ALREADY_EXISTS is fine — a previous run registered it.
        if (status != 0 && status != 0x80320009)
            throw new WfpException("FwpmProviderAdd0", status);
    }

    /// <summary>
    /// Block one executable's outbound connections, optionally only to one remote
    /// address. Returns the filter keys created (one per IP family).
    /// </summary>
    public IReadOnlyList<Guid> BlockApplication(string exePath, IPAddress? remoteAddress, string reason)
    {
        if (string.IsNullOrWhiteSpace(exePath))
            throw new ArgumentException("An application path is required — a filter with no conditions blocks everything.", nameof(exePath));

        if (!File.Exists(exePath))
            throw new FileNotFoundException($"Refusing to add a filter for a path that does not exist: {exePath}");

        var status = FwpmGetAppIdFromFileName0(exePath, out var appIdPtr);
        if (status != 0)
            throw new WfpException($"FwpmGetAppIdFromFileName0({exePath})", status);

        try
        {
            List<Guid> keys = [];

            // IPv4 and IPv6 are separate layers; blocking only one leaves the other open.
            if (remoteAddress is null || remoteAddress.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                keys.Add(AddFilter(FWPM_LAYER_ALE_AUTH_CONNECT_V4, "ALE_AUTH_CONNECT_V4", appIdPtr, remoteAddress, exePath, reason));

            if (remoteAddress is null)
                keys.Add(AddFilter(FWPM_LAYER_ALE_AUTH_CONNECT_V6, "ALE_AUTH_CONNECT_V6", appIdPtr, null, exePath, reason));

            return keys;
        }
        finally
        {
            FwpmFreeMemory0(ref appIdPtr);
        }
    }

    private Guid AddFilter(Guid layer, string layerName, IntPtr appIdPtr, IPAddress? remoteAddress, string exePath, string reason)
    {
        var conditions = new List<FWPM_FILTER_CONDITION0>
        {
            new()
            {
                fieldKey = FWPM_CONDITION_ALE_APP_ID,
                matchType = FWP_MATCH_EQUAL,
                conditionValue = new FWP_CONDITION_VALUE0 { type = FWP_BYTE_BLOB_TYPE, value = appIdPtr },
            },
        };

        var addressPtr = IntPtr.Zero;
        if (remoteAddress is not null)
        {
            // FWP_UINT32 carries the IPv4 address in host byte order.
            var bytes = remoteAddress.GetAddressBytes();
            var host = ((uint)bytes[0] << 24) | ((uint)bytes[1] << 16) | ((uint)bytes[2] << 8) | bytes[3];

            conditions.Add(new FWPM_FILTER_CONDITION0
            {
                fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS,
                matchType = FWP_MATCH_EQUAL,
                conditionValue = new FWP_CONDITION_VALUE0 { type = FWP_UINT32, value = (IntPtr)host },
            });
        }

        // A filter with zero conditions matches every connection on the layer. That
        // is the exact mistake that bricks a machine, so it can never be reached.
        if (conditions.Count == 0)
            throw new InvalidOperationException("Refusing to add an unconditioned WFP filter.");

        var conditionSize = Marshal.SizeOf<FWPM_FILTER_CONDITION0>();
        var conditionsPtr = Marshal.AllocHGlobal(conditionSize * conditions.Count);

        try
        {
            for (var i = 0; i < conditions.Count; i++)
                Marshal.StructureToPtr(conditions[i], conditionsPtr + (i * conditionSize), false);

            var key = Guid.NewGuid();
            var target = remoteAddress is null ? exePath : $"{exePath} -> {remoteAddress}";

            // Journalled first: a recorded filter that failed to install is noise,
            // an installed filter that was never recorded is unrecoverable.
            _journal.Record("add", key, layerName, target);

            var namePtr = Marshal.StringToHGlobalUni($"BiggerBrother block: {reason}");
            var descPtr = Marshal.StringToHGlobalUni(target);
            var providerPtr = Marshal.AllocHGlobal(Marshal.SizeOf<Guid>());
            Marshal.StructureToPtr(ProviderKey, providerPtr, false);

            _allocations.Add(namePtr);
            _allocations.Add(descPtr);
            _allocations.Add(providerPtr);

            var filter = new FWPM_FILTER0
            {
                filterKey = key,
                displayData = new FWPM_DISPLAY_DATA0 { name = namePtr, description = descPtr },
                providerKey = providerPtr,
                layerKey = layer,
                weight = new FWP_VALUE0 { type = FWP_EMPTY },
                numFilterConditions = (uint)conditions.Count,
                filterCondition = conditionsPtr,
                action = new FWPM_ACTION0 { type = FWP_ACTION_BLOCK },
            };

            var status = FwpmFilterAdd0(_engine, ref filter, IntPtr.Zero, out _);
            if (status != 0)
            {
                _journal.Record("add-failed", key, layerName, target);
                throw new WfpException("FwpmFilterAdd0", status);
            }

            return key;
        }
        finally
        {
            Marshal.FreeHGlobal(conditionsPtr);
        }
    }

    /// <summary>Delete a filter by the key recorded in the journal.</summary>
    public bool DeleteByKey(Guid key)
    {
        var target = key;
        var status = FwpmFilterDeleteByKey0(_engine, ref target);

        // FWP_E_FILTER_NOT_FOUND simply means it is already gone.
        if (status is 0 or 0x80320003)
        {
            _journal.Record("remove", key, "-", status == 0 ? "deleted" : "already-absent");
            return status == 0;
        }

        throw new WfpException("FwpmFilterDeleteByKey0", status);
    }

    /// <summary>
    /// Every filter currently installed under our provider GUID, found by asking
    /// the kernel rather than trusting the journal — this is what catches filters
    /// left by a build whose journal was deleted.
    /// </summary>
    public IReadOnlyList<(ulong Id, Guid Key)> EnumerateOurFilters()
    {
        List<(ulong, Guid)> filters = [];

        foreach (var layer in new[] { FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6 })
            filters.AddRange(EnumerateLayer(layer));

        return filters;
    }

    public IReadOnlyList<ulong> EnumerateOurFilterIds() =>
        EnumerateOurFilters().Select(f => f.Id).ToList();

    /// <summary>
    /// Reconciles the journal against what the kernel actually has. A hard kill
    /// leaves entries recorded as installed even though the dynamic session already
    /// removed them; without this they would warn forever and train the reader to
    /// ignore a real warning.
    /// </summary>
    public (int Live, int Cleared) ReconcileJournal()
    {
        var liveKeys = EnumerateOurFilters().Select(f => f.Key).ToHashSet();
        var live = 0;
        var cleared = 0;

        foreach (var entry in _journal.OutstandingFilters())
        {
            if (liveKeys.Contains(entry.FilterKey))
            {
                live++;
                continue;
            }

            _journal.Record("remove", entry.FilterKey, entry.Layer, "reconciled: kernel confirms absent");
            cleared++;
        }

        return (live, cleared);
    }

    private IReadOnlyList<(ulong Id, Guid Key)> EnumerateLayer(Guid layer)
    {
        List<(ulong, Guid)> filters = [];

        var providerPtr = Marshal.AllocHGlobal(Marshal.SizeOf<Guid>());
        Marshal.StructureToPtr(ProviderKey, providerPtr, false);

        var template = new FWPM_FILTER_ENUM_TEMPLATE0
        {
            providerKey = providerPtr,
            layerKey = layer,
            enumType = 0,          // FWP_FILTER_ENUM_FULLY_CONTAINED
            actionMask = 0xFFFFFFFF,
        };

        var templatePtr = Marshal.AllocHGlobal(Marshal.SizeOf<FWPM_FILTER_ENUM_TEMPLATE0>());
        Marshal.StructureToPtr(template, templatePtr, false);

        try
        {
            if (FwpmFilterCreateEnumHandle0(_engine, templatePtr, out var enumHandle) != 0)
                return filters;

            try
            {
                while (true)
                {
                    if (FwpmFilterEnum0(_engine, enumHandle, 64, out var entries, out var count) != 0 || count == 0)
                        break;

                    try
                    {
                        for (var i = 0; i < count; i++)
                        {
                            var filterPtr = Marshal.ReadIntPtr(entries + (i * IntPtr.Size));
                            var filter = Marshal.PtrToStructure<FWPM_FILTER0>(filterPtr);
                            filters.Add((filter.filterId, filter.filterKey));
                        }
                    }
                    finally
                    {
                        FwpmFreeMemory0(ref entries);
                    }

                    if (count < 64)
                        break;
                }
            }
            finally
            {
                FwpmFilterDestroyEnumHandle0(_engine, enumHandle);
            }
        }
        finally
        {
            Marshal.FreeHGlobal(templatePtr);
            Marshal.FreeHGlobal(providerPtr);
        }

        return filters;
    }

    public int DeleteById(ulong filterId)
    {
        var status = FwpmFilterDeleteById0(_engine, filterId);
        return status is 0 or 0x80320003 ? 0 : 1;
    }

    /// <summary>
    /// Remove everything BiggerBrother installed: first the kernel's own view via the
    /// provider, then anything the journal still lists. Returns how many went.
    /// </summary>
    public int RemoveAll(Action<string>? log = null)
    {
        var removed = 0;

        foreach (var id in EnumerateOurFilterIds())
        {
            if (DeleteById(id) == 0)
            {
                removed++;
                log?.Invoke($"  removed filter id {id}");
            }
        }

        foreach (var entry in _journal.OutstandingFilters())
        {
            try
            {
                if (DeleteByKey(entry.FilterKey))
                {
                    removed++;
                    log?.Invoke($"  removed journalled filter {entry.FilterKey} ({entry.Target})");
                }
            }
            catch (WfpException e)
            {
                log?.Invoke($"  could not remove {entry.FilterKey}: {e.Message}");
            }
        }

        // Only meaningful once no filters reference it; failure here is harmless.
        var provider = ProviderKey;
        FwpmProviderDeleteByKey0(_engine, ref provider);

        return removed;
    }

    public void Dispose()
    {
        foreach (var pointer in _allocations)
            Marshal.FreeHGlobal(pointer);

        _allocations.Clear();

        if (_engine != IntPtr.Zero)
        {
            FwpmEngineClose0(_engine);
            _engine = IntPtr.Zero;
        }
    }
}

public sealed class WfpException(string operation, uint status)
    : Exception($"{operation} failed with 0x{status:X8}{Describe(status)}")
{
    public uint Status { get; } = status;

    private static string Describe(uint status) => status switch
    {
        0x80320003 => " (FWP_E_FILTER_NOT_FOUND)",
        0x80320009 => " (FWP_E_ALREADY_EXISTS)",
        0x80320005 => " (FWP_E_PROVIDER_NOT_FOUND)",
        0x80320035 => " (FWP_E_NOT_FOUND)",
        0x80070005 => " (access denied — needs Administrator)",
        _ => string.Empty,
    };
}
