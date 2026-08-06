using System.Text.Json;

namespace BiggerBrother.Core.Enrichment;

public readonly record struct DomainOwner(string? Entity, string? Category, bool IsTracker, string? Source);

/// <summary>
/// Maps a registrable domain to the company that owns it, and flags known
/// trackers. This is what turns 200 opaque hostnames into "37% of your requests
/// went to Alphabet".
///
/// Two sources, both single files:
///   - DuckDuckGo Tracker Radar entity_map.json — broad domain -> owning entity
///   - Disconnect.me services.json — category and tracker classification
/// </summary>
public sealed class DomainIntel
{
    private readonly Dictionary<string, string> _entities;
    private readonly Dictionary<string, (string Category, string Owner)> _trackers;

    private DomainIntel(Dictionary<string, string> entities, Dictionary<string, (string, string)> trackers)
    {
        _entities = entities;
        _trackers = trackers;
    }

    public static DomainIntel Empty() => new([], []);

    public int EntityCount => _entities.Count;
    public int TrackerCount => _trackers.Count;

    public DomainOwner Lookup(string? registrableDomain)
    {
        if (string.IsNullOrEmpty(registrableDomain))
            return default;

        var domain = registrableDomain.ToLowerInvariant();

        var isTracker = _trackers.TryGetValue(domain, out var tracker);
        var hasEntity = _entities.TryGetValue(domain, out var entity);

        if (!isTracker && !hasEntity)
            return default;

        return new DomainOwner(
            Entity: hasEntity ? entity : tracker.Owner,
            Category: isTracker ? tracker.Category : null,
            IsTracker: isTracker,
            Source: hasEntity && isTracker ? "tracker-radar+disconnect"
                : hasEntity ? "tracker-radar"
                : "disconnect");
    }

    /// <summary>
    /// Tracker Radar's generated entity map is keyed by <em>owning company</em>, with
    /// the domains it owns in a "properties" array:
    ///
    ///   { "Google LLC": { "displayName": "Google", "properties": ["google.com", "doubleclick.net"] } }
    ///
    /// The result is inverted to domain -> owner, which is the direction lookups need.
    /// An older layout keyed by domain with an "entityName" field is also accepted.
    /// </summary>
    public static Dictionary<string, string> ParseEntityMap(string json)
    {
        Dictionary<string, string> result = new(StringComparer.OrdinalIgnoreCase);

        using var document = JsonDocument.Parse(json);
        if (document.RootElement.ValueKind != JsonValueKind.Object)
            return result;

        foreach (var property in document.RootElement.EnumerateObject())
        {
            if (property.Value.ValueKind != JsonValueKind.Object)
                continue;

            if (property.Value.TryGetProperty("properties", out var domains) && domains.ValueKind == JsonValueKind.Array)
            {
                var owner = property.Value.TryGetProperty("displayName", out var display)
                            && display.GetString() is { Length: > 0 } name
                    ? name
                    : property.Name;

                foreach (var domain in domains.EnumerateArray())
                {
                    if (domain.GetString() is { Length: > 0 } value)
                        result[value] = owner;
                }

                continue;
            }

            // Legacy layout: the key is the domain itself.
            if (property.Value.TryGetProperty("entityName", out var entityName)
                && entityName.GetString() is { Length: > 0 } legacy)
            {
                result[property.Name] = legacy;
            }
        }

        return result;
    }

    /// <summary>
    /// Disconnect's services.json:
    /// { "categories": { "Advertising": [ { "Google": { "http://google.com": ["doubleclick.net", ...] } } ] } }
    /// </summary>
    public static Dictionary<string, (string Category, string Owner)> ParseDisconnect(string json)
    {
        Dictionary<string, (string, string)> result = new(StringComparer.OrdinalIgnoreCase);

        using var document = JsonDocument.Parse(json);
        if (!document.RootElement.TryGetProperty("categories", out var categories))
            return result;

        foreach (var category in categories.EnumerateObject())
        {
            if (category.Value.ValueKind != JsonValueKind.Array)
                continue;

            foreach (var organisation in category.Value.EnumerateArray())
            {
                if (organisation.ValueKind != JsonValueKind.Object)
                    continue;

                foreach (var owner in organisation.EnumerateObject())
                {
                    if (owner.Value.ValueKind != JsonValueKind.Object)
                        continue;

                    foreach (var site in owner.Value.EnumerateObject())
                    {
                        if (site.Value.ValueKind != JsonValueKind.Array)
                            continue;

                        foreach (var domain in site.Value.EnumerateArray())
                        {
                            if (domain.GetString() is { Length: > 0 } value)
                                result[value] = (category.Name, owner.Name);
                        }
                    }
                }
            }
        }

        return result;
    }

    public static DomainIntel Load(string? entityMapPath, string? disconnectPath)
    {
        var entities = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var trackers = new Dictionary<string, (string, string)>(StringComparer.OrdinalIgnoreCase);

        if (entityMapPath is not null && File.Exists(entityMapPath))
            entities = ParseEntityMap(File.ReadAllText(entityMapPath));

        if (disconnectPath is not null && File.Exists(disconnectPath))
            trackers = ParseDisconnect(File.ReadAllText(disconnectPath));

        return new DomainIntel(entities, trackers);
    }
}
