using System.Collections.Concurrent;
using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace MailCheckHelper;

/// <summary>Kind is "file" or "domain". Status is "found", "unknown", "not-checked" or "error".</summary>
public sealed record LookupResult(string Kind, string Value, string Status, int Malicious, int Suspicious, int Engines);

public sealed record LookupResponse(bool Configured, IReadOnlyList<LookupResult> Results);

/// <summary>
/// Looks up file fingerprints and site names on VirusTotal with the user's own
/// key. Only the fingerprint or the site name is sent: never a file, never a
/// full link.
/// </summary>
public sealed partial class VirusTotalClient(HttpClient http, ISecretStore secrets, IClock clock)
{
    private const int LookupsPerMinute = 4; // the free key's limit
    private const int MaxItems = 60;
    private readonly ConcurrentDictionary<string, LookupResult> _cache = new();
    private readonly Queue<DateTimeOffset> _recent = new();
    private readonly SemaphoreSlim _oneAtATime = new(1, 1);

    public bool Configured => !string.IsNullOrWhiteSpace(secrets.ReadVirusTotalKey());

    public async Task<LookupResponse> LookupAsync(IEnumerable<string> hashes, IEnumerable<string> domains, CancellationToken ct)
    {
        var key = secrets.ReadVirusTotalKey();
        if (string.IsNullOrWhiteSpace(key)) return new LookupResponse(false, []);

        var items = hashes.Select(h => (Kind: "file", Value: h.Trim().ToLowerInvariant(), Valid: Sha256().IsMatch(h.Trim().ToLowerInvariant())))
            .Concat(domains.Select(d => (Kind: "domain", Value: d.Trim().ToLowerInvariant(), Valid: d.Trim().Length <= 253 && Domain().IsMatch(d.Trim().ToLowerInvariant()))))
            .Take(MaxItems);

        var results = new List<LookupResult>();
        await _oneAtATime.WaitAsync(ct);
        try
        {
            foreach (var (kind, value, valid) in items)
            {
                var cacheKey = kind + ":" + value;
                if (!valid) results.Add(new LookupResult(kind, value, "not-checked", 0, 0, 0));
                else if (_cache.TryGetValue(cacheKey, out var known)) results.Add(known);
                else if (!TakeSlot()) results.Add(new LookupResult(kind, value, "not-checked", 0, 0, 0));
                else
                {
                    var result = await AskAsync(kind, value, key, ct);
                    if (result.Status is "found" or "unknown") _cache[cacheKey] = result;
                    results.Add(result);
                }
            }
        }
        finally
        {
            _oneAtATime.Release();
        }
        return new LookupResponse(true, results);
    }

    private bool TakeSlot()
    {
        var now = clock.UtcNow;
        while (_recent.Count > 0 && now - _recent.Peek() >= TimeSpan.FromMinutes(1)) _recent.Dequeue();
        if (_recent.Count >= LookupsPerMinute) return false;
        _recent.Enqueue(now);
        return true;
    }

    private async Task<LookupResult> AskAsync(string kind, string value, string key, CancellationToken ct)
    {
        try
        {
            var path = kind == "file" ? "files" : "domains";
            using var request = new HttpRequestMessage(HttpMethod.Get, $"https://www.virustotal.com/api/v3/{path}/{value}");
            request.Headers.Add("x-apikey", key);
            using var response = await http.SendAsync(request, ct);
            if (response.StatusCode == HttpStatusCode.NotFound) return new LookupResult(kind, value, "unknown", 0, 0, 0);
            if (!response.IsSuccessStatusCode) return new LookupResult(kind, value, "error", 0, 0, 0);

            using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
            var stats = json.RootElement.GetProperty("data").GetProperty("attributes").GetProperty("last_analysis_stats");
            int Count(string name) => stats.TryGetProperty(name, out var n) && n.TryGetInt32(out var count) ? count : 0;
            var malicious = Count("malicious");
            var suspicious = Count("suspicious");
            return new LookupResult(kind, value, "found", malicious, suspicious, malicious + suspicious + Count("harmless") + Count("undetected"));
        }
        catch (Exception error) when (error is HttpRequestException or JsonException or KeyNotFoundException or InvalidOperationException)
        {
            return new LookupResult(kind, value, "error", 0, 0, 0);
        }
    }

    [GeneratedRegex("^[0-9a-f]{64}$")]
    private static partial Regex Sha256();

    [GeneratedRegex(@"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")]
    private static partial Regex Domain();
}
