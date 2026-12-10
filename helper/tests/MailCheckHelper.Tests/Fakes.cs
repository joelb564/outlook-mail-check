using System.Net;
using MailCheckHelper;

namespace MailCheckHelper.Tests;

public sealed class FakeDefender : IDefenderScanner
{
    public bool Available { get; set; } = true;
    public DefenderResult Result { get; set; } = new("clean", null);
    public List<string> Scanned { get; } = [];
    /// <summary>Acts like Defender's live protection removing the file before the scan gets to it.</summary>
    public bool RemovesTheFile { get; set; }
    public Task<DefenderResult> ScanAsync(string path, CancellationToken ct)
    {
        Scanned.Add(path);
        if (RemovesTheFile) File.Delete(path);
        return Task.FromResult(Result);
    }
}

public sealed class FakeSandbox : ISandboxLauncher
{
    public bool Available { get; set; } = true;
    public bool Running { get; set; }
    public List<string> Launched { get; } = [];
    public void Launch(string wsbPath) => Launched.Add(wsbPath);
}

public sealed class FakeViewer : IOfficeViewer
{
    public string? Folder { get; set; }
}

public sealed class FakeSecrets : ISecretStore
{
    public string? Key { get; set; }
    public string? ReadVirusTotalKey() => Key;
}

public sealed class FakeClock : IClock
{
    public DateTimeOffset Now { get; set; } = new(2026, 12, 9, 12, 0, 0, TimeSpan.Zero);
    public DateTimeOffset UtcNow => Now;
}

/// <summary>Stands in for VirusTotal: answers from a table and records what was asked.</summary>
public sealed class FakeVirusTotalServer : HttpMessageHandler
{
    public Dictionary<string, string> Bodies { get; } = [];
    public List<HttpRequestMessage> Requests { get; } = [];
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        Requests.Add(request);
        var path = request.RequestUri!.AbsolutePath;
        return Task.FromResult(Bodies.TryGetValue(path, out var body)
            ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body) }
            : new HttpResponseMessage(HttpStatusCode.NotFound) { Content = new StringContent("{\"error\":{\"code\":\"NotFoundError\"}}") });
    }
}

public sealed class TempFolder : IDisposable
{
    public string Path { get; } = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "mch-" + Guid.NewGuid().ToString("N"));
    public TempFolder() => Directory.CreateDirectory(Path);
    public void Dispose()
    {
        try { Directory.Delete(Path, true); } catch (IOException) { }
    }
}
