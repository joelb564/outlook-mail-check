using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace MailCheckHelper;

public sealed record LookupRequest(string[]? Hashes, string[]? Domains);

/// <summary>
/// The local web service the add-in talks to. It listens on this PC only
/// (127.0.0.1) and answers only the add-in's own website.
/// </summary>
public sealed partial class HelperServer(HelperOptions options, IDefenderScanner defender, ISandboxLauncher sandbox, VirusTotalClient lookups, IOfficeViewer viewer, IClock? clock = null) : IAsyncDisposable
{
    private static readonly TimeSpan KeepFilesFor = TimeSpan.FromHours(1);
    /// <summary>How long a sandbox may take to start and write its first log before the log is given up on.</summary>
    private static readonly TimeSpan LogDueWithin = TimeSpan.FromMinutes(3);
    private readonly IClock _clock = clock ?? new SystemClock();
    private readonly object _watchLock = new();
    private WebApplication? _app;
    private Timer? _cleanup;
    /// <summary>The file the last sandbox was opened for, and the last good reading of its log.</summary>
    private string? _watchedSha;
    private DateTimeOffset _watchedSince;
    private ActivitySummary? _lastReading;

    private string QuarantineFolder => Path.Combine(options.DataFolder, "quarantine");
    private string LaunchFolder => Path.Combine(options.DataFolder, "launch");
    private string LaunchFiles => Path.Combine(LaunchFolder, "files");
    /// <summary>The one folder a sandbox may write to. Nothing in it is ever run, and only its log file is read.</summary>
    private string LaunchLog => Path.Combine(LaunchFolder, "log");

    public int Port { get; private set; }

    public async Task StartAsync()
    {
        Empty(QuarantineFolder);
        if (!sandbox.Running)
        {
            Empty(LaunchFiles);
            EmptyDeep(LaunchLog);
        }

        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders(); // keeps no history
        builder.WebHost.UseUrls($"http://127.0.0.1:{options.Port}");
        builder.WebHost.ConfigureKestrel(kestrel => kestrel.Limits.MaxRequestBodySize = options.MaxFileBytes);
        var app = builder.Build();

        app.Use(GuardAsync);
        app.MapGet("/health", () => Results.Json(new
        {
            name = "mail-check-helper",
            version = HelperOptions.Version,
            defender = defender.Available,
            sandbox = !sandbox.Available ? "not-enabled" : sandbox.Running ? "running" : "ready",
            virusTotal = lookups.Configured,
            viewer = viewer.Folder is not null,
        }));
        app.MapPost("/scan", ScanAsync);
        app.MapPost("/lookup", async (LookupRequest request, CancellationToken ct) =>
            Results.Json(await lookups.LookupAsync(request.Hashes ?? [], request.Domains ?? [], ct)));
        app.MapPost("/open-safely", OpenSafely);
        app.MapGet("/activity", ReadActivity);

        await app.StartAsync();
        _app = app;
        Port = new Uri(app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First()).Port;
        _cleanup = new Timer(_ => CleanUp(), null, TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(1));
    }

    /// <summary>
    /// Refuses everything that does not come from the add-in's website.
    /// A browser always states which site a request comes from and a web page
    /// cannot change that, so no other site can use the helper. The host-name
    /// check stops a site that points its own name at this PC.
    /// </summary>
    private async Task GuardAsync(HttpContext context, RequestDelegate next)
    {
        var request = context.Request;
        var fromAddIn = string.Equals(request.Headers.Origin.ToString(), options.AllowedOrigin, StringComparison.Ordinal);
        var toThisPc = request.Host.Host is "127.0.0.1" or "localhost";
        if (!fromAddIn || !toThisPc)
        {
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            return;
        }

        var headers = context.Response.Headers;
        headers.AccessControlAllowOrigin = options.AllowedOrigin;
        headers.Vary = "Origin";
        headers.CacheControl = "no-store";
        if (HttpMethods.IsOptions(request.Method))
        {
            headers.AccessControlAllowMethods = "GET, POST";
            headers.AccessControlAllowHeaders = "content-type";
            headers.AccessControlMaxAge = "600";
            headers["Access-Control-Allow-Private-Network"] = "true";
            context.Response.StatusCode = StatusCodes.Status204NoContent;
            return;
        }
        await next(context);
    }

    private async Task<IResult> ScanAsync(HttpRequest request, CancellationToken ct)
    {
        if (request.ContentLength > options.MaxFileBytes) return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
        using var buffer = new MemoryStream();
        var chunk = new byte[81920];
        int read;
        while ((read = await request.Body.ReadAsync(chunk, ct)) > 0)
        {
            if (buffer.Length + read > options.MaxFileBytes) return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
            buffer.Write(chunk, 0, read);
        }
        var bytes = buffer.ToArray();
        var sha256 = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();

        Directory.CreateDirectory(QuarantineFolder);
        var path = QuarantinePath(sha256);
        try
        {
            await File.WriteAllBytesAsync(path, bytes, ct);
        }
        catch (IOException)
        {
            // Defender's live protection can block the write the moment it recognises the file.
            return Results.Json(new { sha256, defender = new DefenderResult("threat", null) });
        }
        var result = defender.Available ? await defender.ScanAsync(path, ct) : new DefenderResult("unavailable", null);
        // Live protection can also remove the file between the write and the scan, which makes the scan itself fail.
        if (result.Status == "error" && !File.Exists(path)) result = new DefenderResult("threat", null);
        return Results.Json(new { sha256, defender = result });
    }

    private IResult OpenSafely(string? sha256, string? name)
    {
        if (sha256 is null || !Sha256().IsMatch(sha256)) return Results.StatusCode(StatusCodes.Status400BadRequest);
        var source = QuarantinePath(sha256);
        if (!File.Exists(source)) return Results.StatusCode(StatusCodes.Status404NotFound);
        if (!sandbox.Available) return Results.StatusCode(StatusCodes.Status501NotImplemented);
        if (sandbox.Running) return Results.StatusCode(StatusCodes.Status409Conflict);

        Empty(LaunchFiles);
        EmptyDeep(LaunchLog);
        File.Copy(source, Path.Combine(LaunchFiles, sha256 + ".quarantine"), overwrite: true);
        File.WriteAllText(Path.Combine(LaunchFiles, SandboxConfig.ScriptName), SandboxConfig.StartScript);
        var wsb = Path.Combine(LaunchFolder, "open.wsb");
        File.WriteAllText(wsb, SandboxConfig.Build(LaunchFiles, LaunchLog, sha256, name ?? "", viewer.Folder));
        lock (_watchLock)
        {
            _watchedSha = sha256;
            _watchedSince = _clock.UtcNow;
            _lastReading = null;
        }
        sandbox.Launch(wsb);
        return Results.Json(new { started = true });
    }

    /// <summary>
    /// What the sandbox has logged so far for the file it was opened for.
    /// "starting": no log yet. "watching": the sandbox is open. "finished": it has been closed.
    /// "unavailable": no log ever arrived.
    /// </summary>
    private IResult ReadActivity(string? sha256)
    {
        if (sha256 is null || !Sha256().IsMatch(sha256)) return Results.StatusCode(StatusCodes.Status400BadRequest);
        lock (_watchLock)
        {
            if (sha256 != _watchedSha) return Results.StatusCode(StatusCodes.Status404NotFound);
            var running = sandbox.Running;
            TakeReading();
            var status = _lastReading is null
                ? (_clock.UtcNow - _watchedSince < LogDueWithin ? "starting" : "unavailable")
                : running ? "watching" : "finished";
            return Results.Json(new
            {
                status,
                seconds = _lastReading?.Seconds ?? 0,
                findings = (_lastReading?.Findings ?? []).Select(f => new { severity = f.Severity, text = f.Text }),
            });
        }
    }

    /// <summary>Reads the log if there is a usable one. A missing, oversized or garbled log leaves the last good reading in place.</summary>
    private void TakeReading()
    {
        try
        {
            var log = new FileInfo(Path.Combine(LaunchLog, "activity.json"));
            if (!log.Exists || log.Length > Activity.MaxLogBytes || log.Attributes.HasFlag(FileAttributes.ReparsePoint)) return;
            if (Activity.Summarise(File.ReadAllText(log.FullName)) is { } reading) _lastReading = reading;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            // The sandbox was writing it at that moment. The next reading gets it.
        }
    }

    private string QuarantinePath(string sha256) => Path.Combine(QuarantineFolder, sha256 + ".quarantine");

    private void CleanUp()
    {
        try
        {
            if (!sandbox.Running)
            {
                lock (_watchLock) TakeReading();
                Empty(LaunchFiles);
                EmptyDeep(LaunchLog);
            }
            if (!Directory.Exists(QuarantineFolder)) return;
            foreach (var file in Directory.GetFiles(QuarantineFolder))
            {
                if (DateTime.UtcNow - File.GetLastWriteTimeUtc(file) > KeepFilesFor) File.Delete(file);
            }
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            // Tried again in a minute.
        }
    }

    private static void Empty(string folder)
    {
        Directory.CreateDirectory(folder);
        foreach (var file in Directory.GetFiles(folder))
        {
            try { File.Delete(file); }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
        }
    }

    /// <summary>Removes everything in a folder a sandbox could write to, whatever it left there.</summary>
    private static void EmptyDeep(string folder)
    {
        Directory.CreateDirectory(folder);
        foreach (var entry in Directory.GetFileSystemEntries(folder))
        {
            try
            {
                if (File.GetAttributes(entry).HasFlag(FileAttributes.Directory)) Directory.Delete(entry, recursive: true);
                else File.Delete(entry);
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_cleanup is not null) await _cleanup.DisposeAsync();
        _cleanup = null;
        if (_app is not null) await _app.DisposeAsync();
        _app = null;
    }

    [GeneratedRegex("^[0-9a-f]{64}$")]
    private static partial Regex Sha256();
}
