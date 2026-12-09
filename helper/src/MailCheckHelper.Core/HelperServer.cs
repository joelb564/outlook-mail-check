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
public sealed partial class HelperServer(HelperOptions options, IDefenderScanner defender, ISandboxLauncher sandbox, VirusTotalClient lookups) : IAsyncDisposable
{
    private static readonly TimeSpan KeepFilesFor = TimeSpan.FromHours(1);
    private WebApplication? _app;
    private Timer? _cleanup;

    private string QuarantineFolder => Path.Combine(options.DataFolder, "quarantine");
    private string LaunchFolder => Path.Combine(options.DataFolder, "launch");
    private string LaunchFiles => Path.Combine(LaunchFolder, "files");

    public int Port { get; private set; }

    public async Task StartAsync()
    {
        Empty(QuarantineFolder);
        if (!sandbox.Running) Empty(LaunchFiles);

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
        }));
        app.MapPost("/scan", ScanAsync);
        app.MapPost("/lookup", async (LookupRequest request, CancellationToken ct) =>
            Results.Json(await lookups.LookupAsync(request.Hashes ?? [], request.Domains ?? [], ct)));
        app.MapPost("/open-safely", OpenSafely);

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
        File.Copy(source, Path.Combine(LaunchFiles, sha256 + ".quarantine"), overwrite: true);
        var wsb = Path.Combine(LaunchFolder, "open.wsb");
        File.WriteAllText(wsb, SandboxConfig.Build(LaunchFiles, sha256, name ?? ""));
        sandbox.Launch(wsb);
        return Results.Json(new { started = true });
    }

    private string QuarantinePath(string sha256) => Path.Combine(QuarantineFolder, sha256 + ".quarantine");

    private void CleanUp()
    {
        try
        {
            if (!sandbox.Running) Empty(LaunchFiles);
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
