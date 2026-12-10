using System.Text.RegularExpressions;

namespace MailCheckHelper;

/// <summary>Finds LibreOffice on this PC: the copy the helper fetched, or one installed the usual way.</summary>
public sealed class OfficeViewer(string dataFolder, IReadOnlyList<string> programFolders) : IOfficeViewer
{
    public static string FetchedFolder(string dataFolder) => Path.Combine(dataFolder, "viewer");

    public static OfficeViewer ForThisPc(string dataFolder) => new(dataFolder,
    [
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
    ]);

    public string? Folder
    {
        get
        {
            var candidates = new[] { FetchedFolder(dataFolder) }.Concat(programFolders.Where(f => f.Length > 0).Select(f => Path.Combine(f, "LibreOffice")));
            return candidates.FirstOrDefault(folder => File.Exists(Path.Combine(folder, "program", "soffice.exe")));
        }
    }
}

public static partial class ViewerDownload
{
    public const string Listing = "https://download.documentfoundation.org/libreoffice/stable/";
    public const string Publisher = "The Document Foundation";

    /// <summary>The highest version number among the folders the download site lists.</summary>
    public static string? LatestVersion(string listingHtml) =>
        VersionFolder().Matches(listingHtml)
            .Select(m => m.Groups[1].Value)
            .Where(v => Version.TryParse(v, out _))
            .OrderByDescending(Version.Parse)
            .FirstOrDefault();

    public static Uri MsiUrl(string version) => new($"{Listing}{version}/win/x86_64/LibreOffice_{version}_Win_x86-64.msi");

    /// <summary>
    /// Reads the two lines Windows gives for a file's signature: its status, then who signed it.
    /// Only "Valid" from the publisher passes.
    /// </summary>
    public static bool IsSignedByPublisher(string output)
    {
        var lines = output.Split('\n', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        if (lines.Length < 2 || lines[0] != "Valid") return false;
        return lines[1].Split(',', StringSplitOptions.TrimEntries).Contains("O=" + Publisher, StringComparer.Ordinal);
    }

    [GeneratedRegex("""href="(\d+\.\d+\.\d+)/?"(?=[ >])""")]
    private static partial Regex VersionFolder();
}

/// <summary>
/// Fetches LibreOffice from its publisher and unpacks it into the helper's own folder.
/// Nothing is installed into Windows: the files are only ever used inside the sandbox.
/// </summary>
public sealed class ViewerInstaller(HttpClient http, IProcessRunner runner, string dataFolder)
{
    private static readonly string[] RuntimeFiles = ["vcruntime140*.dll", "msvcp140*.dll", "concrt140.dll", "vccorlib140.dll"];

    public async Task InstallAsync(IProgress<string>? progress, CancellationToken ct)
    {
        var work = Path.Combine(dataFolder, "viewer-download");
        Remove(work);
        Directory.CreateDirectory(work);
        try
        {
            progress?.Report("Finding the newest version…");
            var version = ViewerDownload.LatestVersion(await http.GetStringAsync(ViewerDownload.Listing, ct))
                ?? throw new InvalidOperationException("The download site did not list a version.");

            var installer = Path.Combine(work, "LibreOffice.msi");
            await DownloadAsync(ViewerDownload.MsiUrl(version), installer, version, progress, ct);

            progress?.Report("Checking who signed the download…");
            // Inside single quotes PowerShell treats everything as plain text except another single quote.
            var check = $"$s = Get-AuthenticodeSignature -LiteralPath '{installer.Replace("'", "''")}'; $s.Status; $s.SignerCertificate.Subject";
            var (_, signature) = await runner.RunAsync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", check], ct);
            var seen = string.Join(" / ", signature.Split('\n', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries));
            if (!ViewerDownload.IsSignedByPublisher(signature))
                throw new InvalidOperationException($"The download's signature is not a valid one from {ViewerDownload.Publisher}, so it was not used. Windows reported: {(seen.Length > 300 ? seen[..300] : seen)}");
            progress?.Report("Signature: " + seen);

            progress?.Report("Unpacking (this takes a few minutes)…");
            var unpacked = Path.Combine(work, "unpacked");
            // "/a" unpacks the files into a folder without installing anything into Windows.
            var exitCode = await runner.RunRawAsync("msiexec.exe", $"/a \"{installer}\" /qn /norestart TARGETDIR=\"{unpacked}\"", ct);
            var program = exitCode == 0 && Directory.Exists(unpacked)
                ? Directory.EnumerateFiles(unpacked, "soffice.exe", SearchOption.AllDirectories).FirstOrDefault(f => Path.GetFileName(Path.GetDirectoryName(f)) == "program")
                : null;
            if (program is null) throw new InvalidOperationException($"Unpacking the download failed (code {exitCode}).");

            var programFolder = Path.GetDirectoryName(program)!;
            foreach (var runtime in RuntimeFilesIn(unpacked).Concat(RuntimeFilesIn(Environment.SystemDirectory, deep: false)))
            {
                var beside = Path.Combine(programFolder, Path.GetFileName(runtime));
                if (!File.Exists(beside)) File.Copy(runtime, beside);
            }

            var viewerFolder = Path.GetDirectoryName(programFolder)!;
            // Unpacking leaves a second copy of the installer behind.
            foreach (var leftover in Directory.GetFiles(viewerFolder, "*.msi")) File.Delete(leftover);

            var final = OfficeViewer.FetchedFolder(dataFolder);
            Remove(final);
            Directory.Move(viewerFolder, final);
            await File.WriteAllTextAsync(Path.Combine(final, "mail-check-version.txt"), version, ct);
            progress?.Report($"LibreOffice {version} is ready.");
        }
        finally
        {
            Remove(work);
        }
    }

    private async Task DownloadAsync(Uri url, string path, string version, IProgress<string>? progress, CancellationToken ct)
    {
        using var response = await http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct);
        response.EnsureSuccessStatusCode();
        var total = response.Content.Headers.ContentLength;
        await using var source = await response.Content.ReadAsStreamAsync(ct);
        await using var file = File.Create(path);
        var buffer = new byte[1 << 20];
        long done = 0;
        var lastShown = -1L;
        int read;
        while ((read = await source.ReadAsync(buffer, ct)) > 0)
        {
            await file.WriteAsync(buffer.AsMemory(0, read), ct);
            done += read;
            var megabytes = done >> 20;
            if (megabytes / 5 == lastShown) continue;
            lastShown = megabytes / 5;
            progress?.Report(total is > 0 ? $"Downloading LibreOffice {version}: {megabytes} of {total.Value >> 20} MB" : $"Downloading LibreOffice {version}: {megabytes} MB");
        }
    }

    private static IEnumerable<string> RuntimeFilesIn(string folder, bool deep = true)
    {
        if (!Directory.Exists(folder)) return [];
        try
        {
            return RuntimeFiles.SelectMany(pattern => Directory.EnumerateFiles(folder, pattern, deep ? SearchOption.AllDirectories : SearchOption.TopDirectoryOnly)).ToList();
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            return [];
        }
    }

    private static void Remove(string folder)
    {
        if (Directory.Exists(folder)) Directory.Delete(folder, recursive: true);
    }
}
