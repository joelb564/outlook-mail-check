using System.Diagnostics;
using System.Text.RegularExpressions;

namespace MailCheckHelper;

public sealed class ProcessRunner : IProcessRunner
{
    public async Task<(int ExitCode, string Output)> RunAsync(string file, IReadOnlyList<string> arguments, CancellationToken ct)
    {
        var start = new ProcessStartInfo(file) { RedirectStandardOutput = true, UseShellExecute = false, CreateNoWindow = true };
        // A module path inherited from a newer PowerShell stops Windows' own PowerShell loading its commands.
        start.Environment.Remove("PSModulePath");
        foreach (var argument in arguments) start.ArgumentList.Add(argument);
        using var process = Process.Start(start) ?? throw new InvalidOperationException("Could not start " + file);
        var output = await process.StandardOutput.ReadToEndAsync(ct);
        await process.WaitForExitAsync(ct);
        return (process.ExitCode, output);
    }

    public async Task<int> RunRawAsync(string file, string arguments, CancellationToken ct)
    {
        var start = new ProcessStartInfo(file, arguments) { UseShellExecute = false, CreateNoWindow = true };
        using var process = Process.Start(start) ?? throw new InvalidOperationException("Could not start " + file);
        await process.WaitForExitAsync(ct);
        return process.ExitCode;
    }
}

/// <summary>Asks Microsoft Defender to scan one file, using the command-line scanner that ships with Windows.</summary>
public sealed partial class DefenderScanner(IProcessRunner runner, string scannerPath, Func<string, bool> exists) : IDefenderScanner
{
    public static string DefaultPath =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Windows Defender", "MpCmdRun.exe");

    public bool Available => exists(scannerPath);

    public async Task<DefenderResult> ScanAsync(string path, CancellationToken ct)
    {
        if (!Available) return new DefenderResult("unavailable", null);
        try
        {
            // -DisableRemediation: report only. The helper removes its own copy later.
            var (exitCode, output) = await runner.RunAsync(scannerPath, ["-Scan", "-ScanType", "3", "-File", path, "-DisableRemediation"], ct);
            return Interpret(exitCode, output);
        }
        catch (Exception error) when (error is not OperationCanceledException)
        {
            return new DefenderResult("error", null);
        }
    }

    /// <summary>0 means nothing found, 2 means a threat was found. Anything else is a failed scan, never a pass.</summary>
    public static DefenderResult Interpret(int exitCode, string output) => exitCode switch
    {
        0 => new DefenderResult("clean", null),
        2 => new DefenderResult("threat", ThreatLine().Match(output) is { Success: true } m ? m.Groups[1].Value.Trim() : null),
        _ => new DefenderResult("error", null),
    };

    [GeneratedRegex(@"^Threat\s*:\s*(.+?)\s*$", RegexOptions.Multiline)]
    private static partial Regex ThreatLine();
}
