namespace MailCheckHelper;

public sealed record HelperOptions
{
    public const int DefaultPort = 47613;
    public const string Version = "0.2.0";

    /// <summary>The only website allowed to talk to the helper: where the add-in is published.</summary>
    public string AllowedOrigin { get; init; } = "https://joelb564.github.io";
    /// <summary>0 picks any free port (used by tests).</summary>
    public int Port { get; init; } = DefaultPort;
    public required string DataFolder { get; init; }
    public long MaxFileBytes { get; init; } = 25 * 1024 * 1024;
}

/// <summary>Status is "clean", "threat", "unavailable" or "error". Only "threat" carries a name.</summary>
public sealed record DefenderResult(string Status, string? Threat);

public interface IDefenderScanner
{
    bool Available { get; }
    Task<DefenderResult> ScanAsync(string path, CancellationToken ct);
}

public interface ISandboxLauncher
{
    /// <summary>Windows Sandbox is installed and turned on.</summary>
    bool Available { get; }
    /// <summary>A sandbox window is open. Windows allows only one at a time.</summary>
    bool Running { get; }
    void Launch(string wsbPath);
}

public interface IOfficeViewer
{
    /// <summary>Folder holding LibreOffice ("program\soffice.exe" inside it), or null if there is none on this PC.</summary>
    string? Folder { get; }
}

public interface ISecretStore
{
    string? ReadVirusTotalKey();
}

public interface IClock
{
    DateTimeOffset UtcNow { get; }
}

public sealed class SystemClock : IClock
{
    public DateTimeOffset UtcNow => DateTimeOffset.UtcNow;
}

public interface IProcessRunner
{
    Task<(int ExitCode, string Output)> RunAsync(string file, IReadOnlyList<string> arguments, CancellationToken ct);
    /// <summary>For the few Windows programs that read their command line in their own way. The caller does the quoting.</summary>
    Task<int> RunRawAsync(string file, string arguments, CancellationToken ct);
}
