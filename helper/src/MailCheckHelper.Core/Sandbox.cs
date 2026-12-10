using System.Diagnostics;
using System.Text.RegularExpressions;
using System.Xml.Linq;

namespace MailCheckHelper;

/// <summary>Builds the settings file Windows Sandbox is started with.</summary>
public static partial class SandboxConfig
{
    private const string SharedFolder = @"C:\MailCheck";

    /// <summary>Types the sandbox's own browser can display.</summary>
    private static readonly HashSet<string> Viewable = new(StringComparer.OrdinalIgnoreCase)
        { ".pdf", ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".txt", ".htm", ".html" };

    /// <summary>Types the document viewer (LibreOffice) displays, with macros turned off.</summary>
    private static readonly HashSet<string> Documents = new(StringComparer.OrdinalIgnoreCase)
    {
        ".doc", ".docx", ".docm", ".dot", ".dotx", ".dotm", ".rtf", ".odt",
        ".xls", ".xlsx", ".xlsm", ".xlsb", ".xlt", ".xltx", ".xltm", ".ods", ".csv",
        ".ppt", ".pptx", ".pptm", ".pps", ".ppsx", ".ppsm", ".pot", ".potx", ".potm", ".odp",
    };

    public const string ScriptName = "start.ps1";
    private const string LogFolder = @"C:\MailCheckLog";
    private const string ViewerFolder = @"C:\MailCheckViewer";

    /// <summary>
    /// The script that runs inside the sandbox: it gives the file its name back, opens it
    /// in a viewer (or just shows it in its folder), and keeps a log of what happens.
    /// It is the same for every file. Only the three checked values on its command line change.
    /// </summary>
    public static string StartScript { get; } = ReadScript();

    private static string ReadScript()
    {
        using var stream = typeof(SandboxConfig).Assembly.GetManifestResourceStream("sandbox-start.ps1")
            ?? throw new InvalidOperationException("The sandbox script is missing from this build.");
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }

    /// <summary>"browser", "office" or "folder". Anything that is not a plain viewable type is never started.</summary>
    public static string Mode(string safeName, bool hasViewer)
    {
        var extension = Path.GetExtension(safeName);
        if (Viewable.Contains(extension)) return "browser";
        return hasViewer && Documents.Contains(extension) ? "office" : "folder";
    }

    /// <summary>
    /// The attachment's name reduced to letters, digits, dot, dash and underscore.
    /// The name comes from the email, and it ends up on a command line.
    /// </summary>
    public static string SafeName(string name)
    {
        var leaf = name[(name.LastIndexOfAny(['/', '\\']) + 1)..];
        var safe = Unsafe().Replace(leaf, "_").TrimStart('.');
        if (safe.Length > 80)
        {
            var extension = Path.GetExtension(safe);
            if (extension.Length > 12) extension = "";
            safe = safe[..(80 - extension.Length)] + extension;
        }
        return safe.Length == 0 ? "attachment" : safe;
    }

    /// <param name="hostFolder">Folder on this PC holding only the file, still under its inert name, and the script.</param>
    /// <param name="logFolder">Empty folder on this PC the sandbox may write its activity log to.</param>
    /// <param name="viewerFolder">Folder holding LibreOffice, or null.</param>
    public static string Build(string hostFolder, string logFolder, string sha256, string attachmentName, string? viewerFolder)
    {
        var name = SafeName(attachmentName);
        // A name that starts with a dash would be read as a switch on the command line.
        if (name.StartsWith('-')) name = "_" + name[1..];
        var mode = Mode(name, viewerFolder is not null);
        var folders = new XElement("MappedFolders", Shared(hostFolder, SharedFolder, readOnly: true), Shared(logFolder, LogFolder, readOnly: false));
        if (mode == "office") folders.Add(Shared(viewerFolder!, ViewerFolder, readOnly: true));

        return new XDocument(
            new XElement("Configuration",
                new XElement("Networking", "Disable"),
                new XElement("VGpu", "Disable"),
                new XElement("ClipboardRedirection", "Disable"),
                new XElement("PrinterRedirection", "Disable"),
                new XElement("AudioInput", "Disable"),
                new XElement("VideoInput", "Disable"),
                new XElement("ProtectedClient", "Enable"),
                folders,
                new XElement("LogonCommand",
                    new XElement("Command", $@"powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File {SharedFolder}\{ScriptName} -Sha {sha256} -Name {name} -Mode {mode}")))).ToString();
    }

    private static XElement Shared(string host, string inside, bool readOnly) =>
        new("MappedFolder",
            new XElement("HostFolder", host),
            new XElement("SandboxFolder", inside),
            new XElement("ReadOnly", readOnly ? "true" : "false"));

    [GeneratedRegex("[^A-Za-z0-9._-]")]
    private static partial Regex Unsafe();
}

public sealed class WindowsSandboxLauncher : ISandboxLauncher
{
    private static readonly string Program =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "WindowsSandbox.exe");
    private static readonly string[] WindowProcesses = ["WindowsSandbox", "WindowsSandboxClient", "WindowsSandboxRemoteSession"];

    public bool Available => File.Exists(Program);

    public bool Running => WindowProcesses.Any(name =>
    {
        var found = Process.GetProcessesByName(name);
        foreach (var process in found) process.Dispose();
        return found.Length > 0;
    });

    public void Launch(string wsbPath)
    {
        var start = new ProcessStartInfo(Program) { UseShellExecute = false };
        start.ArgumentList.Add(wsbPath);
        Process.Start(start)?.Dispose();
    }
}
