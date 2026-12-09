using System.Diagnostics;
using System.Text.RegularExpressions;
using System.Xml.Linq;

namespace MailCheckHelper;

/// <summary>Builds the settings file Windows Sandbox is started with.</summary>
public static partial class SandboxConfig
{
    private const string SharedFolder = @"C:\MailCheck";
    private const string Desktop = @"C:\Users\WDAGUtilityAccount\Desktop";

    /// <summary>Types the sandbox's own browser can display. Everything else is shown in its folder and never started.</summary>
    private static readonly HashSet<string> Viewable = new(StringComparer.OrdinalIgnoreCase)
        { ".pdf", ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".txt", ".htm", ".html" };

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

    /// <param name="hostFolder">Folder on this PC holding only the file, still under its inert name.</param>
    public static string Build(string hostFolder, string sha256, string attachmentName)
    {
        var name = SafeName(attachmentName);
        var inside = $@"{Desktop}\{name}";
        // The file gets its real name back only inside the sandbox. On this PC it stays ".quarantine".
        var copy = $@"copy /y {SharedFolder}\{sha256}.quarantine {inside}";
        var open = Viewable.Contains(Path.GetExtension(name))
            ? $"start msedge --no-first-run {inside}"
            : $"explorer.exe /select,{inside}";

        return new XDocument(
            new XElement("Configuration",
                new XElement("Networking", "Disable"),
                new XElement("VGpu", "Disable"),
                new XElement("ClipboardRedirection", "Disable"),
                new XElement("PrinterRedirection", "Disable"),
                new XElement("AudioInput", "Disable"),
                new XElement("VideoInput", "Disable"),
                new XElement("ProtectedClient", "Enable"),
                new XElement("MappedFolders",
                    new XElement("MappedFolder",
                        new XElement("HostFolder", hostFolder),
                        new XElement("SandboxFolder", SharedFolder),
                        new XElement("ReadOnly", "true"))),
                new XElement("LogonCommand",
                    new XElement("Command", $"cmd.exe /c \"{copy} & {open}\"")))).ToString();
    }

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
