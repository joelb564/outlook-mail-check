using System.Text;
using System.Text.Json;

namespace MailCheckHelper;

public sealed record ActivityFinding(string Severity, string Text);

public sealed record ActivitySummary(int Seconds, IReadOnlyList<ActivityFinding> Findings);

/// <summary>
/// Reads the log the sandbox keeps while a file is open and picks out what matters.
/// The log is written inside the sandbox, so whatever was opened there could have
/// written it too: it is treated as untrusted text and only ever read, never run.
/// </summary>
public static class Activity
{
    public const int MaxLogBytes = 512 * 1024;
    private const int MaxListed = 8;
    private const int MaxText = 300;

    private static readonly string[] ViewerNames = ["msedge.exe", "soffice.exe", "soffice.bin"];
    private static readonly string[] ViewerFolders =
    [
        @"C:\Program Files (x86)\Microsoft\Edge", @"C:\Program Files\Microsoft\Edge", @"C:\MailCheckViewer\",
    ];
    /// <summary>Places Windows and the viewers write program files to on their own.</summary>
    private static readonly string[] OrdinaryFolders =
    [
        @"\AppData\Local\Microsoft\", @"\AppData\Local\Packages\", @"\AppData\Roaming\LibreOffice\", @"\ProgramData\Microsoft\",
    ];
    /// <summary>Sites Windows, Edge and the document viewer look up by themselves, including certificate checks.</summary>
    private static readonly string[] OrdinarySites =
    [
        "microsoft.com", "windows.com", "windows.net", "windowsupdate.com", "msftconnecttest.com", "msftncsi.com", "live.com", "bing.com",
        "msn.com", "office.com", "office.net", "msedge.net", "azureedge.net", "azure.com", "skype.com", "digicert.com", "msftauth.net",
        "microsoftonline.com", "gvt1.com", "gvt2.com", "trafficmanager.net", "akamaized.net", "akadns.net", "edgekey.net", "edgesuite.net",
        "libreoffice.org", "documentfoundation.org", "lencr.org", "letsencrypt.org", "pki.goog", "globalsign.com", "sectigo.com", "usertrust.com",
        "comodoca.com", "amazontrust.com", "identrust.com", "verisign.com", "symcd.com", "entrust.net",
    ];

    private sealed record Started(int Pid, int Parent, string Name, string Path, string Command);

    public static ActivitySummary? Summarise(string log)
    {
        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(log);
        }
        catch (JsonException)
        {
            return null;
        }
        using (document)
        {
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return null;
            var findings = new List<ActivityFinding>();
            Programs(root, findings);
            Listed(findings, Strings(root, "files").Where(f => !IsOrdinaryFile(f)),
                "A new program or script file appeared: ", "new program or script files");
            Listed(findings, Strings(root, "autostarts"), "Something was set to start automatically: ", "things set to start automatically");
            var sites = Strings(root, "dns").Select(s => s.TrimEnd('.').ToLowerInvariant()).Where(IsOutsideSite).Distinct().ToList();
            if (sites.Count > 0)
            {
                var more = sites.Count > MaxListed ? $", and {sites.Count - MaxListed} more" : "";
                findings.Add(new("suspicious", "Tried to reach these sites (blocked: the sandbox has no internet): " + string.Join(", ", sites.Take(MaxListed)) + more));
            }
            var seconds = root.TryGetProperty("seconds", out var s) && s.ValueKind == JsonValueKind.Number && s.TryGetInt32(out var n) ? Math.Max(0, n) : 0;
            return new ActivitySummary(seconds, findings);
        }
    }

    private static void Programs(JsonElement root, List<ActivityFinding> findings)
    {
        var started = new List<Started>();
        if (root.TryGetProperty("processes", out var list) && list.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in list.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.Object) continue;
                if (!item.TryGetProperty("pid", out var pid) || pid.ValueKind != JsonValueKind.Number || !pid.TryGetInt32(out var id)) continue;
                var parent = item.TryGetProperty("parent", out var p) && p.ValueKind == JsonValueKind.Number && p.TryGetInt32(out var parentId) ? parentId : 0;
                started.Add(new Started(id, parent, Text(item, "name"), Text(item, "path"), Text(item, "command")));
            }
        }
        var byPid = new Dictionary<int, Started>();
        foreach (var process in started) byPid.TryAdd(process.Pid, process);

        var fromViewer = new List<string>();
        var fromUserFolder = new List<string>();
        foreach (var process in started)
        {
            if (IsViewer(process)) continue;
            if (HasViewerAbove(process, byPid))
            {
                fromViewer.Add(process.Command.Length > 0 ? $"{process.Name} ({process.Command})" : process.Name);
            }
            else if (IsUserFolder(process.Path))
            {
                fromUserFolder.Add(process.Path);
            }
        }
        Listed(findings, fromViewer, "The viewer started another program: ", "programs started by the viewer", "high");
        Listed(findings, fromUserFolder, "A program ran from a user folder: ", "programs run from a user folder");
    }

    /// <summary>The browser or document viewer itself: the right name, running from the right place.</summary>
    private static bool IsViewer(Started process)
    {
        if (process.Path.Length == 0) return ViewerNames.Contains(process.Name, StringComparer.OrdinalIgnoreCase);
        return ViewerFolders.Any(folder => process.Path.StartsWith(folder, StringComparison.OrdinalIgnoreCase));
    }

    private static bool HasViewerAbove(Started process, Dictionary<int, Started> byPid)
    {
        var current = process;
        for (var step = 0; step < 20; step++)
        {
            if (current.Parent == current.Pid || !byPid.TryGetValue(current.Parent, out var parent)) return false;
            if (IsViewer(parent) || ViewerNames.Contains(parent.Name, StringComparer.OrdinalIgnoreCase)) return true;
            current = parent;
        }
        return false;
    }

    private static bool IsUserFolder(string path) =>
        (path.StartsWith(@"C:\Users\", StringComparison.OrdinalIgnoreCase) || path.StartsWith(@"C:\ProgramData\", StringComparison.OrdinalIgnoreCase))
        && !OrdinaryFolders.Any(o => path.Contains(o, StringComparison.OrdinalIgnoreCase));

    /// <summary>Written by Windows or the viewers themselves, or the test file PowerShell makes each time it starts.</summary>
    private static bool IsOrdinaryFile(string path) =>
        OrdinaryFolders.Any(o => path.Contains(o, StringComparison.OrdinalIgnoreCase))
        || path[(path.LastIndexOf('\\') + 1)..].StartsWith("__PSScriptPolicyTest_", StringComparison.OrdinalIgnoreCase);

    private static bool IsOutsideSite(string site) =>
        site.Contains('.') && !OrdinarySites.Any(o => site == o || site.EndsWith("." + o, StringComparison.Ordinal));

    private static void Listed(List<ActivityFinding> findings, IEnumerable<string> items, string lead, string plural, string severity = "suspicious")
    {
        var all = items.Distinct().ToList();
        foreach (var item in all.Take(MaxListed)) findings.Add(new(severity, lead + item));
        if (all.Count > MaxListed) findings.Add(new(severity, $"And {all.Count - MaxListed} more {plural}."));
    }

    private static IEnumerable<string> Strings(JsonElement root, string name)
    {
        if (!root.TryGetProperty(name, out var list) || list.ValueKind != JsonValueKind.Array) yield break;
        foreach (var item in list.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String) continue;
            var text = Clean(item.GetString());
            if (text.Length > 0) yield return text;
        }
    }

    private static string Text(JsonElement item, string name) =>
        item.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? Clean(value.GetString()) : "";

    /// <summary>One line of plain text: no control characters, and not too long to show.</summary>
    private static string Clean(string? text)
    {
        if (string.IsNullOrEmpty(text)) return "";
        var builder = new StringBuilder(Math.Min(text.Length, MaxText));
        foreach (var c in text)
        {
            if (builder.Length >= MaxText) break;
            builder.Append(char.IsControl(c) || char.IsSurrogate(c) || c is '\u2028' or '\u2029' or '\u202e' ? ' ' : c);
        }
        return builder.ToString().Trim();
    }
}
