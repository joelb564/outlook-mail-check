using MailCheckHelper;
using Xunit;

namespace MailCheckHelper.Tests;

public sealed class ActivityTests
{
    private const string Edge = @"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe";

    private static string Log(string processes = "", string files = "", string autostarts = "", string dns = "", int seconds = 60) =>
        $$"""{"version":1,"mode":"browser","seconds":{{seconds}},"processes":[{{processes}}],"files":[{{files}}],"autostarts":[{{autostarts}}],"dns":[{{dns}}]}""";

    private static string Process(int pid, int parent, string name, string path, string command = "") =>
        $$"""{"pid":{{pid}},"parent":{{parent}},"name":"{{name}}","path":"{{path}}","command":"{{command}}"}""";

    [Fact]
    public void A_quiet_run_has_no_findings_and_says_how_long_it_watched()
    {
        var summary = Activity.Summarise(Log(Process(10, 1, "msedge.exe", Edge) + "," + Process(11, 10, "msedge.exe", Edge, "--type=renderer"), seconds: 95))!;
        Assert.Empty(summary.Findings);
        Assert.Equal(95, summary.Seconds);
    }

    [Fact]
    public void Flags_a_program_started_by_the_browser()
    {
        var summary = Activity.Summarise(Log(
            Process(10, 1, "msedge.exe", Edge) + "," +
            Process(20, 10, "powershell.exe", @"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "powershell -enc AAAA")))!;
        var finding = Assert.Single(summary.Findings);
        Assert.Equal("high", finding.Severity);
        Assert.Equal("The viewer started another program: powershell.exe (powershell -enc AAAA)", finding.Text);
    }

    [Fact]
    public void Flags_a_program_started_further_down_the_chain()
    {
        var summary = Activity.Summarise(Log(
            Process(10, 1, "soffice.bin", @"C:\\MailCheckViewer\\program\\soffice.bin") + "," +
            Process(20, 10, "cmd.exe", @"C:\\Windows\\System32\\cmd.exe", "cmd /c x") + "," +
            Process(30, 20, "certutil.exe", @"C:\\Windows\\System32\\certutil.exe", "certutil -urlcache")))!;
        Assert.Equal(2, summary.Findings.Count);
        Assert.All(summary.Findings, f => Assert.Equal("high", f.Severity));
    }

    [Fact]
    public void Does_not_flag_the_viewers_own_processes()
    {
        var summary = Activity.Summarise(Log(
            Process(10, 1, "soffice.exe", @"C:\\MailCheckViewer\\program\\soffice.exe") + "," +
            Process(11, 10, "soffice.bin", @"C:\\MailCheckViewer\\program\\soffice.bin") + "," +
            Process(12, 1, "msedge.exe", Edge) + "," +
            Process(13, 12, "identity_helper.exe", @"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\130.0\\identity_helper.exe") + "," +
            Process(14, 1, "svchost.exe", @"C:\\Windows\\System32\\svchost.exe")))!;
        Assert.Empty(summary.Findings);
    }

    [Fact]
    public void Flags_a_program_that_borrows_the_browsers_name()
    {
        var summary = Activity.Summarise(Log(
            Process(10, 1, "msedge.exe", Edge) + "," +
            Process(20, 10, "msedge.exe", @"C:\\Users\\WDAGUtilityAccount\\AppData\\Local\\Temp\\msedge.exe")))!;
        Assert.Contains(summary.Findings, f => f.Severity == "high" && f.Text.Contains("msedge.exe"));
    }

    [Fact]
    public void Flags_a_program_running_from_the_user_folder_but_not_windows_own()
    {
        var summary = Activity.Summarise(Log(
            Process(40, 1, "update.exe", @"C:\\Users\\WDAGUtilityAccount\\Downloads\\update.exe") + "," +
            Process(41, 1, "OneDrive.exe", @"C:\\Users\\WDAGUtilityAccount\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe")))!;
        var finding = Assert.Single(summary.Findings);
        Assert.Equal("suspicious", finding.Severity);
        Assert.Equal(@"A program ran from a user folder: C:\Users\WDAGUtilityAccount\Downloads\update.exe", finding.Text);
    }

    [Fact]
    public void Flags_new_program_files_but_not_the_ones_windows_and_the_viewers_make()
    {
        var summary = Activity.Summarise(Log(files:
            """
            "C:\\Users\\WDAGUtilityAccount\\AppData\\Local\\Temp\\a.exe",
            "C:\\Users\\WDAGUtilityAccount\\AppData\\Local\\Microsoft\\Edge\\User Data\\x.js",
            "C:\\Users\\WDAGUtilityAccount\\AppData\\Local\\Packages\\p\\y.dll",
            "C:\\ProgramData\\Microsoft\\Windows\\z.dll",
            "C:\\Users\\WDAGUtilityAccount\\AppData\\Local\\Temp\\__PSScriptPolicyTest_2gg3s53p.z3e.ps1",
            "C:\\Users\\WDAGUtilityAccount\\AppData\\Roaming\\LibreOffice\\4\\user\\q.js"
            """))!;
        var finding = Assert.Single(summary.Findings);
        Assert.Equal("suspicious", finding.Severity);
        Assert.Equal(@"A new program or script file appeared: C:\Users\WDAGUtilityAccount\AppData\Local\Temp\a.exe", finding.Text);
    }

    [Fact]
    public void Flags_something_set_to_start_automatically()
    {
        var summary = Activity.Summarise(Log(autostarts: "\"Run: Updater = C:\\\\Users\\\\x\\\\u.exe\""))!;
        var finding = Assert.Single(summary.Findings);
        Assert.Equal("suspicious", finding.Severity);
        Assert.Equal(@"Something was set to start automatically: Run: Updater = C:\Users\x\u.exe", finding.Text);
    }

    [Fact]
    public void Lists_sites_it_tried_to_reach_without_windows_own()
    {
        var summary = Activity.Summarise(Log(dns: "\"evil.example\",\"edge.microsoft.com\",\"www.msftconnecttest.com\",\"cdn.bad.test\",\"wpad\",\"EVIL.example\",\"update.libreoffice.org\",\"x1.c.lencr.org\""))!;
        var finding = Assert.Single(summary.Findings);
        Assert.Equal("suspicious", finding.Severity);
        Assert.Equal("Tried to reach these sites (blocked: the sandbox has no internet): evil.example, cdn.bad.test", finding.Text);
    }

    [Fact]
    public void Keeps_a_long_list_short()
    {
        var files = string.Join(",", Enumerable.Range(0, 30).Select(i => $"\"C:\\\\Users\\\\u\\\\Desktop\\\\f{i}.exe\""));
        var summary = Activity.Summarise(Log(files: files))!;
        Assert.Equal(9, summary.Findings.Count);
        Assert.Equal("And 22 more new program or script files.", summary.Findings[^1].Text);
    }

    [Fact]
    public void Removes_control_characters_and_shortens_long_text()
    {
        var summary = Activity.Summarise(Log(
            Process(10, 1, "msedge.exe", Edge) + "," +
            Process(20, 10, "cmd.exe", @"C:\\Windows\\System32\\cmd.exe", "a\\u0007\\u001b[31mb\\n" + new string('x', 2000))))!;
        var text = Assert.Single(summary.Findings).Text;
        Assert.DoesNotContain(text, c => char.IsControl(c));
        Assert.True(text.Length <= 400);
    }

    [Theory]
    [InlineData("")]
    [InlineData("not json")]
    [InlineData("[1,2,3]")]
    [InlineData("{\"version\":1,\"processes\":\"no\"}")]
    [InlineData("{\"processes\":[{\"pid\":\"x\"},5,null],\"files\":[1,{}],\"dns\":[null]}")]
    public void Survives_a_log_that_is_not_what_it_expects(string log)
    {
        var summary = Activity.Summarise(log);
        if (summary is not null) Assert.Empty(summary.Findings);
    }

    [Fact]
    public void A_process_that_names_itself_as_its_own_parent_does_not_hang_it()
    {
        var summary = Activity.Summarise(Log(Process(10, 10, "x.exe", @"C:\\Windows\\x.exe") + "," + Process(11, 12, "a.exe", @"C:\\Windows\\a.exe") + "," + Process(12, 11, "b.exe", @"C:\\Windows\\b.exe")));
        Assert.NotNull(summary);
    }
}
