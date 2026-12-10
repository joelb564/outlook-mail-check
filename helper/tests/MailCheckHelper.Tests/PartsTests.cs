using System.Net;
using System.Xml.Linq;
using MailCheckHelper;
using Xunit;

namespace MailCheckHelper.Tests;

public sealed class SandboxConfigTests
{
    private static readonly string Sha = new('a', 64);

    private static XDocument Config(string name, string? viewer = null) =>
        XDocument.Parse(SandboxConfig.Build(@"C:\data\launch\files", @"C:\data\launch\log", Sha, name, viewer));

    private static string Command(string name, string? viewer = null) => Config(name, viewer).Descendants("Command").Single().Value;

    [Fact]
    public void Locks_the_sandbox_down()
    {
        var doc = Config("a.pdf");
        string Value(string element) => doc.Descendants(element).Single().Value;
        Assert.Equal("Disable", Value("Networking"));
        Assert.Equal("Disable", Value("ClipboardRedirection"));
        Assert.Equal("Disable", Value("PrinterRedirection"));
        Assert.Equal("Disable", Value("AudioInput"));
        Assert.Equal("Disable", Value("VideoInput"));
        Assert.Equal("Disable", Value("VGpu"));
        Assert.Equal("Enable", Value("ProtectedClient"));
    }

    [Fact]
    public void Shares_the_file_read_only_and_only_the_log_folder_for_writing()
    {
        var folders = Config("a.pdf").Descendants("MappedFolder")
            .Select(f => (Host: f.Element("HostFolder")!.Value, Inside: f.Element("SandboxFolder")!.Value, ReadOnly: f.Element("ReadOnly")!.Value)).ToList();
        Assert.Equal([(@"C:\data\launch\files", @"C:\MailCheck", "true"), (@"C:\data\launch\log", @"C:\MailCheckLog", "false")], folders);
    }

    [Fact]
    public void Shares_the_document_viewer_read_only_when_a_document_needs_it()
    {
        var folders = Config("report.docx", @"C:\data\viewer").Descendants("MappedFolder").ToList();
        Assert.Equal(3, folders.Count);
        var viewer = folders.Single(f => f.Element("HostFolder")!.Value == @"C:\data\viewer");
        Assert.Equal(@"C:\MailCheckViewer", viewer.Element("SandboxFolder")!.Value);
        Assert.Equal("true", viewer.Element("ReadOnly")!.Value);
    }

    [Fact]
    public void Does_not_share_the_viewer_for_files_that_do_not_need_it() =>
        Assert.Equal(2, Config("a.pdf", @"C:\data\viewer").Descendants("MappedFolder").Count());

    [Fact]
    public void Starts_the_fixed_script_and_gives_the_file_its_name_back_only_inside_the_sandbox()
    {
        Assert.Equal(
            $@"powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File C:\MailCheck\start.ps1 -Sha {Sha} -Name Invoice.pdf -Mode browser",
            Command("Invoice.pdf"));
    }

    [Theory]
    [InlineData("Invoice.pdf")]
    [InlineData("photo.JPG")]
    [InlineData("page.html")]
    [InlineData("notes.txt")]
    public void Opens_viewable_files_in_the_sandbox_browser(string name) => Assert.EndsWith("-Mode browser", Command(name, @"C:\data\viewer"));

    [Theory]
    [InlineData("report.docx")]
    [InlineData("macro.docm")]
    [InlineData("old.DOC")]
    [InlineData("sheet.xlsx")]
    [InlineData("sheet.xlsb")]
    [InlineData("slides.pptx")]
    [InlineData("letter.rtf")]
    [InlineData("notes.odt")]
    public void Opens_office_documents_in_the_document_viewer(string name) => Assert.EndsWith("-Mode office", Command(name, @"C:\data\viewer"));

    [Theory]
    [InlineData("report.docx")]
    [InlineData("sheet.xlsx")]
    public void Shows_the_folder_for_documents_when_no_viewer_has_been_added(string name) => Assert.EndsWith("-Mode folder", Command(name));

    [Theory]
    [InlineData("setup.exe")]
    [InlineData("run.js")]
    [InlineData("invoice.pdf.scr")]
    [InlineData("shortcut.lnk")]
    [InlineData("noextension")]
    public void Never_starts_anything_else_and_shows_the_folder_instead(string name) => Assert.EndsWith("-Mode folder", Command(name, @"C:\data\viewer"));

    [Theory]
    [InlineData("a&calc.exe \"x\".pdf", "a_calc.exe__x_.pdf")]
    [InlineData("..\\..\\Windows\\evil.pdf", "evil.pdf")]
    [InlineData("%COMSPEC% ^| x.pdf", "_COMSPEC_____x.pdf")]
    [InlineData("наклейка.pdf", "________.pdf")]
    [InlineData("-Mode office.pdf", "-Mode_office.pdf")]
    [InlineData("", "attachment")]
    [InlineData("...", "attachment")]
    public void Strips_anything_from_the_name_that_a_command_line_could_act_on(string name, string expected)
    {
        Assert.Equal(expected, SandboxConfig.SafeName(name));
        Assert.Matches(@"^[A-Za-z0-9 :\\._-]+$", Command(name));
    }

    [Fact]
    public void A_name_that_starts_with_a_dash_cannot_pass_as_a_switch() =>
        Assert.Contains("-Name _Seconds -Mode", Command("-Seconds"));

    [Fact]
    public void Keeps_a_very_long_name_short_but_keeps_its_ending()
    {
        var safe = SandboxConfig.SafeName(new string('a', 300) + ".pdf");
        Assert.True(safe.Length <= 80);
        Assert.EndsWith(".pdf", safe);
    }

    [Fact]
    public void The_script_turns_macros_off_and_checks_what_it_is_given()
    {
        var script = SandboxConfig.StartScript;
        Assert.Contains("DisableMacrosExecution", script);
        Assert.Contains("ValidatePattern('^[0-9a-f]{64}$')", script);
        Assert.Contains("ValidatePattern('^[A-Za-z0-9._-]{1,80}$')", script);
        Assert.DoesNotContain("Invoke-Expression", script);
        Assert.DoesNotContain("iex ", script);
    }
}

public sealed class DefenderOutputTests
{
    [Fact]
    public void Exit_code_zero_is_clean() =>
        Assert.Equal(new DefenderResult("clean", null), DefenderScanner.Interpret(0, "Scan starting...\nScan finished.\nScanning C:\\x found no threats."));

    [Fact]
    public void Exit_code_two_names_the_threat()
    {
        const string output = "Scan starting...\r\nScan finished.\r\nScanning C:\\q\\a.quarantine found 1 threats.\r\n\r\n<===========================LIST OF DETECTED THREATS==========================>\r\n----------------------------- Threat information ------------------------------\r\nThreat                  : Virus:DOS/EICAR_Test_File\r\nResources               : 1 total\r\n    file                : C:\\q\\a.quarantine\r\n";
        Assert.Equal(new DefenderResult("threat", "Virus:DOS/EICAR_Test_File"), DefenderScanner.Interpret(2, output));
    }

    [Fact]
    public void Exit_code_two_without_a_name_is_still_a_threat() =>
        Assert.Equal(new DefenderResult("threat", null), DefenderScanner.Interpret(2, "garbled"));

    [Fact]
    public void Any_other_exit_code_is_an_error_not_a_pass() =>
        Assert.Equal("error", DefenderScanner.Interpret(-2147024891, "access denied").Status);

    [Fact]
    public async Task Runs_a_scan_of_one_file_without_removing_it()
    {
        var runner = new RecordingRunner(2, "Threat                  : Trojan:Win32/Test\n");
        var scanner = new DefenderScanner(runner, @"C:\Program Files\Windows Defender\MpCmdRun.exe", exists: _ => true);
        var result = await scanner.ScanAsync(@"C:\data\quarantine\abc.quarantine", CancellationToken.None);
        Assert.Equal("threat", result.Status);
        Assert.Equal(@"C:\Program Files\Windows Defender\MpCmdRun.exe", runner.File);
        Assert.Equal(["-Scan", "-ScanType", "3", "-File", @"C:\data\quarantine\abc.quarantine", "-DisableRemediation"], runner.Arguments);
    }

    [Fact]
    public void Is_unavailable_when_the_scanner_program_is_missing() =>
        Assert.False(new DefenderScanner(new RecordingRunner(0, ""), @"C:\nope.exe", exists: _ => false).Available);

    private sealed class RecordingRunner(int exitCode, string output) : IProcessRunner
    {
        public Task<int> RunRawAsync(string file, string arguments, CancellationToken ct) => Task.FromResult(exitCode);
        public string? File { get; private set; }
        public IReadOnlyList<string>? Arguments { get; private set; }
        public Task<(int ExitCode, string Output)> RunAsync(string file, IReadOnlyList<string> arguments, CancellationToken ct)
        {
            File = file;
            Arguments = arguments;
            return Task.FromResult((exitCode, output));
        }
    }
}

public sealed class VirusTotalClientTests
{
    private readonly FakeVirusTotalServer _server = new();
    private readonly FakeSecrets _secrets = new() { Key = "my-key" };
    private readonly FakeClock _clock = new();
    private VirusTotalClient Client() => new(new HttpClient(_server), _secrets, _clock);
    private static string Hash(char c) => new(c, 64);
    private const string Stats = """{"data":{"attributes":{"last_analysis_stats":{"malicious":3,"suspicious":1,"harmless":60,"undetected":6}}}}""";

    [Fact]
    public async Task Sends_only_the_fingerprint_or_site_name_with_the_users_key()
    {
        await Client().LookupAsync([Hash('a')], ["example.com"], CancellationToken.None);
        Assert.Equal(["https://www.virustotal.com/api/v3/files/" + Hash('a'), "https://www.virustotal.com/api/v3/domains/example.com"], _server.Requests.Select(r => r.RequestUri!.ToString()));
        Assert.All(_server.Requests, r => Assert.Equal("my-key", r.Headers.GetValues("x-apikey").Single()));
        Assert.All(_server.Requests, r => Assert.Equal(HttpMethod.Get, r.Method));
        Assert.All(_server.Requests, r => Assert.Null(r.Content));
    }

    [Fact]
    public async Task Reads_the_engine_counts()
    {
        _server.Bodies["/api/v3/domains/example.com"] = Stats;
        var result = (await Client().LookupAsync([], ["example.com"], CancellationToken.None)).Results.Single();
        Assert.Equal(new LookupResult("domain", "example.com", "found", 3, 1, 70), result);
    }

    [Fact]
    public async Task Stops_at_four_lookups_a_minute_and_says_which_were_skipped()
    {
        var hashes = new[] { Hash('a'), Hash('b'), Hash('c'), Hash('d'), Hash('e') };
        var client = Client();
        var first = await client.LookupAsync(hashes, ["example.com"], CancellationToken.None);
        Assert.Equal(4, _server.Requests.Count);
        Assert.Equal(["unknown", "unknown", "unknown", "unknown", "not-checked", "not-checked"], first.Results.Select(r => r.Status));

        _clock.Now += TimeSpan.FromSeconds(61);
        var second = await client.LookupAsync(hashes, ["example.com"], CancellationToken.None);
        Assert.Equal(6, _server.Requests.Count);
        Assert.All(second.Results, r => Assert.Equal("unknown", r.Status));
    }

    [Fact]
    public async Task Remembers_answers_so_the_same_question_is_not_asked_twice()
    {
        var client = Client();
        await client.LookupAsync([Hash('a')], [], CancellationToken.None);
        await client.LookupAsync([Hash('a')], [], CancellationToken.None);
        Assert.Single(_server.Requests);
    }

    [Theory]
    [InlineData("../../users/me")]
    [InlineData("example.com/path")]
    [InlineData("exa mple.com")]
    [InlineData("")]
    public async Task Will_not_send_anything_that_is_not_a_plain_site_name(string domain)
    {
        var result = (await Client().LookupAsync([], [domain], CancellationToken.None)).Results.Single();
        Assert.Equal("not-checked", result.Status);
        Assert.Empty(_server.Requests);
    }

    [Fact]
    public async Task Will_not_send_anything_that_is_not_a_fingerprint()
    {
        var result = (await Client().LookupAsync(["not-a-hash"], [], CancellationToken.None)).Results.Single();
        Assert.Equal("not-checked", result.Status);
        Assert.Empty(_server.Requests);
    }

    [Fact]
    public async Task A_refused_key_is_an_error_not_an_all_clear()
    {
        var handler = new StatusHandler(HttpStatusCode.Unauthorized);
        var client = new VirusTotalClient(new HttpClient(handler), _secrets, _clock);
        Assert.Equal("error", (await client.LookupAsync([Hash('a')], [], CancellationToken.None)).Results.Single().Status);
    }

    private sealed class StatusHandler(HttpStatusCode status) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
            Task.FromResult(new HttpResponseMessage(status) { Content = new StringContent("{}") });
    }
}
