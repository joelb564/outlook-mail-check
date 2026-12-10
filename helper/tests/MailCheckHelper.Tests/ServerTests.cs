using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using MailCheckHelper;
using Xunit;

namespace MailCheckHelper.Tests;

public sealed class ServerTests : IAsyncLifetime
{
    private const string Origin = "https://joelb564.github.io";
    private readonly TempFolder _folder = new();
    private readonly FakeDefender _defender = new();
    private readonly FakeSandbox _sandbox = new();
    private readonly FakeSecrets _secrets = new();
    private readonly FakeViewer _viewer = new();
    private readonly FakeClock _clock = new();
    private readonly FakeVirusTotalServer _virusTotal = new();
    private HelperServer _server = null!;
    private HttpClient _http = null!;

    public async Task InitializeAsync()
    {
        var options = new HelperOptions { AllowedOrigin = Origin, Port = 0, DataFolder = _folder.Path, MaxFileBytes = 1024 };
        var lookups = new VirusTotalClient(new HttpClient(_virusTotal), _secrets, new FakeClock());
        _server = new HelperServer(options, _defender, _sandbox, lookups, _viewer, _clock);
        await _server.StartAsync();
        _http = new HttpClient { BaseAddress = new Uri($"http://127.0.0.1:{_server.Port}") };
    }

    public async Task DisposeAsync()
    {
        _http.Dispose();
        await _server.DisposeAsync();
        _folder.Dispose();
    }

    private HttpRequestMessage Request(HttpMethod method, string path, string? origin = Origin, HttpContent? content = null)
    {
        var request = new HttpRequestMessage(method, path) { Content = content };
        if (origin is not null) request.Headers.Add("Origin", origin);
        return request;
    }

    private static string Sha256(byte[] bytes) => Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();

    private async Task<string> Scan(byte[] bytes)
    {
        var response = await _http.SendAsync(Request(HttpMethod.Post, "/scan", content: new ByteArrayContent(bytes)));
        response.EnsureSuccessStatusCode();
        return (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("sha256").GetString()!;
    }

    [Fact]
    public async Task Refuses_a_request_with_no_origin()
    {
        var response = await _http.SendAsync(Request(HttpMethod.Get, "/health", origin: null));
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Theory]
    [InlineData("https://evil.example")]
    [InlineData("https://joelb564.github.io.evil.example")]
    [InlineData("http://joelb564.github.io")]
    [InlineData("null")]
    public async Task Refuses_any_other_website(string origin)
    {
        var response = await _http.SendAsync(Request(HttpMethod.Get, "/health", origin));
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.False(response.Headers.Contains("Access-Control-Allow-Origin"));
    }

    [Fact]
    public async Task Refuses_a_request_addressed_to_another_host_name()
    {
        var request = Request(HttpMethod.Get, "/health");
        request.Headers.Host = "evil.example";
        Assert.Equal(HttpStatusCode.Forbidden, (await _http.SendAsync(request)).StatusCode);
    }

    [Fact]
    public async Task Answers_the_add_in_with_its_status()
    {
        var response = await _http.SendAsync(Request(HttpMethod.Get, "/health"));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(Origin, response.Headers.GetValues("Access-Control-Allow-Origin").Single());
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("mail-check-helper", body.GetProperty("name").GetString());
        Assert.True(body.GetProperty("defender").GetBoolean());
        Assert.Equal("ready", body.GetProperty("sandbox").GetString());
        Assert.False(body.GetProperty("virusTotal").GetBoolean());
    }

    [Fact]
    public async Task Reports_the_sandbox_state()
    {
        _sandbox.Running = true;
        var running = await (await _http.SendAsync(Request(HttpMethod.Get, "/health"))).Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("running", running.GetProperty("sandbox").GetString());
        _sandbox.Available = false;
        var missing = await (await _http.SendAsync(Request(HttpMethod.Get, "/health"))).Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("not-enabled", missing.GetProperty("sandbox").GetString());
    }

    [Fact]
    public async Task Answers_the_browsers_permission_check()
    {
        var request = Request(HttpMethod.Options, "/scan");
        request.Headers.Add("Access-Control-Request-Method", "POST");
        request.Headers.Add("Access-Control-Request-Private-Network", "true");
        var response = await _http.SendAsync(request);
        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Equal(Origin, response.Headers.GetValues("Access-Control-Allow-Origin").Single());
        Assert.Equal("true", response.Headers.GetValues("Access-Control-Allow-Private-Network").Single());
        Assert.Contains("POST", response.Headers.GetValues("Access-Control-Allow-Methods").Single());
    }

    [Fact]
    public async Task Scan_keeps_the_file_under_a_name_nothing_will_open_and_returns_the_result()
    {
        var bytes = Encoding.ASCII.GetBytes("hello attachment");
        _defender.Result = new DefenderResult("threat", "Virus:DOS/EICAR_Test_File");
        var response = await _http.SendAsync(Request(HttpMethod.Post, "/scan", content: new ByteArrayContent(bytes)));
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();

        Assert.Equal(Sha256(bytes), body.GetProperty("sha256").GetString());
        Assert.Equal("threat", body.GetProperty("defender").GetProperty("status").GetString());
        Assert.Equal("Virus:DOS/EICAR_Test_File", body.GetProperty("defender").GetProperty("threat").GetString());
        var stored = Path.Combine(_folder.Path, "quarantine", Sha256(bytes) + ".quarantine");
        Assert.Equal(bytes, await File.ReadAllBytesAsync(stored));
        Assert.Equal([stored], _defender.Scanned);
    }

    [Fact]
    public async Task Scan_counts_a_file_that_defender_removed_mid_scan_as_a_threat()
    {
        _defender.RemovesTheFile = true;
        _defender.Result = new DefenderResult("error", null);
        var response = await _http.SendAsync(Request(HttpMethod.Post, "/scan", content: new ByteArrayContent([4, 5, 6])));
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("threat", body.GetProperty("defender").GetProperty("status").GetString());
    }

    [Fact]
    public async Task Scan_refuses_a_file_over_the_size_limit()
    {
        var response = await _http.SendAsync(Request(HttpMethod.Post, "/scan", content: new ByteArrayContent(new byte[2000])));
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, response.StatusCode);
        Assert.Empty(Directory.Exists(Path.Combine(_folder.Path, "quarantine")) ? Directory.GetFiles(Path.Combine(_folder.Path, "quarantine")) : []);
    }

    [Fact]
    public async Task Scan_says_so_when_defender_is_missing()
    {
        _defender.Available = false;
        var response = await _http.SendAsync(Request(HttpMethod.Post, "/scan", content: new ByteArrayContent([1, 2, 3])));
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("unavailable", body.GetProperty("defender").GetProperty("status").GetString());
        Assert.Empty(_defender.Scanned);
    }

    [Fact]
    public async Task Open_safely_starts_the_sandbox_with_a_locked_down_configuration()
    {
        var bytes = Encoding.ASCII.GetBytes("%PDF-1.4 test");
        var sha = await Scan(bytes);
        var response = await _http.SendAsync(Request(HttpMethod.Post, $"/open-safely?sha256={sha}&name=Invoice%20March.pdf"));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var wsbPath = Assert.Single(_sandbox.Launched);
        var wsb = await File.ReadAllTextAsync(wsbPath);
        Assert.Contains("<Networking>Disable</Networking>", wsb);
        Assert.Contains("<ClipboardRedirection>Disable</ClipboardRedirection>", wsb);
        Assert.Contains("<ReadOnly>true</ReadOnly>", wsb);
        var shared = Directory.GetFiles(Path.Combine(_folder.Path, "launch", "files"));
        Assert.Equal([sha + ".quarantine", "start.ps1"], shared.Select(Path.GetFileName).Order());
        Assert.Equal(SandboxConfig.StartScript, await File.ReadAllTextAsync(Path.Combine(_folder.Path, "launch", "files", "start.ps1")));
        Assert.Contains("-Name Invoice_March.pdf -Mode browser", wsb);
    }

    private string LogFile => Path.Combine(_folder.Path, "launch", "log", "activity.json");

    private async Task<(HttpStatusCode Code, JsonElement Body)> Activity(string sha)
    {
        var response = await _http.SendAsync(Request(HttpMethod.Get, $"/activity?sha256={sha}"));
        return (response.StatusCode, response.IsSuccessStatusCode ? await response.Content.ReadFromJsonAsync<JsonElement>() : default);
    }

    private const string SuspiciousLog = """{"version":1,"seconds":42,"processes":[],"files":["C:\\Users\\u\\Desktop\\drop.exe"],"autostarts":[],"dns":[]}""";

    [Fact]
    public async Task Open_safely_uses_the_document_viewer_for_office_files_when_one_is_there()
    {
        _viewer.Folder = @"C:\viewer";
        var sha = await Scan([1, 2, 3]);
        await _http.SendAsync(Request(HttpMethod.Post, $"/open-safely?sha256={sha}&name=report.docx"));
        var wsb = await File.ReadAllTextAsync(Assert.Single(_sandbox.Launched));
        Assert.Contains(@"<HostFolder>C:\viewer</HostFolder>", wsb);
        Assert.Contains("-Mode office", wsb);
    }

    [Fact]
    public async Task Health_says_whether_a_document_viewer_is_there()
    {
        async Task<bool> Viewer() => (await (await _http.SendAsync(Request(HttpMethod.Get, "/health"))).Content.ReadFromJsonAsync<JsonElement>()).GetProperty("viewer").GetBoolean();
        Assert.False(await Viewer());
        _viewer.Folder = @"C:\viewer";
        Assert.True(await Viewer());
    }

    [Fact]
    public async Task Activity_is_only_given_for_the_file_that_was_opened()
    {
        var sha = await Scan([1, 2, 3]);
        Assert.Equal(HttpStatusCode.NotFound, (await Activity(sha)).Code);
        Assert.Equal(HttpStatusCode.BadRequest, (await Activity("nonsense")).Code);
        await _http.SendAsync(Request(HttpMethod.Post, $"/open-safely?sha256={sha}&name=a.pdf"));
        Assert.Equal(HttpStatusCode.OK, (await Activity(sha)).Code);
        Assert.Equal(HttpStatusCode.NotFound, (await Activity(new string('b', 64))).Code);
    }

    [Fact]
    public async Task Activity_follows_the_sandbox_from_starting_to_finished()
    {
        var sha = await Scan([1, 2, 3]);
        await _http.SendAsync(Request(HttpMethod.Post, $"/open-safely?sha256={sha}&name=a.pdf"));
        Assert.Equal("starting", (await Activity(sha)).Body.GetProperty("status").GetString());

        _sandbox.Running = true;
        await File.WriteAllTextAsync(LogFile, SuspiciousLog);
        var watching = (await Activity(sha)).Body;
        Assert.Equal("watching", watching.GetProperty("status").GetString());
        Assert.Equal(42, watching.GetProperty("seconds").GetInt32());
        var finding = Assert.Single(watching.GetProperty("findings").EnumerateArray());
        Assert.Equal("suspicious", finding.GetProperty("severity").GetString());
        Assert.Contains("drop.exe", finding.GetProperty("text").GetString());

        _sandbox.Running = false;
        var finished = (await Activity(sha)).Body;
        Assert.Equal("finished", finished.GetProperty("status").GetString());
        Assert.Single(finished.GetProperty("findings").EnumerateArray());
    }

    [Fact]
    public async Task Activity_keeps_the_last_good_reading_when_the_log_is_later_spoiled_or_removed()
    {
        var sha = await Scan([1, 2, 3]);
        await _http.SendAsync(Request(HttpMethod.Post, $"/open-safely?sha256={sha}&name=a.pdf"));
        _sandbox.Running = true;
        await File.WriteAllTextAsync(LogFile, SuspiciousLog);
        await Activity(sha);
        await File.WriteAllTextAsync(LogFile, "garbage");
        Assert.Single((await Activity(sha)).Body.GetProperty("findings").EnumerateArray());
        File.Delete(LogFile);
        _sandbox.Running = false;
        var finished = (await Activity(sha)).Body;
        Assert.Equal("finished", finished.GetProperty("status").GetString());
        Assert.Single(finished.GetProperty("findings").EnumerateArray());
    }

    [Fact]
    public async Task Activity_says_so_when_no_log_ever_arrives()
    {
        var sha = await Scan([1, 2, 3]);
        await _http.SendAsync(Request(HttpMethod.Post, $"/open-safely?sha256={sha}&name=a.pdf"));
        _clock.Now += TimeSpan.FromMinutes(5);
        Assert.Equal("unavailable", (await Activity(sha)).Body.GetProperty("status").GetString());
    }

    [Fact]
    public async Task Activity_ignores_a_log_that_is_too_big()
    {
        var sha = await Scan([1, 2, 3]);
        await _http.SendAsync(Request(HttpMethod.Post, $"/open-safely?sha256={sha}&name=a.pdf"));
        _sandbox.Running = true;
        await File.WriteAllTextAsync(LogFile, SuspiciousLog + new string(' ', 600_000));
        Assert.Empty((await Activity(sha)).Body.GetProperty("findings").EnumerateArray());
    }

    [Fact]
    public async Task Opening_another_file_clears_out_what_the_last_sandbox_left_in_the_log_folder()
    {
        var sha = await Scan([1, 2, 3]);
        await _http.SendAsync(Request(HttpMethod.Post, $"/open-safely?sha256={sha}&name=a.pdf"));
        var logFolder = Path.GetDirectoryName(LogFile)!;
        Directory.CreateDirectory(Path.Combine(logFolder, "sub"));
        await File.WriteAllTextAsync(Path.Combine(logFolder, "sub", "left.exe"), "x");
        await File.WriteAllTextAsync(LogFile, SuspiciousLog);
        await _http.SendAsync(Request(HttpMethod.Post, $"/open-safely?sha256={sha}&name=a.pdf"));
        Assert.Empty(Directory.GetFileSystemEntries(logFolder));
        Assert.Empty((await Activity(sha)).Body.GetProperty("findings").EnumerateArray());
    }

    [Theory]
    [InlineData("/open-safely?sha256=../../etc/passwd&name=a.pdf", HttpStatusCode.BadRequest)]
    [InlineData("/open-safely?sha256=abc&name=a.pdf", HttpStatusCode.BadRequest)]
    [InlineData("/open-safely?sha256=0000000000000000000000000000000000000000000000000000000000000000&name=a.pdf", HttpStatusCode.NotFound)]
    public async Task Open_safely_refuses_a_file_it_was_not_given(string path, HttpStatusCode expected)
    {
        Assert.Equal(expected, (await _http.SendAsync(Request(HttpMethod.Post, path))).StatusCode);
        Assert.Empty(_sandbox.Launched);
    }

    [Fact]
    public async Task Open_safely_refuses_while_a_sandbox_is_already_open()
    {
        var sha = await Scan([1, 2, 3]);
        _sandbox.Running = true;
        var response = await _http.SendAsync(Request(HttpMethod.Post, $"/open-safely?sha256={sha}&name=a.pdf"));
        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
        Assert.Empty(_sandbox.Launched);
    }

    [Fact]
    public async Task Open_safely_says_so_when_the_sandbox_is_not_turned_on()
    {
        var sha = await Scan([1, 2, 3]);
        _sandbox.Available = false;
        var response = await _http.SendAsync(Request(HttpMethod.Post, $"/open-safely?sha256={sha}&name=a.pdf"));
        Assert.Equal(HttpStatusCode.NotImplemented, response.StatusCode);
    }

    [Fact]
    public async Task Lookup_does_nothing_until_a_key_is_set()
    {
        var response = await _http.SendAsync(Request(HttpMethod.Post, "/lookup", content: JsonContent.Create(new { hashes = new[] { new string('a', 64) }, domains = new[] { "example.com" } })));
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.False(body.GetProperty("configured").GetBoolean());
        Assert.Empty(_virusTotal.Requests);
    }

    [Fact]
    public async Task Lookup_returns_what_virustotal_knows()
    {
        _secrets.Key = "test-key";
        var hash = new string('a', 64);
        _virusTotal.Bodies[$"/api/v3/files/{hash}"] = """{"data":{"attributes":{"last_analysis_stats":{"malicious":41,"suspicious":2,"harmless":0,"undetected":25}}}}""";
        var response = await _http.SendAsync(Request(HttpMethod.Post, "/lookup", content: JsonContent.Create(new { hashes = new[] { hash }, domains = new[] { "example.com" } })));
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.True(body.GetProperty("configured").GetBoolean());
        var results = body.GetProperty("results").EnumerateArray().ToList();
        Assert.Equal("file", results[0].GetProperty("kind").GetString());
        Assert.Equal("found", results[0].GetProperty("status").GetString());
        Assert.Equal(41, results[0].GetProperty("malicious").GetInt32());
        Assert.Equal(68, results[0].GetProperty("engines").GetInt32());
        Assert.Equal("unknown", results[1].GetProperty("status").GetString());
    }

    [Fact]
    public async Task Clears_leftover_files_when_it_starts()
    {
        var sha = await Scan([9, 9, 9]);
        await _server.DisposeAsync();
        var options = new HelperOptions { AllowedOrigin = Origin, Port = 0, DataFolder = _folder.Path };
        _server = new HelperServer(options, _defender, _sandbox, new VirusTotalClient(new HttpClient(_virusTotal), _secrets, new FakeClock()), new FakeViewer());
        await _server.StartAsync();
        Assert.False(File.Exists(Path.Combine(_folder.Path, "quarantine", sha + ".quarantine")));
    }
}
