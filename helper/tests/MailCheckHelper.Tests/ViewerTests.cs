using System.Net;
using MailCheckHelper;
using Xunit;

namespace MailCheckHelper.Tests;

public sealed class ViewerTests
{
    private const string Listing = """<a href="25.8.7/">25.8.7/</a> <a href="26.2.7/">26.2.7/</a> <a href="26.8.3/">26.8.3/</a> <a href="26.10.1/">26.10.1/</a> <a href="?C=N;O=D">Name</a>""";
    private const string GoodSignature = "Valid\r\nCN=The Document Foundation, O=The Document Foundation, L=Berlin, C=DE\r\n";

    [Fact]
    public void Picks_the_newest_version_by_number_not_by_spelling() => Assert.Equal("26.10.1", ViewerDownload.LatestVersion(Listing));

    [Fact]
    public void Finds_no_version_in_a_page_without_one() => Assert.Null(ViewerDownload.LatestVersion("<html>maintenance</html>"));

    [Fact]
    public void Builds_the_download_address() =>
        Assert.Equal("https://download.documentfoundation.org/libreoffice/stable/26.8.3/win/x86_64/LibreOffice_26.8.3_Win_x86-64.msi", ViewerDownload.MsiUrl("26.8.3").ToString());

    [Theory]
    [InlineData(GoodSignature, true)]
    [InlineData("NotSigned\r\n\r\n", false)]
    [InlineData("HashMismatch\r\nCN=The Document Foundation, O=The Document Foundation\r\n", false)]
    [InlineData("Valid\r\nCN=Someone Else, O=Someone Else Ltd\r\n", false)]
    [InlineData("Valid\r\nCN=The Document Foundation Fan Club, O=Evil\r\n", false)]
    [InlineData("", false)]
    public void Accepts_only_a_valid_signature_from_the_publisher(string output, bool expected) =>
        Assert.Equal(expected, ViewerDownload.IsSignedByPublisher(output));

    [Fact]
    public void Finds_a_downloaded_viewer_first_then_an_installed_one()
    {
        using var data = new TempFolder();
        using var programs = new TempFolder();
        var viewer = new OfficeViewer(data.Path, [programs.Path]);
        Assert.Null(viewer.Folder);

        Directory.CreateDirectory(Path.Combine(programs.Path, "LibreOffice", "program"));
        File.WriteAllText(Path.Combine(programs.Path, "LibreOffice", "program", "soffice.exe"), "");
        Assert.Equal(Path.Combine(programs.Path, "LibreOffice"), viewer.Folder);

        Directory.CreateDirectory(Path.Combine(data.Path, "viewer", "program"));
        File.WriteAllText(Path.Combine(data.Path, "viewer", "program", "soffice.exe"), "");
        Assert.Equal(Path.Combine(data.Path, "viewer"), viewer.Folder);
    }

    /// <summary>Stands in for the download site.</summary>
    private sealed class Site : HttpMessageHandler
    {
        public List<string> Asked { get; } = [];
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Asked.Add(request.RequestUri!.ToString());
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = request.RequestUri.AbsolutePath.EndsWith(".msi") ? new ByteArrayContent([1, 2, 3, 4]) : new StringContent(Listing),
            });
        }
    }

    /// <summary>Stands in for Windows: answers the signature check and "unpacks" the installer.</summary>
    private sealed class Windows(string signature, bool unpacks = true) : IProcessRunner
    {
        public List<string> Ran { get; } = [];
        public Task<(int ExitCode, string Output)> RunAsync(string file, IReadOnlyList<string> arguments, CancellationToken ct)
        {
            Ran.Add(file + " " + string.Join(" ", arguments));
            return Task.FromResult((0, signature));
        }

        public Task<int> RunRawAsync(string file, string arguments, CancellationToken ct)
        {
            Ran.Add(file + " " + arguments);
            var target = arguments[(arguments.IndexOf("TARGETDIR=\"", StringComparison.Ordinal) + 11)..].TrimEnd('"');
            if (unpacks)
            {
                Directory.CreateDirectory(Path.Combine(target, "program"));
                File.WriteAllText(Path.Combine(target, "program", "soffice.exe"), "");
                File.WriteAllText(Path.Combine(target, "LibreOffice.msi"), "a second copy of the installer");
                Directory.CreateDirectory(Path.Combine(target, "System64"));
                File.WriteAllText(Path.Combine(target, "System64", "vcruntime140.dll"), "runtime");
            }
            return Task.FromResult(0);
        }
    }

    [Fact]
    public async Task Installs_the_newest_viewer_after_checking_who_signed_it()
    {
        using var data = new TempFolder();
        var site = new Site();
        var windows = new Windows(GoodSignature);
        await new ViewerInstaller(new HttpClient(site), windows, data.Path).InstallAsync(null, CancellationToken.None);

        Assert.Contains("https://download.documentfoundation.org/libreoffice/stable/26.10.1/win/x86_64/LibreOffice_26.10.1_Win_x86-64.msi", site.Asked);
        Assert.Contains(windows.Ran, r => r.StartsWith("powershell.exe") && r.Contains("Get-AuthenticodeSignature"));
        Assert.Equal(Path.Combine(data.Path, "viewer"), new OfficeViewer(data.Path, []).Folder);
        Assert.True(File.Exists(Path.Combine(data.Path, "viewer", "program", "vcruntime140.dll")), "runtime files the viewer needs are put beside it");
        Assert.False(Directory.Exists(Path.Combine(data.Path, "viewer-download")), "the download is removed afterwards");
        Assert.Empty(Directory.GetFiles(Path.Combine(data.Path, "viewer"), "*.msi"));
    }

    [Fact]
    public async Task Refuses_a_download_that_is_not_signed_by_the_publisher()
    {
        using var data = new TempFolder();
        var windows = new Windows("NotSigned\r\n");
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            new ViewerInstaller(new HttpClient(new Site()), windows, data.Path).InstallAsync(null, CancellationToken.None));
        Assert.Contains("signature", error.Message);
        Assert.Contains("NotSigned", error.Message);
        Assert.DoesNotContain(windows.Ran, r => r.StartsWith("msiexec"));
        Assert.Null(new OfficeViewer(data.Path, []).Folder);
        Assert.False(Directory.Exists(Path.Combine(data.Path, "viewer-download")));
    }

    [Fact]
    public async Task Keeps_the_old_viewer_when_unpacking_the_new_one_fails()
    {
        using var data = new TempFolder();
        Directory.CreateDirectory(Path.Combine(data.Path, "viewer", "program"));
        File.WriteAllText(Path.Combine(data.Path, "viewer", "program", "soffice.exe"), "old");
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            new ViewerInstaller(new HttpClient(new Site()), new Windows(GoodSignature, unpacks: false), data.Path).InstallAsync(null, CancellationToken.None));
        Assert.Equal("old", File.ReadAllText(Path.Combine(data.Path, "viewer", "program", "soffice.exe")));
    }

    [Fact]
    public async Task A_path_with_an_apostrophe_cannot_break_out_of_the_signature_check()
    {
        using var parent = new TempFolder();
        var data = Path.Combine(parent.Path, "O'Brien; calc");
        Directory.CreateDirectory(data);
        var windows = new Windows(GoodSignature);
        await new ViewerInstaller(new HttpClient(new Site()), windows, data).InstallAsync(null, CancellationToken.None);
        Assert.Contains(windows.Ran, r => r.Contains("O''Brien; calc"));
    }
}
