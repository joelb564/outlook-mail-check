using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32;

namespace MailCheckHelper.App;

internal static class Program
{
    private const string AppName = "Mail Check helper";

    [STAThread]
    private static int Main(string[] args)
    {
        var dataFolder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "MailCheckHelper");
        Directory.CreateDirectory(dataFolder);
        if (args is ["--install-viewer"]) return InstallViewerQuietly(dataFolder);
        if (args is ["--summarise", var logPath]) return Summarise(logPath);

        using var single = new Mutex(true, "MailCheckHelper.SingleInstance", out var first);
        if (!first) return 0; // already running

        ApplicationConfiguration.Initialize();

        var secrets = new ProtectedKeyStore(Path.Combine(dataFolder, "virustotal.key"));
        var sandbox = new WindowsSandboxLauncher();
        var defender = new DefenderScanner(new ProcessRunner(), DefenderScanner.DefaultPath, File.Exists);
        var lookups = new VirusTotalClient(new HttpClient { Timeout = TimeSpan.FromSeconds(15) }, secrets, new SystemClock());
        var viewer = OfficeViewer.ForThisPc(dataFolder);
        var server = new HelperServer(new HelperOptions { DataFolder = dataFolder }, defender, sandbox, lookups, viewer);

        try
        {
            server.StartAsync().GetAwaiter().GetResult();
        }
        catch (Exception error)
        {
            MessageBox.Show($"{AppName} could not start. Another program may be using port {HelperOptions.DefaultPort}.\n\n{error.Message}", AppName, MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }

        var firstRun = Path.Combine(dataFolder, "first-run-done");
        if (!File.Exists(firstRun))
        {
            File.WriteAllText(firstRun, "");
            var answer = MessageBox.Show(
                $"{AppName} is running. Its shield icon is in the notification area, next to the clock.\n\nStart it automatically when you sign in to Windows?",
                AppName, MessageBoxButtons.YesNo, MessageBoxIcon.Information);
            if (answer == DialogResult.Yes) Autostart.Set(true);
        }

        using var tray = new Tray(secrets, sandbox, defender, viewer, dataFolder);
        Application.Run();
        server.DisposeAsync().AsTask().GetAwaiter().GetResult();
        return 0;
    }

    private static ViewerInstaller NewInstaller(string dataFolder)
    {
        var http = new HttpClient { Timeout = TimeSpan.FromHours(2) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("MailCheckHelper/" + HelperOptions.Version);
        return new ViewerInstaller(http, new ProcessRunner(), dataFolder);
    }

    /// <summary>"MailCheckHelper.exe --install-viewer": fetches the document viewer with no windows, for scripted setups. Progress goes to viewer-install.log.</summary>
    private static int InstallViewerQuietly(string dataFolder)
    {
        var log = Path.Combine(dataFolder, "viewer-install.log");
        File.WriteAllText(log, "");
        try
        {
            NewInstaller(dataFolder).InstallAsync(new Lines(log), CancellationToken.None).GetAwaiter().GetResult();
            return 0;
        }
        catch (Exception error)
        {
            File.AppendAllText(log, "Failed: " + error.Message + Environment.NewLine);
            return 1;
        }
    }

    private sealed class Lines(string path) : IProgress<string>
    {
        public void Report(string value) => File.AppendAllText(path, value + Environment.NewLine);
    }

    /// <summary>"MailCheckHelper.exe --summarise file": writes what the helper makes of a sandbox log next to it. For checking the log reader.</summary>
    private static int Summarise(string logPath)
    {
        var summary = Activity.Summarise(File.ReadAllText(logPath));
        File.WriteAllText(logPath + ".summary.json", System.Text.Json.JsonSerializer.Serialize(summary));
        return summary is null ? 1 : 0;
    }

    private sealed class Tray : IDisposable
    {
        private readonly NotifyIcon _icon;
        private readonly ProtectedKeyStore _secrets;
        private readonly WindowsSandboxLauncher _sandbox;
        private readonly DefenderScanner _defender;
        private readonly OfficeViewer _viewer;
        private readonly string _dataFolder;

        public Tray(ProtectedKeyStore secrets, WindowsSandboxLauncher sandbox, DefenderScanner defender, OfficeViewer viewer, string dataFolder)
        {
            (_secrets, _sandbox, _defender, _viewer, _dataFolder) = (secrets, sandbox, defender, viewer, dataFolder);
            var menu = new ContextMenuStrip();
            menu.Opening += (_, _) => Fill(menu);
            Fill(menu);
            _icon = new NotifyIcon { Icon = SystemIcons.Shield, Text = AppName, ContextMenuStrip = menu, Visible = true };
        }

        private void Fill(ContextMenuStrip menu)
        {
            menu.Items.Clear();
            menu.Items.Add(new ToolStripMenuItem($"{AppName} {HelperOptions.Version}: running") { Enabled = false });
            menu.Items.Add(new ToolStripMenuItem("Microsoft Defender: " + (_defender.Available ? "available" : "not found")) { Enabled = false });
            menu.Items.Add(new ToolStripMenuItem("Windows Sandbox: " + (_sandbox.Available ? "ready" : "not turned on")) { Enabled = false });
            menu.Items.Add(new ToolStripMenuItem("VirusTotal lookups: " + (_secrets.ReadVirusTotalKey() is null ? "off" : "on")) { Enabled = false });
            var viewerFolder = _viewer.Folder;
            var fetched = viewerFolder == OfficeViewer.FetchedFolder(_dataFolder);
            menu.Items.Add(new ToolStripMenuItem("Document viewer (LibreOffice): " + (viewerFolder is null ? "not added" : "ready")) { Enabled = false });
            menu.Items.Add(new ToolStripSeparator());
            if (!_sandbox.Available) menu.Items.Add("Turn on Windows Sandbox...", null, (_, _) => TurnOnSandbox());
            if (viewerFolder is null) menu.Items.Add("Add document viewer...", null, (_, _) => AddViewer());
            else if (fetched) menu.Items.Add("Update document viewer...", null, (_, _) => AddViewer());
            menu.Items.Add("Set VirusTotal key...", null, (_, _) => SetKey());
            if (_secrets.ReadVirusTotalKey() is not null) menu.Items.Add("Remove VirusTotal key", null, (_, _) => _secrets.Write(null));
            menu.Items.Add(new ToolStripMenuItem("Start with Windows", null, (_, _) => Autostart.Set(!Autostart.Enabled)) { Checked = Autostart.Enabled });
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add("Quit", null, (_, _) => Application.Exit());
        }

        private void SetKey()
        {
            using var form = new Form
            {
                Text = "VirusTotal key", Width = 520, Height = 190, FormBorderStyle = FormBorderStyle.FixedDialog,
                StartPosition = FormStartPosition.CenterScreen, MinimizeBox = false, MaximizeBox = false, TopMost = true,
            };
            var label = new Label
            {
                Left = 12, Top = 12, Width = 480, Height = 50,
                Text = "Paste your VirusTotal API key. It is stored on this PC only, encrypted for your Windows account. Only file fingerprints and site names are ever sent, never files.",
            };
            var box = new TextBox { Left = 12, Top = 68, Width = 480, UseSystemPasswordChar = true };
            var ok = new Button { Text = "Save", Left = 336, Top = 104, Width = 75, DialogResult = DialogResult.OK };
            var cancel = new Button { Text = "Cancel", Left = 417, Top = 104, Width = 75, DialogResult = DialogResult.Cancel };
            form.Controls.AddRange([label, box, ok, cancel]);
            form.AcceptButton = ok;
            form.CancelButton = cancel;
            if (form.ShowDialog() == DialogResult.OK && box.Text.Trim().Length > 0) _secrets.Write(box.Text.Trim());
        }

        private void AddViewer()
        {
            var answer = MessageBox.Show(
                "This downloads LibreOffice, a free office program, from its publisher (The Document Foundation). The download is about 360 MB and it needs about 1.5 GB of disk space.\n\n" +
                "It is not installed into Windows. The helper keeps it in its own folder and only ever runs it inside Windows Sandbox, with macros turned off, to show Word, Excel and PowerPoint files.\n\nContinue?",
                AppName, MessageBoxButtons.OKCancel, MessageBoxIcon.Question);
            if (answer != DialogResult.OK) return;

            using var cancel = new CancellationTokenSource();
            using var form = new Form
            {
                Text = "Adding the document viewer", Width = 480, Height = 130, FormBorderStyle = FormBorderStyle.FixedDialog,
                StartPosition = FormStartPosition.CenterScreen, MinimizeBox = false, MaximizeBox = false, TopMost = true,
            };
            var label = new Label { Left = 12, Top = 16, Width = 440, Height = 50, Text = "Starting…" };
            form.Controls.Add(label);
            string? failure = null;
            var done = false;
            form.Shown += async (_, _) =>
            {
                // Created here, on the window's own thread, so progress is shown on that thread.
                var progress = new Progress<string>(text => label.Text = text);
                try
                {
                    await Task.Run(() => NewInstaller(_dataFolder).InstallAsync(progress, cancel.Token));
                }
                catch (OperationCanceledException)
                {
                    failure = "";
                }
                catch (Exception error)
                {
                    failure = error.Message;
                }
                done = true;
                form.Close();
            };
            form.FormClosing += (_, _) => { if (!done) cancel.Cancel(); };
            form.ShowDialog();

            if (failure is null) MessageBox.Show("The document viewer is ready. Office documents will now open in it when you choose \"Open safely\".", AppName, MessageBoxButtons.OK, MessageBoxIcon.Information);
            else if (failure.Length > 0) MessageBox.Show("The document viewer could not be added.\n\n" + failure, AppName, MessageBoxButtons.OK, MessageBoxIcon.Error);
        }

        private static void TurnOnSandbox()
        {
            var answer = MessageBox.Show(
                "This turns on Windows Sandbox, a feature built into Windows 11 Pro. Windows will ask for administrator permission, and the PC needs a restart afterwards.\n\nContinue?",
                AppName, MessageBoxButtons.OKCancel, MessageBoxIcon.Question);
            if (answer != DialogResult.OK) return;
            try
            {
                var start = new ProcessStartInfo("powershell.exe") { UseShellExecute = true, Verb = "runas" };
                start.ArgumentList.Add("-NoProfile");
                start.ArgumentList.Add("-Command");
                start.ArgumentList.Add("Enable-WindowsOptionalFeature -Online -FeatureName Containers-DisposableClientVM -All -NoRestart; Write-Host ''; Write-Host 'Done. Restart your PC to finish.'; pause");
                Process.Start(start)?.Dispose();
            }
            catch (System.ComponentModel.Win32Exception)
            {
                // The permission prompt was declined.
            }
        }

        public void Dispose()
        {
            _icon.Visible = false;
            _icon.Dispose();
        }
    }
}

/// <summary>Keeps the VirusTotal key in a file encrypted for the signed-in Windows account (DPAPI).</summary>
internal sealed class ProtectedKeyStore(string path) : ISecretStore
{
    public string? ReadVirusTotalKey()
    {
        try
        {
            if (!File.Exists(path)) return null;
            return Encoding.UTF8.GetString(ProtectedData.Unprotect(File.ReadAllBytes(path), null, DataProtectionScope.CurrentUser));
        }
        catch (Exception error) when (error is CryptographicException or IOException)
        {
            return null;
        }
    }

    public void Write(string? key)
    {
        if (key is null) File.Delete(path);
        else File.WriteAllBytes(path, ProtectedData.Protect(Encoding.UTF8.GetBytes(key), null, DataProtectionScope.CurrentUser));
    }
}

internal static class Autostart
{
    private const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string ValueName = "MailCheckHelper";

    public static bool Enabled
    {
        get
        {
            using var key = Registry.CurrentUser.OpenSubKey(RunKey);
            return key?.GetValue(ValueName) is not null;
        }
    }

    public static void Set(bool enabled)
    {
        using var key = Registry.CurrentUser.CreateSubKey(RunKey);
        if (enabled) key.SetValue(ValueName, $"\"{Environment.ProcessPath}\"");
        else key.DeleteValue(ValueName, throwOnMissingValue: false);
    }
}
