# Runs inside Windows Sandbox, never on the PC itself.
# It gives the attachment its real name back, opens it in a viewer (or only
# shows it in its folder), and keeps a log of what happens while it is open.
param(
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{64}$')][string]$Sha,
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9._-]{1,80}$')][string]$Name,
    [ValidateSet('browser', 'office', 'folder')][string]$Mode = 'folder',
    [string]$Shared = 'C:\MailCheck',
    [string]$Log = 'C:\MailCheckLog',
    [string]$Viewer = 'C:\MailCheckViewer',
    [string]$Desktop = (Join-Path $env:USERPROFILE 'Desktop'),
    [int]$Seconds = 1800,
    # Used only by the build's own test of this script.
    [string]$TestCommand = ''
)
$ErrorActionPreference = 'SilentlyContinue'
$maxEntries = 300
$programFile = '\.(exe|dll|scr|com|pif|cpl|sys|bat|cmd|ps1|vbs|vbe|js|jse|wsf|wsh|hta|msi|jar)$'
$utf8 = New-Object System.Text.UTF8Encoding($false)

function Get-Autostarts {
    $found = New-Object 'System.Collections.Generic.List[string]'
    $keys = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
            'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce'
    foreach ($key in $keys) {
        $item = Get-ItemProperty -Path $key
        if ($item) {
            foreach ($value in $item.PSObject.Properties) {
                if ($value.Name -notlike 'PS*') { $found.Add("Run: $($value.Name) = $($value.Value)") }
            }
        }
    }
    foreach ($folder in [Environment]::GetFolderPath('Startup'), [Environment]::GetFolderPath('CommonStartup')) {
        if ($folder -and (Test-Path -LiteralPath $folder)) {
            Get-ChildItem -LiteralPath $folder -File | ForEach-Object { $found.Add("Startup folder: $($_.Name)") }
        }
    }
    Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\Windows\*' } | ForEach-Object { $found.Add("Scheduled task: $($_.TaskPath)$($_.TaskName)") }
    return ,$found
}

function Limit([string]$text, [int]$length) {
    if ($null -eq $text) { return '' }
    if ($text.Length -gt $length) { return $text.Substring(0, $length) }
    return $text
}

# Site names Windows is asked to look up are only recorded if this log is on.
$dnsLog = 'Microsoft-Windows-DNS-Client/Operational'
& wevtutil.exe sl $dnsLog /e:true 2>$null | Out-Null

$processes = New-Object 'System.Collections.Generic.List[object]'
$files = New-Object 'System.Collections.Generic.List[string]'
$autostarts = New-Object 'System.Collections.Generic.List[string]'
$sites = New-Object 'System.Collections.Generic.List[string]'

$autostartsBefore = @{}
foreach ($entry in (Get-Autostarts)) { $autostartsBefore[$entry] = $true }
$seenProcesses = @{}
Get-CimInstance Win32_Process | ForEach-Object { $seenProcesses[[int]$_.ProcessId] = $true }
$seenFiles = @{}
$seenSites = @{}

$target = Join-Path $Desktop $Name
Copy-Item -LiteralPath (Join-Path $Shared "$Sha.quarantine") -Destination $target -Force

$index = 0
foreach ($root in (Split-Path $env:USERPROFILE -Parent), $env:ProgramData) {
    if (-not $root -or -not (Test-Path -LiteralPath $root)) { continue }
    $watcher = New-Object System.IO.FileSystemWatcher $root
    $watcher.IncludeSubdirectories = $true
    $watcher.InternalBufferSize = 65536
    $watcher.NotifyFilter = [System.IO.NotifyFilters]::FileName
    Register-ObjectEvent -InputObject $watcher -EventName Created -SourceIdentifier "MailCheckCreated$index" | Out-Null
    Register-ObjectEvent -InputObject $watcher -EventName Renamed -SourceIdentifier "MailCheckRenamed$index" | Out-Null
    $watcher.EnableRaisingEvents = $true
    $index++
}

$started = Get-Date

if ($TestCommand) {
    Start-Process -FilePath cmd.exe -ArgumentList '/c', $TestCommand -WindowStyle Hidden
}
elseif ($Mode -eq 'browser') {
    Start-Process -FilePath msedge.exe -ArgumentList '--no-first-run', "`"$target`""
}
elseif ($Mode -eq 'office') {
    # Macros off before the viewer ever starts. The file is opened read-only.
    $profileFolder = Join-Path $env:APPDATA 'LibreOffice\4\user'
    New-Item -ItemType Directory -Force -Path $profileFolder | Out-Null
    $settings = @'
<?xml version="1.0" encoding="UTF-8"?>
<oor:items xmlns:oor="http://openoffice.org/2001/registry" xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
<item oor:path="/org.openoffice.Office.Common/Security/Scripting"><prop oor:name="MacroSecurityLevel" oor:op="fuse"><value>3</value></prop></item>
<item oor:path="/org.openoffice.Office.Common/Security/Scripting"><prop oor:name="DisableMacrosExecution" oor:op="fuse"><value>true</value></prop></item>
<item oor:path="/org.openoffice.Office.Common/Misc"><prop oor:name="FirstRun" oor:op="fuse"><value>false</value></prop></item>
</oor:items>
'@
    [System.IO.File]::WriteAllText((Join-Path $profileFolder 'registrymodifications.xcu'), $settings, $utf8)
    Start-Process -FilePath (Join-Path $Viewer 'program\soffice.exe') -ArgumentList '--view', '--norestore', '--nologo', "`"$target`""
}
else {
    Start-Process -FilePath explorer.exe -ArgumentList "/select,`"$target`""
}

function Save-Log {
    $json = $null
    $problem = ''
    try {
        $data = [ordered]@{
            version    = 1
            mode       = $Mode
            seconds    = [int](((Get-Date) - $started).TotalSeconds)
            processes  = @($processes)
            files      = @($files)
            autostarts = @($autostarts)
            dns        = @($sites)
            # Problems this script ran into, for working out why a log is thin.
            notes      = @($Error | Select-Object -First 15 | ForEach-Object { Limit ([string]$_) 200 })
        }
        $json = $data | ConvertTo-Json -Depth 4 -Compress -ErrorAction Stop
    }
    catch {
        $problem = [string]$_
    }
    if (-not $json) {
        # Never leave an empty log: say what went wrong in a form the helper can still read.
        $plain = ($problem -replace '[^A-Za-z0-9 .,:;()_-]', ' ')
        $json = '{"version":1,"seconds":0,"processes":[],"files":[],"autostarts":[],"dns":[],"notes":["The log could not be written: ' + $plain + '"]}'
    }
    $temporary = Join-Path $Log 'activity.tmp'
    [System.IO.File]::WriteAllText($temporary, $json, $utf8)
    Move-Item -LiteralPath $temporary -Destination (Join-Path $Log 'activity.json') -Force
}

Save-Log
$tick = 0
while (((Get-Date) - $started).TotalSeconds -lt $Seconds) {
    Start-Sleep -Milliseconds 500
    $tick++

    foreach ($process in (Get-CimInstance Win32_Process)) {
        $id = [int]$process.ProcessId
        if ($seenProcesses.ContainsKey($id) -or $id -eq $PID) { continue }
        $seenProcesses[$id] = $true
        if ($processes.Count -ge $maxEntries) { continue }
        $processes.Add([ordered]@{
            pid     = $id
            parent  = [int]$process.ParentProcessId
            name    = Limit $process.Name 100
            path    = Limit $process.ExecutablePath 300
            command = Limit $process.CommandLine 500
        })
    }

    foreach ($fileEvent in (Get-Event)) {
        if ($fileEvent.SourceIdentifier -like 'MailCheck*') {
            $path = [string]$fileEvent.SourceEventArgs.FullPath
            if ($path -match $programFile -and $path -ne $target -and -not $seenFiles.ContainsKey($path)) {
                $seenFiles[$path] = $true
                if ($files.Count -lt $maxEntries) { $files.Add((Limit $path 300)) }
            }
            Remove-Event -EventIdentifier $fileEvent.EventIdentifier
        }
    }

    if ($tick % 6 -ne 0) { continue }

    foreach ($entry in (Get-Autostarts)) {
        if (-not $autostartsBefore.ContainsKey($entry)) {
            $autostartsBefore[$entry] = $true
            if ($autostarts.Count -lt $maxEntries) { $autostarts.Add((Limit $entry 300)) }
        }
    }

    $lookups = Get-WinEvent -FilterHashtable @{ LogName = $dnsLog; Id = 3006; StartTime = $started } -MaxEvents 500
    foreach ($lookup in $lookups) {
        $site = [string]$lookup.Properties[0].Value
        if ($site -and -not $seenSites.ContainsKey($site)) {
            $seenSites[$site] = $true
            if ($sites.Count -lt $maxEntries) { $sites.Add((Limit $site 200)) }
        }
    }

    Save-Log
}
Save-Log
