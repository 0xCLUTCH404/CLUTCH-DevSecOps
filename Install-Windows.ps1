# Installs the official, portable CLUTCH-DevSecOps Windows build for this user.
# No admin rights, credential storage, execution policy changes, or startup task.
[CmdletBinding()]
param(
    [string]$InstallDirectory = (Join-Path $env:LOCALAPPDATA 'Programs\CLUTCH-DevSecOps'),
    [string]$PackageDirectory,
    [string]$ShortcutDirectory = [Environment]::GetFolderPath("DesktopDirectory"),
    [switch]$NoLaunch,
    [switch]$NoShortcut
)
$ErrorActionPreference = 'Stop'
$version = 'v2.0.1'
$asset = 'CLUTCH-DevSecOps.exe'
$base = "https://github.com/0xCLUTCH404/CLUTCH-DevSecOps/releases/download/$version"
$temp = Join-Path ([System.IO.Path]::GetTempPath()) ('clutch-install-' + [guid]::NewGuid().ToString('N'))
$stage = $null
$backup = $null
$InstallDirectory = [System.IO.Path]::GetFullPath($InstallDirectory)
New-Item -ItemType Directory -Path $temp | Out-Null
try {
    foreach ($name in @($asset, 'SHA256SUMS.txt')) {
        $target = Join-Path $temp $name
        if ($PackageDirectory) {
            Copy-Item -LiteralPath (Join-Path $PackageDirectory $name) -Destination $target
        } else {
            Invoke-WebRequest -UseBasicParsing -Uri "$base/$name" -OutFile $target
        }
    }
    $pattern = '^([a-fA-F0-9]{64})\s+\*?CLUTCH-DevSecOps\.exe$'
    $checks = @(Get-Content -LiteralPath (Join-Path $temp 'SHA256SUMS.txt') | Where-Object { $_ -match $pattern })
    if ($checks.Count -ne 1 -or $checks[0] -notmatch $pattern) {
        throw 'Missing or ambiguous executable checksum.'
    }
    $expected = $Matches[1].ToLowerInvariant()
    $download = Join-Path $temp $asset
    $actual = (Get-FileHash -LiteralPath $download -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $expected) { throw 'Checksum mismatch. Nothing was installed.' }
    New-Item -ItemType Directory -Path $InstallDirectory -Force | Out-Null
    $destination = Join-Path $InstallDirectory $asset
    $stage = Join-Path $InstallDirectory ('.new-' + [guid]::NewGuid().ToString('N') + '.exe')
    Copy-Item -LiteralPath $download -Destination $stage
    if ((Get-FileHash -LiteralPath $stage -Algorithm SHA256).Hash.ToLowerInvariant() -ne $expected) {
        throw 'Staged copy checksum mismatch.'
    }
    if (Test-Path -LiteralPath $destination) {
        $backup = Join-Path $InstallDirectory ('.backup-' + [guid]::NewGuid().ToString('N') + '.exe')
        [System.IO.File]::Replace($stage, $destination, $backup)
        Remove-Item -LiteralPath $backup -Force
        $backup = $null
    } else {
        Move-Item -LiteralPath $stage -Destination $destination
    }
    if (-not $NoShortcut) {
        $desktop = $ShortcutDirectory
        if (-not $desktop -or -not (Test-Path -LiteralPath $desktop)) { throw 'Desktop folder unavailable.' }
        $shell = New-Object -ComObject WScript.Shell
        $shortcut = $shell.CreateShortcut((Join-Path $desktop 'CLUTCH-DevSecOps.lnk'))
        $shortcut.TargetPath = $destination
        $shortcut.WorkingDirectory = $InstallDirectory
        $shortcut.IconLocation = "$destination,0"
        $shortcut.Save()
    }
    Write-Host "Installed $version at $destination (SHA256 verified)."
    if (-not $NoLaunch) { Start-Process -FilePath $destination }
} finally {
    if ($stage -and (Test-Path -LiteralPath $stage)) { Remove-Item -LiteralPath $stage -Force }
    Remove-Item -LiteralPath $temp -Recurse -Force
}
