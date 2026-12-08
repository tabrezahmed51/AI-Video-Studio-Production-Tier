param(
    [string]$AppDir = (Split-Path -Parent $PSScriptRoot)
)

$ErrorActionPreference = "Stop"
$AppDir = (Resolve-Path $AppDir).Path

$desktop = [Environment]::GetFolderPath("Desktop")
$lnkPath = Join-Path $desktop "AI Video Studio.lnk"

$shell = New-Object -ComObject WScript.Shell
$shortcut = $shell.CreateShortcut($lnkPath)
$shortcut.TargetPath = Join-Path $AppDir "Start AI Video Studio.bat"
$shortcut.WorkingDirectory = $AppDir
$shortcut.Description = "AI Video Studio (Production Tier) - local dashboard at http://127.0.0.1:7860"
$shortcut.WindowStyle = 1

$icon = Join-Path $AppDir "assets\app.ico"
if (Test-Path $icon) { $shortcut.IconLocation = $icon }

$shortcut.Save()
Write-Host "Desktop shortcut created: $lnkPath"
