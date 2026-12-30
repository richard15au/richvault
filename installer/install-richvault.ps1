# RichVault Windows Installer
# Installs richvault.exe + rv.exe (Zero-.env CLI), adds rv to PATH,
# and creates Start Menu + Desktop shortcuts.

$ErrorActionPreference = "Stop"

$InstallDir = Join-Path $env:LOCALAPPDATA "RichVault"
$ScriptDir  = Split-Path -Parent $MyInvocation.MyCommand.Path

Write-Host "Installing RichVault to $InstallDir ..." -ForegroundColor Cyan
Get-Process -Name "richvault" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 300
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

# Copy binaries and icon
Copy-Item -Force (Join-Path $ScriptDir "richvault.exe") (Join-Path $InstallDir "richvault.exe")
if (Test-Path (Join-Path $ScriptDir "rv.exe")) {
    Copy-Item -Force (Join-Path $ScriptDir "rv.exe") (Join-Path $InstallDir "rv.exe")
}
if (Test-Path (Join-Path $ScriptDir "richvault.ico")) {
    Copy-Item -Force (Join-Path $ScriptDir "richvault.ico") (Join-Path $InstallDir "richvault.ico")
}

# Add InstallDir to User PATH so `rv` works in any terminal
$CurrentPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (-not ($CurrentPath -split ";" | Where-Object { $_ -eq $InstallDir })) {
    $NewPath = if ([string]::IsNullOrWhiteSpace($CurrentPath)) { $InstallDir } else { "$CurrentPath;$InstallDir" }
    [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
    Write-Host "Added $InstallDir to your User PATH (restart terminal to use `rv`)." -ForegroundColor Green
}

# Create Start Menu + Desktop Shortcuts
$WshShell = New-Object -ComObject WScript.Shell
$ExePath  = Join-Path $InstallDir "richvault.exe"
$IconPath = if (Test-Path (Join-Path $InstallDir "richvault.ico")) {
    Join-Path $InstallDir "richvault.ico"
} else {
    "$ExePath,0"
}

$StartMenuDir = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs"
$StartLnkPath = Join-Path $StartMenuDir "RichVault.lnk"
$DesktopLnkPath = Join-Path ([Environment]::GetFolderPath("Desktop")) "RichVault.lnk"

# Remove stale shortcuts so Windows Search refreshes the icon cleanly
Remove-Item -Force -ErrorAction SilentlyContinue $StartLnkPath, $DesktopLnkPath

$StartShortcut = $WshShell.CreateShortcut($StartLnkPath)
$StartShortcut.TargetPath = $ExePath
$StartShortcut.IconLocation = $IconPath
$StartShortcut.WorkingDirectory = $InstallDir
$StartShortcut.Description = "RichVault Zero-Knowledge Local Secret & Password Vault"
$StartShortcut.Save()

$DesktopShortcut = $WshShell.CreateShortcut($DesktopLnkPath)
$DesktopShortcut.TargetPath = $ExePath
$DesktopShortcut.IconLocation = $IconPath
$DesktopShortcut.WorkingDirectory = $InstallDir
$DesktopShortcut.Description = "RichVault Zero-Knowledge Local Secret & Password Vault"
$DesktopShortcut.Save()

# Refresh Windows Shell & Start Menu Search icon cache immediately
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public class ShellIconRefresh {
    [DllImport("shell32.dll")]
    public static extern void SHChangeNotify(int wEventId, int uFlags, IntPtr dwItem1, IntPtr dwItem2);
}
"@
[ShellIconRefresh]::SHChangeNotify(0x08000000, 0x0000, [IntPtr]::Zero, [IntPtr]::Zero)
& "$env:SystemRoot\System32\ie4uinit.exe" -show 2>$null
Get-Process -Name "SearchHost" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

Write-Host ""
Write-Host "RichVault installed successfully!" -ForegroundColor Green
Write-Host "  Desktop & Start Menu shortcuts created."
Write-Host "  Zero-.env CLI installed: rv run --project <name> -- <command>"
Write-Host "  Launching RichVault..."
Start-Process $ExePath
