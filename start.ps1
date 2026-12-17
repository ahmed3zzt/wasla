<#
.SYNOPSIS
  Start wasla so Muse can work in your project folders.

.EXAMPLE
  .\start.ps1
  .\start.ps1 -Root E:\play
  .\start.ps1 -Root E:\play -ExtraRoot D:\projects -Broad

.NOTES
  -Broad adds the shell tool (--allow-shell). Every shell command still
  needs your approval in this window (type: approve a1). Secrets stay
  off-limits either way; this script never enables --allow-secrets or
  --no-approval.
  If PowerShell refuses to run the script, allow it for this session only:
      Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
#>
param(
    [string]$Root = "E:\play",
    [string]$ExtraRoot = "",
    [int]$Port = 8765,
    [switch]$Broad
)

$ErrorActionPreference = "Stop"
$exe = Join-Path $PSScriptRoot "wasla.exe"

if (-not (Test-Path $exe)) {
    Write-Host "wasla.exe was not found next to this script ($PSScriptRoot)." -ForegroundColor Red
    Write-Host "Download the GitHub Actions artifact, or build it:  cargo build --release"
    Write-Host "then copy target\release\wasla.exe here."
    exit 1
}
if (-not (Test-Path $Root)) {
    Write-Host "Root folder '$Root' does not exist. Create it or pass -Root <folder>." -ForegroundColor Red
    exit 1
}

$bridgeArgs = @("--root", $Root, "--port", $Port)
if ($ExtraRoot -ne "") {
    if (-not (Test-Path $ExtraRoot)) {
        Write-Host "Extra root '$ExtraRoot' does not exist." -ForegroundColor Red
        exit 1
    }
    $bridgeArgs += @("--root", $ExtraRoot)
}
if ($Broad) {
    $bridgeArgs += "--allow-shell"
}

Write-Host ""
Write-Host "Starting Wasla..." -ForegroundColor Cyan
Write-Host "  Root(s): $Root $(if ($ExtraRoot) { "+ $ExtraRoot" })"
Write-Host "  Open the UI in your browser:  http://127.0.0.1:$Port/"
Write-Host "  Keep this window open: approval requests appear here too."
Write-Host "  Approve with:  approve a1      Refuse with:  deny a1"
Write-Host ""
Write-Host "In a SECOND PowerShell window, expose it over Tailscale:" -ForegroundColor Cyan
Write-Host "  tailscale serve --bg --https=443 http://127.0.0.1:$Port"
Write-Host "  tailscale serve status"
Write-Host ""
Write-Host "Then give Muse:  https://<machine>.<tailnet>.ts.net/mcp  + the token"
Write-Host "(first run prints the MCP token + admin token once; admin token = UI login)"
Write-Host ""

& $exe @bridgeArgs
