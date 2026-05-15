# Builds a self-contained single-file release exe.
# Output: ./publish/zapret-advisor.exe (~25 MB, no .NET required on target)
#
# Usage: .\publish.ps1

$ErrorActionPreference = "Stop"

$dotnet = "C:\Program Files\dotnet\dotnet.exe"
if (-not (Test-Path $dotnet)) { $dotnet = "dotnet" }

& $dotnet publish ZapretAdvisor/ZapretAdvisor.csproj `
    -c Release `
    -r win-x64 `
    --self-contained `
    -p:PublishSingleFile=true `
    -p:IncludeNativeLibrariesForSelfExtract=true `
    -o ./publish

if ($LASTEXITCODE -eq 0) {
    Write-Host "`nDone. Output: $((Resolve-Path ./publish/zapret-advisor.exe).Path)" -ForegroundColor Green
    Write-Host ""
    Write-Host "RUNTIME DEPENDENCY: Npcap (https://npcap.com/#download)" -ForegroundColor Yellow
    Write-Host "  Install on target machine with 'WinPcap API-compatible mode' enabled." -ForegroundColor Yellow
    Write-Host "  Without it the app still runs, but packet counters and UDP loss% stay 0." -ForegroundColor Yellow
} else {
    Write-Host "`nBuild failed." -ForegroundColor Red
    exit 1
}
