$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$main = Join-Path $root "api\main.py"

# Use a separate demo port so an older AgentSOC server already running on
# 5000 cannot make the browser talk to the wrong build.
$port = $null
foreach ($candidate in 5001..5010) {
    $busy = Get-NetTCPConnection -LocalPort $candidate -State Listen -ErrorAction SilentlyContinue
    if (-not $busy) {
        $port = $candidate
        break
    }
}
if (-not $port) { throw "No free AgentSOC demo port found in 5001-5010." }

$command = "Set-Location -LiteralPath '$root'; `$env:AGENTSOC_PORT='$port'; python '$main'"

Start-Process -FilePath "powershell.exe" `
    -Verb RunAs `
    -WorkingDirectory $root `
    -ArgumentList @("-NoProfile", "-ExecutionPolicy", "Bypass", "-NoExit", "-Command", $command)

Start-Sleep -Seconds 2
Start-Process "http://127.0.0.1:$port"
Write-Host ""
Write-Host "AgentSOC Windows Live demo started on http://127.0.0.1:$port"
Write-Host "The server must remain open. Windows Live is READ-ONLY telemetry + recommendation-only output."
