# Prepares a self-contained demo of CampusGuard NIDS on Windows:
# database, an admin account, 24 hours of synthetic alerts, then starts the
# dashboard, the agent and a live event feed.
#   powershell -ExecutionPolicy Bypass -File scripts\run-demo.ps1
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$py = Join-Path $root ".venv\Scripts\python.exe"
if (-not (Test-Path $py)) {
    python -m venv .venv
    & $py -m pip install -q -e ".[test]"
}
$cfg = "config\dev.yaml"
$var = Join-Path $root "var"
New-Item -ItemType Directory -Force $var | Out-Null
if (-not (Test-Path "$var\policy")) { Copy-Item -Recurse policy "$var\policy" }

& $py -m campusguard_nids.cli -c $cfg init-db
$credFile = "$var\demo-credentials.txt"
if (-not (Test-Path $credFile)) {
    $pw = -join ((48..57) + (65..90) + (97..122) | Get-Random -Count 16 | ForEach-Object { [char]$_ })
    $env:CAMPUSGUARD_NIDS_NEW_PASSWORD = $pw
    & $py -m campusguard_nids.cli -c $cfg create-user admin --role admin
    Remove-Item Env:CAMPUSGUARD_NIDS_NEW_PASSWORD
    "Demo dashboard login (local demo only)`r`nusername: admin`r`npassword: $pw" | Set-Content -Encoding utf8 $credFile
}
if (-not (Test-Path "$var\eve.json")) {
    & $py -m campusguard_nids.cli -c $cfg demo-events --out "$var\eve.json" --count 600 --hours 72
}

Start-Process -WindowStyle Minimized $py -ArgumentList "-m campusguard_nids.cli -c $cfg server"
Start-Sleep 3
Start-Process -WindowStyle Minimized $py -ArgumentList "-m campusguard_nids.cli -c $cfg agent"
Start-Process -WindowStyle Minimized $py -ArgumentList "-m campusguard_nids.cli -c $cfg demo-live --out `"$var\eve.json`" --rate 6"
Write-Host "Dashboard: http://127.0.0.1:5000   (login details in $credFile)"
Start-Process "http://127.0.0.1:5000"
