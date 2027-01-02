# Fetch the official WinDivert binary package (LGPL-3.0, reqrypt.org) and
# stage the 64-bit DLL/driver where tauri.conf.json expects them as bundle
# resources. Binaries are never committed to git; CI runs this before the
# Tauri build, and local Windows builds run it once by hand.
$ErrorActionPreference = "Stop"
$version = "2.2.2"
$url = "https://reqrypt.org/download/WinDivert-$version-A.zip"
$root = Split-Path -Parent $PSScriptRoot
$dest = Join-Path $root "crates\snibypass-app\src-tauri\windivert"
$zip = Join-Path $env:TEMP "WinDivert-$version-A.zip"
$extract = Join-Path $env:TEMP "WinDivert-$version-A"

Invoke-WebRequest -Uri $url -OutFile $zip
if (Test-Path $extract) { Remove-Item $extract -Recurse -Force }
Expand-Archive -Path $zip -DestinationPath $extract

$dll = Get-ChildItem $extract -Recurse -Filter "WinDivert.dll" |
    Where-Object { $_.FullName -match "x64" } | Select-Object -First 1
$sys = Get-ChildItem $extract -Recurse -Filter "WinDivert64.sys" | Select-Object -First 1
$lic = Get-ChildItem $extract -Recurse -Filter "LICENSE*" | Select-Object -First 1
if (-not $dll -or -not $sys) { throw "WinDivert.dll/WinDivert64.sys not found in $url" }

New-Item -ItemType Directory -Force -Path $dest | Out-Null
Copy-Item $dll.FullName (Join-Path $dest "WinDivert.dll") -Force
Copy-Item $sys.FullName (Join-Path $dest "WinDivert64.sys") -Force
if ($lic) { Copy-Item $lic.FullName (Join-Path $dest "LICENSE.txt") -Force }
else { "WinDivert $version - LGPL-3.0 - https://reqrypt.org/windivert.html" |
    Set-Content (Join-Path $dest "LICENSE.txt") }
Write-Host "WinDivert $version staged in $dest (LGPL-3.0, official reqrypt.org package)"
