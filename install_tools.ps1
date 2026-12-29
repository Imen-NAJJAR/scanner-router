# Installs the scanners with fixed versions and checks their SHA-256 fingerprints.
# Usage:  .\install_tools.ps1
#         .\install_tools.ps1 -ToolsDir tools_test     (install in another folder, for testing)
param([string]$ToolsDir = "$PSScriptRoot\tools", [switch]$WithCodeQL)

$ErrorActionPreference = "Stop"                # stop at the first error
$ProgressPreference = "SilentlyContinue"       # makes downloads much faster
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$Tools = @(
    @{ Name = "gitleaks"
       Url  = "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_windows_x64.zip"
       Hash = "d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e" },
    @{ Name = "trivy"
       Url  = "https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_windows-64bit.zip"
       Hash = "a9edb7f1fa8cc1617368dc9012a949448f37e0649f3995028bf15d0915115ceb" },
    @{ Name = "osv-scanner"
       Url  = "https://github.com/google/osv-scanner/releases/download/v2.8.0/osv-scanner_windows_amd64.exe"
       Hash = "ab2fb619a98d3288f99d275e4076054abf70d0acdc79b27a88c083533d2aed47" }
)

if ($WithCodeQL) {                             # optional, because it is a very big download
    $Tools += @{ Name = "codeql"
       Url  = "https://github.com/github/codeql-action/releases/download/codeql-bundle-v2.27.7/codeql-bundle-win64.tar.gz"
       Hash = "567208220678647fa65691b3b697beea6d942c3c751bb3719575a36222929c56" }
}

function Install-Tool($Tool) {
    $file = Join-Path $Temp (Split-Path $Tool.Url -Leaf)
    Write-Host "Downloading $($Tool.Name) ..."
    Invoke-WebRequest $Tool.Url -OutFile $file -UseBasicParsing

    $actual = (Get-FileHash $file -Algorithm SHA256).Hash
    if ($actual -ne $Tool.Hash) {
        throw "$($Tool.Name): wrong SHA-256, nothing installed. Expected $($Tool.Hash), got $actual"
    }

    if ($file -like "*.tar.gz") {              # CodeQL: a whole folder, not one program
        tar -xzf $file -C $ToolsDir
        if ($LASTEXITCODE -ne 0) { throw "$($Tool.Name): could not unpack" }
        Write-Host "  OK: fingerprint correct, installed in $ToolsDir"
        return
    }
    $exe = Join-Path $ToolsDir "$($Tool.Name).exe"
    if ($file -like "*.zip") {
        $folder = Join-Path $Temp $Tool.Name
        Expand-Archive $file -DestinationPath $folder -Force
        Copy-Item (Join-Path $folder "$($Tool.Name).exe") $exe -Force
    } else {
        Copy-Item $file $exe -Force
    }
    Write-Host "  OK: fingerprint correct, installed in $exe"
}

$Temp = Join-Path ([IO.Path]::GetTempPath()) "scanner-router-install"
New-Item -ItemType Directory -Force $ToolsDir, $Temp | Out-Null
try {
    foreach ($tool in $Tools) { Install-Tool $tool }
    Write-Host "All tools are installed."
} finally {
    Remove-Item $Temp -Recurse -Force          # always clean up, even after an error
}