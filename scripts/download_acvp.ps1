$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$commit = "975de31eb83d87039ec88934fdc47d8c312b892d"
$rawRoot = Join-Path $repoRoot "data\raw"
$target = Join-Path $rawRoot "ACVP-Server"
$metadata = Join-Path $rawRoot "acvp_download_metadata.json"
$archive = Join-Path $env:TEMP "ACVP-Server-$commit-$PID.zip"
$extractRoot = Join-Path $env:TEMP "ACVP-Server-$commit-$PID"
$url = "https://codeload.github.com/usnistgov/ACVP-Server/zip/$commit"

if (Test-Path -LiteralPath $target) {
    throw "Dataset folder already exists: $target. Remove or rename it manually before downloading."
}
if (Test-Path -LiteralPath $metadata) {
    $existingMetadata = Get-Content -LiteralPath $metadata -Raw | ConvertFrom-Json
    if ($existingMetadata.source_commit -ne $commit) {
        throw "Existing download metadata references another commit: $metadata"
    }
}

try {
    Invoke-WebRequest -Uri $url -OutFile $archive
    Expand-Archive -LiteralPath $archive -DestinationPath $extractRoot
    $source = Join-Path $extractRoot "ACVP-Server-$commit"
    $prompt = Join-Path $source "gen-val\json-files\ACVP-AES-GCM-1.0\prompt.json"
    if (-not (Test-Path -LiteralPath $prompt -PathType Leaf)) {
        throw "Downloaded archive does not contain the expected AES-GCM vectors."
    }

    New-Item -ItemType Directory -Force -Path $rawRoot | Out-Null
    Move-Item -LiteralPath $source -Destination $target
    if (-not (Test-Path -LiteralPath $metadata)) {
        @{
            source = "NIST ACVP-Server"
            source_commit = $commit
            downloaded_at_utc = [DateTime]::UtcNow.ToString("o")
            source_url = $url
        } | ConvertTo-Json | Set-Content -LiteralPath $metadata -Encoding UTF8
    }
    Write-Output "ACVP-Server commit $commit installed at $target"
}
finally {
    if (Test-Path -LiteralPath $archive) {
        Remove-Item -LiteralPath $archive -Force
    }
    if (Test-Path -LiteralPath $extractRoot) {
        Remove-Item -LiteralPath $extractRoot -Recurse -Force
    }
}
