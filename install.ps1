$ErrorActionPreference = "Stop"

$repo = "Tanagon492547/crunx-cli"
$target = "x86_64-pc-windows-msvc"
$installDir = Join-Path $env:LOCALAPPDATA "crux\bin"

if ($env:CRUX_VERSION) {
    $tag = if ($env:CRUX_VERSION.StartsWith("v")) { $env:CRUX_VERSION } else { "v$($env:CRUX_VERSION)" }
} else {
    Write-Host "[crux] Resolving latest release tag..." -ForegroundColor Cyan
    $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$repo/releases/latest" -Headers @{ "User-Agent" = "crux-installer" }
    $tag = $release.tag_name
}

if (-not $tag) {
    throw "Could not determine CRUX release tag from GitHub."
}

$archiveName = "crux-$tag-$target.zip"
$baseUrl = "https://github.com/$repo/releases/download/$tag"
$tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("crux-install-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $tempDir | Out-Null

try {
    $zipPath = Join-Path $tempDir $archiveName
    $sumsPath = Join-Path $tempDir "SHA256SUMS.txt"

    Write-Host "[crux] Downloading $archiveName..." -ForegroundColor Cyan
    Invoke-WebRequest -Uri "$baseUrl/$archiveName" -OutFile $zipPath
    Invoke-WebRequest -Uri "$baseUrl/SHA256SUMS.txt" -OutFile $sumsPath

    $expectedLine = Get-Content $sumsPath | Where-Object { $_ -match [regex]::Escape($archiveName) } | Select-Object -First 1
    if (-not $expectedLine) {
        throw "Checksum entry for '$archiveName' not found in SHA256SUMS.txt."
    }
    $expectedHash = ($expectedLine -split '\s+')[0].Trim().ToLowerInvariant()
    $actualHash = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()

    if ($actualHash -ne $expectedHash) {
        throw "SHA-256 mismatch! Expected $expectedHash, got $actualHash."
    }
    Write-Host "[crux] SHA-256 verified." -ForegroundColor Green

    $extractDir = Join-Path $tempDir "unpacked"
    Expand-Archive -Path $zipPath -DestinationPath $extractDir -Force

    New-Item -ItemType Directory -Force -Path $installDir | Out-Null
    Copy-Item -Path (Join-Path $extractDir "crux.exe") -Destination (Join-Path $installDir "crux.exe") -Force

    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if (-not $userPath) { $userPath = "" }
    $parts = $userPath -split ';' | Where-Object { $_ -ne "" }
    if ($parts -notcontains $installDir) {
        $newPath = if ($userPath.Trim() -eq "") { $installDir } else { "$userPath;$installDir" }
        [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
        Write-Host "[crux] Added $installDir to User PATH (restart terminal for new windows)." -ForegroundColor Yellow
    }
    if (($env:Path -split ';') -notcontains $installDir) {
        $env:Path = "$env:Path;$installDir"
    }

    Write-Host ""
    Write-Host "CRUX $tag installed successfully!" -ForegroundColor Green
    Write-Host "  Binary    : $installDir\crux.exe"
    Write-Host "  Standalone: crux init  ->  crux scan --diff"
    Write-Host "  Client PC : crux login http://<HOST_IP>:4815  ->  crux scan --diff"
    Write-Host "  Help      : crux help"
} finally {
    if (Test-Path $tempDir) {
        Remove-Item -Path $tempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
