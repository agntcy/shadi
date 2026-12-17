# Copyright AGNTCY Contributors (https://github.com/agntcy)
# SPDX-License-Identifier: Apache-2.0
#
# Install shadictl — the shadi CLI (Windows, x64 and ARM64).
# Linux users: use install.sh (curl -fsSL https://agntcy.github.io/shadi/install.sh | bash).
#
# Usage (Windows PowerShell 5.1 or PowerShell 7+):
#   irm https://agntcy.github.io/shadi/install.ps1 | iex
#
# Environment overrides:
#   SHADI_VERSION                    Install a specific version such as 0.6.0,
#                                    v0.6.0, or agntcy-shadi-cli-v0.6.0.
#   SHADI_INSTALL_DIR                Directory to place shadictl.exe
#                                    (default: %LOCALAPPDATA%\Programs\shadictl).
#   SHADI_RELEASES_FEED_URL          Override the releases Atom feed URL used to
#                                    resolve the latest version (tried first).
#   SHADI_RELEASES_API_URL           Override the GitHub releases API URL used as
#                                    a fallback to resolve the latest version.
#   SHADI_RELEASE_DOWNLOAD_BASE_URL  Override the release asset download base URL.
#   GITHUB_TOKEN                     Optional token used for the releases API call
#                                    to avoid anonymous rate limits.
#
# On ARM64 Windows the native aarch64 build is installed. Releases published
# before that build existed only carry the x86_64 archive, so the script falls
# back to it, which ARM64 Windows runs under emulation.

# Everything runs inside a function and fails with `throw`, never `exit`:
# under `irm | iex` the script shares the caller's session, and `exit` would
# close the user's PowerShell window.
function Install-Shadictl {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'

    $repo = 'agntcy/shadi'
    $binaryName = 'shadictl'
    $releasePrefix = 'agntcy-shadi-cli-v'

    # Windows PowerShell 5.1 may not offer TLS 1.2 by default; GitHub requires it.
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    # Ask the OS rather than the process: an x64 PowerShell running under
    # emulation on ARM64 Windows reports AMD64 in PROCESSOR_ARCHITECTURE.
    $arch = $null
    try { $arch = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString() } catch { }
    if (-not $arch) {
        $arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
    }
    $archName = $arch.ToUpperInvariant()
    if ($archName -eq 'X64' -or $archName -eq 'AMD64') {
        $targets = @('x86_64-pc-windows-msvc')
    } elseif ($archName -eq 'ARM64') {
        $targets = @('aarch64-pc-windows-msvc', 'x86_64-pc-windows-msvc')
    } else {
        throw "unsupported Windows architecture $arch; shadictl is published for x64 and ARM64"
    }

    if ($env:SHADI_VERSION) {
        $version = $env:SHADI_VERSION -replace "^$releasePrefix", '' -replace '^v', ''
        if (-not $version) { throw 'SHADI_VERSION must not be empty' }
        $tag = "$releasePrefix$version"
    } else {
        $feedUrl = if ($env:SHADI_RELEASES_FEED_URL) { $env:SHADI_RELEASES_FEED_URL } else { "https://github.com/$repo/releases.atom" }
        $apiUrl = if ($env:SHADI_RELEASES_API_URL) { $env:SHADI_RELEASES_API_URL } else { "https://api.github.com/repos/$repo/releases?per_page=100" }
        $pattern = [regex]::Escape($releasePrefix) + '\d+\.\d+\.\d+'
        $tag = $null

        # Prefer the Atom feed: it is not subject to the anonymous API rate limit.
        try {
            $feed = (Invoke-WebRequest -UseBasicParsing -Uri $feedUrl).Content
            $match = [regex]::Match($feed, "/releases/tag/($pattern)`"")
            if ($match.Success) { $tag = $match.Groups[1].Value }
        } catch { }

        if (-not $tag) {
            $headers = @{}
            if ($env:GITHUB_TOKEN) { $headers['Authorization'] = "Bearer $env:GITHUB_TOKEN" }
            try {
                $releases = Invoke-RestMethod -UseBasicParsing -Uri $apiUrl -Headers $headers
            } catch {
                throw "failed to resolve the latest release from $feedUrl or $apiUrl (set SHADI_VERSION to skip this lookup)"
            }
            $tag = $releases | ForEach-Object { $_.tag_name } | Where-Object { $_ -match "^$pattern$" } | Select-Object -First 1
            if (-not $tag) { throw "no $releasePrefix* release found at $apiUrl (set SHADI_VERSION to override)" }
        }
        $version = $tag.Substring($releasePrefix.Length)
    }

    $installDir = if ($env:SHADI_INSTALL_DIR) { $env:SHADI_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "Programs\$binaryName" }
    $baseUrl = if ($env:SHADI_RELEASE_DOWNLOAD_BASE_URL) { $env:SHADI_RELEASE_DOWNLOAD_BASE_URL } else { "https://github.com/$repo/releases/download" }
    $releaseUrl = "$($baseUrl.TrimEnd('/'))/$tag"

    $workDir = Join-Path ([IO.Path]::GetTempPath()) ([IO.Path]::GetRandomFileName())
    New-Item -ItemType Directory -Path $workDir | Out-Null
    try {
        # Try the native build first. Only a failed download moves on to the next
        # target; a checksum mismatch below always aborts.
        $archiveStem = $null
        $archiveName = $null
        $archivePath = $null
        $checksumPath = $null
        $downloadError = $null
        for ($i = 0; $i -lt $targets.Count; $i++) {
            $target = $targets[$i]
            $archiveStem = "$binaryName-v$version-$target"
            $archiveName = "$archiveStem.zip"
            $archivePath = Join-Path $workDir $archiveName
            $checksumPath = "$archivePath.sha256"
            try {
                Write-Host "==> downloading $archiveName"
                Invoke-WebRequest -UseBasicParsing -Uri "$releaseUrl/$archiveName" -OutFile $archivePath
                Write-Host "==> downloading $archiveName.sha256"
                Invoke-WebRequest -UseBasicParsing -Uri "$releaseUrl/$archiveName.sha256" -OutFile $checksumPath
                $downloadError = $null
                break
            } catch {
                $downloadError = "release $tag has no asset $archiveName ($($_.Exception.Message))"
                if ($i -lt $targets.Count - 1) {
                    Write-Warning "$downloadError; trying $($targets[$i + 1])"
                }
            }
        }
        if ($downloadError) { throw $downloadError }

        $expected = ((Get-Content -Raw $checksumPath).Trim() -split '\s+')[0].ToLowerInvariant()
        $actual = (Get-FileHash -Algorithm SHA256 -Path $archivePath).Hash.ToLowerInvariant()
        if (-not $expected) { throw "checksum file $archiveName.sha256 did not contain a SHA-256 value" }
        if ($expected -ne $actual) { throw 'downloaded archive checksum mismatch' }
        Write-Host "==> verified $archiveName"

        $extractDir = Join-Path $workDir 'extract'
        Expand-Archive -Path $archivePath -DestinationPath $extractDir
        $binaryPath = Join-Path $extractDir "$archiveStem\$binaryName.exe"
        if (-not (Test-Path -PathType Leaf $binaryPath)) {
            throw "release archive did not contain $archiveStem\$binaryName.exe"
        }

        try {
            New-Item -ItemType Directory -Force -Path $installDir | Out-Null
        } catch {
            throw "could not create $installDir; set SHADI_INSTALL_DIR to a writable directory"
        }
        $destination = Join-Path $installDir "$binaryName.exe"
        # Stage next to the destination, then rename, so a failed copy never
        # leaves a half-written shadictl.exe behind.
        $staged = Join-Path $installDir ".$binaryName.tmp.$([IO.Path]::GetRandomFileName()).exe"
        Copy-Item -Path $binaryPath -Destination $staged
        Move-Item -Force -Path $staged -Destination $destination
    } finally {
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $workDir
    }

    Write-Host "==> installed $binaryName $version to $destination"

    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $onPath = @($env:Path -split ';') + @("$userPath" -split ';') | Where-Object { $_.TrimEnd('\') -ieq $installDir.TrimEnd('\') }
    if (-not $onPath) {
        Write-Warning "$installDir is not on PATH"
        Write-Warning "add it for your user with: [Environment]::SetEnvironmentVariable('Path', `"$installDir;`$([Environment]::GetEnvironmentVariable('Path', 'User'))`", 'User')"
        Write-Warning 'then open a new terminal'
    }
}

Install-Shadictl
