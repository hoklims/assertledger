# AssertLedger zero-dependency verified Windows installer (PowerShell 5.1+ & 7+)
# Usage:
#   irm https://hoklims.github.io/assertledger/install.ps1 | iex
#   .\install.ps1 -Version v3.1.0 -InstallDir "$env:LOCALAPPDATA\AssertLedger\bin"

[CmdletBinding()]
param(
    [Parameter()]
    [string]$Version = $env:ASSERTLEDGER_VERSION,

    [Parameter()]
    [string]$InstallDir = $(if ($env:ASSERTLEDGER_INSTALL_DIR) { $env:ASSERTLEDGER_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'AssertLedger\bin' })
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {
    # PowerShell 7+ / modern .NET manages TLS negotiation automatically.
}

$Repo = 'hoklims/assertledger'
$ApiLatestUrl = "https://api.github.com/repos/$Repo/releases/latest"
$ReleaseDownloadBase = "https://github.com/$Repo/releases/download"
$Target = 'x86_64-pc-windows-msvc'

if (-not [Environment]::Is64BitOperatingSystem) {
    throw "Unsupported 32-bit Windows environment. AssertLedger prebuilt Windows binaries require 64-bit Windows ($Target)."
}

function Resolve-ReleaseTag {
    param([string]$RequestedVersion)

    if ([string]::IsNullOrWhiteSpace($RequestedVersion) -or $RequestedVersion -eq 'latest') {
        $headers = @{
            'Accept'     = 'application/vnd.github+json'
            'User-Agent' = 'assertledger-installer'
        }
        if (-not [string]::IsNullOrWhiteSpace($env:GITHUB_TOKEN)) {
            $headers['Authorization'] = "Bearer $env:GITHUB_TOKEN"
        }
        $release = Invoke-RestMethod -Uri $ApiLatestUrl -Headers $headers -UseBasicParsing
        if (-not $release -or [string]::IsNullOrWhiteSpace($release.tag_name)) {
            throw "Could not determine latest release tag from $ApiLatestUrl (pass -Version vX.Y.Z to pin a release)."
        }
        return [string]$release.tag_name
    }

    if ($RequestedVersion.StartsWith('v')) {
        return $RequestedVersion
    }
    return "v$RequestedVersion"
}

function Add-ToUserPathIdempotent {
    param([string]$Directory)

    $normalizedTarget = $Directory.Trim().TrimEnd('\')
    $currentUserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $entries = @()
    if (-not [string]::IsNullOrEmpty($currentUserPath)) {
        $entries = $currentUserPath.Split(';') | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
    }

    $alreadyInUserPath = $false
    foreach ($entry in $entries) {
        if ($entry.Trim().TrimEnd('\').Equals($normalizedTarget, [System.StringComparison]::OrdinalIgnoreCase)) {
            $alreadyInUserPath = $true
            break
        }
    }

    if (-not $alreadyInUserPath) {
        $newUserPath = if ($entries.Count -gt 0) {
            ($entries -join ';') + ';' + $Directory
        } else {
            $Directory
        }
        [Environment]::SetEnvironmentVariable('Path', $newUserPath, 'User')
        Write-Host "  Added $Directory to User PATH (restart open shells if needed)."
    }

    $sessionEntries = @()
    if (-not [string]::IsNullOrEmpty($env:Path)) {
        $sessionEntries = $env:Path.Split(';') | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
    }
    $alreadyInSession = $false
    foreach ($entry in $sessionEntries) {
        if ($entry.Trim().TrimEnd('\').Equals($normalizedTarget, [System.StringComparison]::OrdinalIgnoreCase)) {
            $alreadyInSession = $true
            break
        }
    }
    if (-not $alreadyInSession) {
        $env:Path = "$Directory;$env:Path"
    }
}

$tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("assertledger-install-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tempDir -Force | Out-Null

try {
    $tag = Resolve-ReleaseTag -RequestedVersion $Version
    $archiveBase = "assertledger-$tag-$Target"
    $archiveName = "$archiveBase.zip"
    $archiveUrl = "$ReleaseDownloadBase/$tag/$archiveName"
    $checksumsUrl = "$ReleaseDownloadBase/$tag/SHA256SUMS.txt"

    $archivePath = Join-Path $tempDir $archiveName
    $checksumsPath = Join-Path $tempDir 'SHA256SUMS.txt'

    Write-Host "Installing AssertLedger $tag ($Target)..."
    Write-Host "  Downloading $archiveName"
    Invoke-WebRequest -Uri $archiveUrl -OutFile $archivePath -UseBasicParsing

    Write-Host "  Downloading SHA256SUMS.txt"
    Invoke-WebRequest -Uri $checksumsUrl -OutFile $checksumsPath -UseBasicParsing

    $expectedHash = $null
    foreach ($line in (Get-Content -Path $checksumsPath)) {
        if ($line -match '^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$') {
            $candidateHash = $Matches[1].ToLowerInvariant()
            $candidateFile = $Matches[2].Trim()
            if ($candidateFile -eq $archiveName) {
                $expectedHash = $candidateHash
                break
            }
        }
    }

    if ([string]::IsNullOrWhiteSpace($expectedHash)) {
        throw "Checksum entry for '$archiveName' was not found in SHA256SUMS.txt. Aborting without installing."
    }

    $actualHash = (Get-FileHash -Path $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -ne $expectedHash) {
        throw "SHA-256 verification failed for '$archiveName'! Expected: $expectedHash, Actual: $actualHash. Aborting without installing."
    }
    Write-Host "  Verified SHA-256: $actualHash"

    $extractDir = Join-Path $tempDir 'extract'
    Expand-Archive -Path $archivePath -DestinationPath $extractDir -Force

    $nestedDir = Join-Path $extractDir $archiveBase
    $sourceDir = if (Test-Path (Join-Path $nestedDir 'assertledger.exe')) { $nestedDir } else { $extractDir }

    $srcAssertLedger = Join-Path $sourceDir 'assertledger.exe'
    $srcTestForge = Join-Path $sourceDir 'testforge.exe'

    if (-not (Test-Path $srcAssertLedger)) {
        throw "Release archive '$archiveName' did not contain 'assertledger.exe'."
    }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $destAssertLedger = Join-Path $InstallDir 'assertledger.exe'
    $destTestForge = Join-Path $InstallDir 'testforge.exe'

    Copy-Item -Path $srcAssertLedger -Destination $destAssertLedger -Force
    if (Test-Path $srcTestForge) {
        Copy-Item -Path $srcTestForge -Destination $destTestForge -Force
    } else {
        Copy-Item -Path $srcAssertLedger -Destination $destTestForge -Force
    }

    Add-ToUserPathIdempotent -Directory $InstallDir

    $installedVersion = ''
    try {
        $installedVersion = (& $destAssertLedger version | Out-String).Trim()
    } catch {
        $installedVersion = ''
    }

    Write-Host ''
    Write-Host 'Installed successfully:'
    Write-Host "  binary:  $destAssertLedger"
    Write-Host "  alias:   $destTestForge"
    if (-not [string]::IsNullOrWhiteSpace($installedVersion)) {
        Write-Host "  version: $installedVersion"
    }
    Write-Host ''
    Write-Host 'Next steps:'
    Write-Host '  assertledger demo --allow-unsafe-execution'
    Write-Host '  assertledger doctor .'
} finally {
    if (Test-Path $tempDir) {
        Remove-Item -Path $tempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
