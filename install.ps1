<#
.SYNOPSIS
  Automatic AMASA setup for Windows (PowerShell 5.1+).

.DESCRIPTION
  One command from the AMASA folder:

      powershell -ExecutionPolicy Bypass -File .\install.ps1

  This script is idempotent and needs no administrator rights. It:
    1. Finds Python 3.10+ (installs it with winget when missing and winget
       is available), creates .venv and installs requirements.txt.
    2. Finds 64-bit Java 11+ (installs Eclipse Temurin 21 JDK with winget
       when missing/old and winget is available).
    3. Downloads the latest official JADX release zip from
       github.com/skylot/jadx and the latest official Apktool jar from
       github.com/iBotPeaches/Apktool, plus the official apktool.bat
       wrapper, into a per-user tools folder.
    4. Adds the JADX bin folder and the Apktool folder to the *user* PATH
       (and to the current session), then verifies java/jadx/apktool.

  Downloads are verified against the SHA-256 digest published by the
  GitHub release API when one is present. Nothing is downloaded from any
  mirror. If a step cannot be completed the script stops with a clear
  error and the manual fallback link; see docs/INSTALL.md.

  Already downloaded JADX/Apktool yourself? You can also just drop them
  into the repo-local tools folder (AMASA\tools\jadx\bin\jadx.bat or
  the extracted AMASA\tools\jadx-<version>\bin folder, and
  AMASA\tools\apktool\apktool.bat + apktool.jar). AMASA detects
  repo-local tools automatically before PATH, no PATH editing needed,
  and this script will find and verify them instead of re-downloading.

.PARAMETER ToolsDir
  Where JADX/Apktool are installed.
  Default: the repo-local tools folder next to this script (AMASA\tools).
  Example override: -ToolsDir "$env:LOCALAPPDATA\AMASA\tools"

.PARAMETER Force
  Re-download JADX/Apktool even if working copies are already on PATH.

.PARAMETER SkipPythonDeps
  Skip creating .venv / installing requirements.txt.

.PARAMETER SkipJava
  Do not install Java with winget; only check for it.
#>
[CmdletBinding()]
param(
    [string]$ToolsDir = (Join-Path $PSScriptRoot 'tools'),
    [switch]$Force,
    [switch]$SkipPythonDeps,
    [switch]$SkipJava
)

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$JadxApiUrl = 'https://api.github.com/repos/skylot/jadx/releases/latest'
$ApktoolApiUrl = 'https://api.github.com/repos/iBotPeaches/Apktool/releases/latest'
$ApktoolBatUrl = 'https://raw.githubusercontent.com/iBotPeaches/Apktool/master/scripts/windows/apktool.bat'
$ManualGuide = 'docs/INSTALL.md (Windows section, manual fallback)'

function Write-Step([string]$Message) {
    Write-Host ''
    Write-Host "==> $Message" -ForegroundColor Cyan
}

function Fail([string]$Message) {
    Write-Host ''
    Write-Host "ERROR: $Message" -ForegroundColor Red
    Write-Host "Manual fallback: $ManualGuide"
    exit 1
}

function Refresh-Path {
    $machine = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $user = [Environment]::GetEnvironmentVariable('Path', 'User')
    $parts = @($machine, $user) | Where-Object { $_ }
    if ($parts) { $env:Path = ($parts -join ';') }
}

function Add-ToUserPath([string]$Directory) {
    if (-not (Test-Path -LiteralPath $Directory)) {
        Fail "Cannot add missing folder to PATH: $Directory"
    }
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $entries = @()
    if ($userPath) { $entries = $userPath -split ';' | Where-Object { $_ } }
    $already = $entries | Where-Object {
        $_.TrimEnd('\') -ieq $Directory.TrimEnd('\')
    }
    if (-not $already) {
        $newPath = (@($entries) + $Directory) -join ';'
        [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
        Write-Host "Added to user PATH: $Directory"
    } else {
        Write-Host "Already on user PATH: $Directory"
    }
    if (($env:Path -split ';') -notcontains $Directory) {
        $env:Path = "$env:Path;$Directory"
    }
}

function Invoke-Native {
    # Run a native command, capture combined output, return exit code + text.
    # Java writes -version to stderr, so stderr must not become a PS error.
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [string[]]$Arguments = @()
    )
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & $FilePath @Arguments 2>&1 | Out-String
        $code = $LASTEXITCODE
    } catch {
        return @{ ExitCode = 1; Output = $_.Exception.Message }
    } finally {
        $ErrorActionPreference = $previous
    }
    return @{ ExitCode = $code; Output = $output.Trim() }
}

function Get-CommandPath([string]$Name) {
    $cmd = Get-Command $Name -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmd) { return $cmd.Source }
    return $null
}

function Get-RepoLocalTool([string]$Name) {
    # Mirror of amasa/system_requirements.py repo_local_tool(): downloads
    # dropped into AMASA\tools are detected before PATH.
    $tools = Join-Path $RepoRoot 'tools'
    if (-not (Test-Path -LiteralPath $tools)) { return $null }
    if ($Name -eq 'jadx') {
        $roots = @((Join-Path $tools 'jadx'))
        $roots += @(Get-ChildItem -LiteralPath $tools -Directory -Filter 'jadx-*' -ErrorAction SilentlyContinue | Sort-Object Name -Descending | ForEach-Object { $_.FullName })
        foreach ($root in $roots) {
            foreach ($file in @('jadx.bat', 'jadx.cmd', 'jadx.exe', 'jadx')) {
                $candidate = Join-Path (Join-Path $root 'bin') $file
                if (Test-Path -LiteralPath $candidate) { return $candidate }
            }
        }
        return $null
    }
    if ($Name -eq 'apktool') {
        $roots = @((Join-Path $tools 'apktool'))
        $roots += @(Get-ChildItem -LiteralPath $tools -Directory -Filter 'apktool-*' -ErrorAction SilentlyContinue | Sort-Object Name -Descending | ForEach-Object { $_.FullName })
        foreach ($root in $roots) {
            foreach ($file in @('apktool.bat', 'apktool.cmd', 'apktool.exe', 'apktool', 'apktool.jar')) {
                $candidate = Join-Path $root $file
                if (Test-Path -LiteralPath $candidate) { return $candidate }
            }
            $jar = Get-ChildItem -LiteralPath $root -File -Filter 'apktool_*.jar' -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 1
            if ($jar) { return $jar.FullName }
        }
        foreach ($file in @('apktool.bat', 'apktool.cmd', 'apktool.exe', 'apktool', 'apktool.jar')) {
            $candidate = Join-Path $tools $file
            if (Test-Path -LiteralPath $candidate) { return $candidate }
        }
        $jar = Get-ChildItem -LiteralPath $tools -File -Filter 'apktool_*.jar' -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 1
        if ($jar) { return $jar.FullName }
        return $null
    }
    return $null
}

function Test-Winget {
    return [bool](Get-CommandPath 'winget')
}

function Install-WithWinget([string]$Id, [string]$Label) {
    Write-Host "Installing $Label with winget ($Id)..."
    $result = Invoke-Native 'winget' @(
        'install', '--id', $Id, '-e', '--silent',
        '--accept-package-agreements', '--accept-source-agreements')
    if ($result.Output) { Write-Host $result.Output }
    # winget returns non-zero when the package is already installed/up to date
    # in some versions; the caller's re-check is the real verdict.
    Refresh-Path
}

function Get-JavaMajor {
    $java = Get-CommandPath 'java'
    if (-not $java) { return $null }
    $result = Invoke-Native $java @('-version')
    if ($result.Output -match 'version "(\d+)(?:\.(\d+))?') {
        $major = [int]$Matches[1]
        if ($major -eq 1 -and $Matches[2]) { $major = [int]$Matches[2] }
        return @{ Major = $major; Path = $java; Output = $result.Output }
    }
    return $null
}

function Get-Python {
    foreach ($candidate in @(
            @{ Exe = 'py'; Args = @('-3') },
            @{ Exe = 'python'; Args = @() },
            @{ Exe = 'python3'; Args = @() })) {
        $path = Get-CommandPath $candidate.Exe
        if (-not $path) { continue }
        $probeArgs = @($candidate.Args) + @(
            '-c', 'import sys; print("%d.%d" % sys.version_info[:2])')
        $result = Invoke-Native $path $probeArgs
        if ($result.ExitCode -eq 0 -and $result.Output -match '^(\d+)\.(\d+)') {
            $version = [version]("{0}.{1}" -f $Matches[1], $Matches[2])
            if ($version -ge [version]'3.10') {
                return @{ Exe = $path; Args = $candidate.Args; Version = $version }
            }
            Write-Host "Found Python $version at $path, but AMASA needs 3.10+."
        }
    }
    return $null
}

function Get-LatestReleaseAsset {
    param(
        [Parameter(Mandatory = $true)][string]$ApiUrl,
        [Parameter(Mandatory = $true)][string]$AssetPattern,
        [Parameter(Mandatory = $true)][string]$Label
    )
    Write-Host "Checking latest official $Label release..."
    try {
        $release = Invoke-RestMethod -Uri $ApiUrl -Headers @{
            'User-Agent' = 'AMASA-install.ps1'
            'Accept' = 'application/vnd.github+json'
        }
    } catch {
        Fail "Could not reach the official $Label release API ($ApiUrl): $($_.Exception.Message) Check your internet connection and try again."
    }
    $asset = $release.assets |
        Where-Object { $_.name -match $AssetPattern } |
        Select-Object -First 1
    if (-not $asset) {
        Fail "No asset matching '$AssetPattern' in the latest official $Label release ($($release.html_url))."
    }
    if ($asset.browser_download_url -notmatch '^https://github\.com/') {
        Fail "Refusing non-official $Label download URL: $($asset.browser_download_url)"
    }
    return @{ Release = $release; Asset = $asset }
}

function Save-VerifiedDownload {
    param(
        [Parameter(Mandatory = $true)][string]$Url,
        [Parameter(Mandatory = $true)][string]$OutFile,
        [string]$ExpectedDigest,
        [Parameter(Mandatory = $true)][string]$Label
    )
    Write-Host "Downloading $Label from $Url"
    try {
        Invoke-WebRequest -Uri $Url -OutFile $OutFile -UseBasicParsing -Headers @{
            'User-Agent' = 'AMASA-install.ps1'
        }
    } catch {
        Fail "Download of $Label failed: $($_.Exception.Message)"
    }
    if (-not (Test-Path -LiteralPath $OutFile) -or
            (Get-Item -LiteralPath $OutFile).Length -eq 0) {
        Fail "Download of $Label produced an empty file: $OutFile"
    }
    if ($ExpectedDigest -and $ExpectedDigest -match '^sha256:([0-9a-fA-F]{64})$') {
        $actual = (Get-FileHash -LiteralPath $OutFile -Algorithm SHA256).Hash
        if ($actual -ine $Matches[1]) {
            Remove-Item -LiteralPath $OutFile -Force -ErrorAction SilentlyContinue
            Fail "SHA-256 mismatch for $Label (expected $($Matches[1]), got $actual). The download was deleted; try again."
        }
        Write-Host "SHA-256 verified for $Label."
    }
}

try {
    Write-Host 'AMASA Windows setup (automatic: Python deps + Java + JADX + Apktool)'
    Write-Host "Tools folder: $ToolsDir"
    New-Item -ItemType Directory -Force -Path $ToolsDir | Out-Null
    $downloadDir = Join-Path $ToolsDir '.downloads'
    New-Item -ItemType Directory -Force -Path $downloadDir | Out-Null

    # --- Python + dependencies ---------------------------------------------
    if (-not $SkipPythonDeps) {
        Write-Step 'Python 3.10+ and AMASA dependencies'
        $python = Get-Python
        if (-not $python -and (Test-Winget)) {
            Install-WithWinget 'Python.Python.3.12' 'Python 3.12'
            $python = Get-Python
        }
        if (-not $python) {
            Fail 'Python 3.10+ was not found and could not be installed automatically (winget unavailable or install failed). Install it from https://www.python.org/downloads/windows/ (tick "Add python.exe to PATH"), open a new PowerShell window, and re-run this script.'
        }
        Write-Host "Python $($python.Version): $($python.Exe)"
        $venvPython = Join-Path $RepoRoot '.venv\Scripts\python.exe'
        if (-not (Test-Path -LiteralPath $venvPython)) {
            Write-Host 'Creating .venv ...'
            $venvArgs = @($python.Args) + @('-m', 'venv', (Join-Path $RepoRoot '.venv'))
            $result = Invoke-Native $python.Exe $venvArgs
            if ($result.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $venvPython)) {
                Fail "Creating .venv failed: $($result.Output)"
            }
        }
        Write-Host 'Installing requirements.txt into .venv ...'
        $result = Invoke-Native $venvPython @(
            '-m', 'pip', 'install', '--upgrade', 'pip')
        if ($result.ExitCode -ne 0) {
            Write-Host $result.Output
            Fail 'Upgrading pip in .venv failed (see output above).'
        }
        $result = Invoke-Native $venvPython @(
            '-m', 'pip', 'install', '-r', (Join-Path $RepoRoot 'requirements.txt'))
        if ($result.Output) { Write-Host $result.Output }
        if ($result.ExitCode -ne 0) {
            Fail 'Installing requirements.txt failed (see output above).'
        }
    }

    # --- Java ---------------------------------------------------------------
    Write-Step 'Java 11+ (64-bit)'
    $java = Get-JavaMajor
    if ((-not $java -or $java.Major -lt 11) -and -not $SkipJava) {
        if (Test-Winget) {
            Install-WithWinget 'EclipseAdoptium.Temurin.21.JDK' 'Eclipse Temurin 21 JDK'
            $java = Get-JavaMajor
        } else {
            Write-Host 'winget is not available on this machine.'
        }
    }
    if (-not $java -or $java.Major -lt 11) {
        Fail 'Java 11+ (64-bit) was not found. Install it with: winget install --id EclipseAdoptium.Temurin.21.JDK -e  (or from https://adoptium.net), open a new PowerShell window, and re-run this script. JADX/Apktool cannot run without Java.'
    }
    Write-Host "Java $($java.Major): $($java.Path)"

    # --- JADX ---------------------------------------------------------------
    Write-Step 'JADX (official release)'
    $jadxDir = Join-Path $ToolsDir 'jadx'
    $jadxBin = Join-Path $jadxDir 'bin'
    $existingJadx = Get-RepoLocalTool 'jadx'
    if (-not $existingJadx) { $existingJadx = Get-CommandPath 'jadx' }
    if ($existingJadx -and -not $Force) {
        Write-Host "JADX already available (repo-local tools or PATH): $existingJadx (use -Force to reinstall)"
    } else {
        $found = Get-LatestReleaseAsset -ApiUrl $JadxApiUrl `
            -AssetPattern '^jadx-\d[^/]*\.zip$' -Label 'JADX'
        $zipPath = Join-Path $downloadDir $found.Asset.name
        Save-VerifiedDownload -Url $found.Asset.browser_download_url `
            -OutFile $zipPath -ExpectedDigest $found.Asset.digest `
            -Label "JADX $($found.Release.tag_name)"
        $staging = Join-Path $downloadDir 'jadx-staging'
        if (Test-Path -LiteralPath $staging) {
            Remove-Item -LiteralPath $staging -Recurse -Force
        }
        Expand-Archive -LiteralPath $zipPath -DestinationPath $staging -Force
        # The zip may contain bin\ directly or one top-level folder.
        $stagingBin = Join-Path $staging 'bin'
        if (-not (Test-Path -LiteralPath (Join-Path $stagingBin 'jadx.bat'))) {
            $inner = Get-ChildItem -LiteralPath $staging -Directory |
                Where-Object {
                    Test-Path -LiteralPath (Join-Path $_.FullName 'bin\jadx.bat')
                } | Select-Object -First 1
            if (-not $inner) {
                Fail "Downloaded JADX zip did not contain bin\jadx.bat: $zipPath"
            }
            $staging = $inner.FullName
            $stagingBin = Join-Path $staging 'bin'
        }
        if (Test-Path -LiteralPath $jadxDir) {
            Remove-Item -LiteralPath $jadxDir -Recurse -Force
        }
        Move-Item -LiteralPath $staging -Destination $jadxDir
        Write-Host "JADX installed: $jadxBin"
    }
    if (Test-Path -LiteralPath $jadxBin) { Add-ToUserPath $jadxBin }

    # --- Apktool ------------------------------------------------------------
    Write-Step 'Apktool (official release)'
    $apktoolDir = Join-Path $ToolsDir 'apktool'
    $existingApktool = Get-RepoLocalTool 'apktool'
    if (-not $existingApktool) { $existingApktool = Get-CommandPath 'apktool' }
    if ($existingApktool -and -not $Force) {
        Write-Host "Apktool already available (repo-local tools or PATH): $existingApktool (use -Force to reinstall)"
    } else {
        $found = Get-LatestReleaseAsset -ApiUrl $ApktoolApiUrl `
            -AssetPattern '^apktool_.*\.jar$' -Label 'Apktool'
        New-Item -ItemType Directory -Force -Path $apktoolDir | Out-Null
        Save-VerifiedDownload -Url $found.Asset.browser_download_url `
            -OutFile (Join-Path $apktoolDir 'apktool.jar') `
            -ExpectedDigest $found.Asset.digest `
            -Label "Apktool $($found.Release.tag_name)"
        Save-VerifiedDownload -Url $ApktoolBatUrl `
            -OutFile (Join-Path $apktoolDir 'apktool.bat') `
            -Label 'official apktool.bat wrapper'
        Write-Host "Apktool installed: $apktoolDir"
    }
    if (Test-Path -LiteralPath $apktoolDir) { Add-ToUserPath $apktoolDir }

    # --- Verify -------------------------------------------------------------
    Write-Step 'Verifying java / jadx / apktool'
    Refresh-Path
    if (Test-Path -LiteralPath $jadxBin) { Add-ToUserPath $jadxBin }
    if (Test-Path -LiteralPath $apktoolDir) { Add-ToUserPath $apktoolDir }

    $checks = @(
        @{ Name = 'java'; Args = @('-version') },
        @{ Name = 'jadx'; Args = @('--version') },
        @{ Name = 'apktool'; Args = @('--version') }
    )
    $failed = @()
    foreach ($check in $checks) {
        $path = Get-RepoLocalTool $check.Name
        if (-not $path) { $path = Get-CommandPath $check.Name }
        if (-not $path) {
            Write-Host "$($check.Name): NOT FOUND on PATH" -ForegroundColor Red
            $failed += $check.Name
            continue
        }
        if ($path -like '*.jar') {
            $result = Invoke-Native (Get-CommandPath 'java') (@('-jar', $path) + $check.Args)
        } else {
            $result = Invoke-Native $path $check.Args
        }
        $firstLine = ($result.Output -split "`r?`n" |
            Where-Object { $_ } | Select-Object -First 1)
        if ($result.ExitCode -eq 0 -and $firstLine) {
            Write-Host "$($check.Name): $firstLine  ($path)" -ForegroundColor Green
        } else {
            Write-Host "$($check.Name): verification failed (exit $($result.ExitCode)): $($result.Output)" -ForegroundColor Red
            $failed += $check.Name
        }
    }
    if ($failed) {
        Fail "Verification failed for: $($failed -join ', '). Open a NEW PowerShell window (PATH changes apply to new windows) and run: java -version; jadx --version; apktool --version"
    }

    Write-Host ''
    Write-Host 'AMASA Windows setup complete.' -ForegroundColor Green
    Write-Host 'Open a NEW PowerShell window, then run AMASA from this folder:'
    Write-Host '    .\.venv\Scripts\Activate.ps1'
    Write-Host '    python app.py'
    Write-Host 'Then open http://127.0.0.1:5000 and upload an APK - all three'
    Write-Host 'engines (JADX + Apktool + Androguard) should now run.'
} catch {
    if ($_.Exception.Message) {
        Fail $_.Exception.Message
    }
    throw
}
