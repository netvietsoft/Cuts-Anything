<#
.SYNOPSIS
    One-command local installer for Cuts Anything (cuts.exe & cuts-mcp.exe) on Windows.

.DESCRIPTION
    Locates an existing prebuilt Windows binary pair in this repository (release/, target/dist/,
    or target/release/) or builds from source with Cargo, installs cuts.exe and cuts-mcp.exe into
    a folder on your user PATH (default: %USERPROFILE%\.cargo\bin or %LOCALAPPDATA%\Programs\cuts\bin),
    ensures that folder is registered in the user PATH, and runs `cuts-mcp setup` to configure
    MCP clients (Cursor, Claude Desktop, Claude Code) using %USERPROFILE%\cuts.
#>
[CmdletBinding()]
param(
    [string]$InstallDir = "",
    [switch]$BuildFromSource,
    [switch]$SkipMcpSetup,
    [switch]$ForceMcp,
    [string]$McpTools = "compact"
)

$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot

function Resolve-DefaultInstallDir {
    $cargoBin = Join-Path $HOME '.cargo\bin'
    if (Test-Path -LiteralPath $cargoBin) {
        return $cargoBin
    }
    if (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
        return (Join-Path $env:LOCALAPPDATA 'Programs\cuts\bin')
    }
    return $cargoBin
}

function Find-PrebuiltPair {
    param([string]$Root)
    $candidates = New-Object System.Collections.Generic.List[string]
    $releaseDir = Join-Path $Root 'release'
    if (Test-Path -LiteralPath $releaseDir) {
        Get-ChildItem -LiteralPath $releaseDir -Directory -Filter 'cuts-anything-*-windows-*' |
            Sort-Object LastWriteTime -Descending |
            ForEach-Object { $candidates.Add($_.FullName) }
    }
    $candidates.Add((Join-Path $Root 'target\dist'))
    $candidates.Add((Join-Path $Root 'target\release'))

    foreach ($dir in $candidates) {
        $cutsExe = Join-Path $dir 'cuts.exe'
        $mcpExe = Join-Path $dir 'cuts-mcp.exe'
        if ((Test-Path -LiteralPath $cutsExe) -and (Test-Path -LiteralPath $mcpExe)) {
            return [PSCustomObject]@{
                Dir = $dir
                Cuts = $cutsExe
                Mcp = $mcpExe
            }
        }
    }
    return $null
}

function Ensure-UserPathContains {
    param([string]$TargetDir)
    $normTarget = [IO.Path]::GetFullPath($TargetDir).TrimEnd('\')
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    if ($null -eq $userPath) { $userPath = '' }

    $parts = @($userPath -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    $alreadyInUserPath = $false
    foreach ($entry in $parts) {
        try {
            $normEntry = [IO.Path]::GetFullPath($entry.Trim()).TrimEnd('\')
            if ($normEntry.Equals($normTarget, [StringComparison]::OrdinalIgnoreCase)) {
                $alreadyInUserPath = $true
                break
            }
        } catch {
            if ($entry.Trim().TrimEnd('\').Equals($normTarget, [StringComparison]::OrdinalIgnoreCase)) {
                $alreadyInUserPath = $true
                break
            }
        }
    }

    if (-not $alreadyInUserPath) {
        $updated = if ($parts.Count -gt 0) { ($parts + $normTarget) -join ';' } else { $normTarget }
        [Environment]::SetEnvironmentVariable('Path', $updated, 'User')
        Write-Host "[cuts-install] Added to User PATH: $normTarget" -ForegroundColor Green
    } else {
        Write-Host "[cuts-install] Already on User PATH: $normTarget"
    }

    $sessionParts = @($env:PATH -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    $inSession = $false
    foreach ($entry in $sessionParts) {
        if ($entry.Trim().TrimEnd('\').Equals($normTarget, [StringComparison]::OrdinalIgnoreCase)) {
            $inSession = $true
            break
        }
    }
    if (-not $inSession) {
        $env:PATH = "$normTarget;$env:PATH"
    }
}

if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    $InstallDir = Resolve-DefaultInstallDir
}
if (-not (Test-Path -LiteralPath $InstallDir)) {
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
}

$pair = $null
if (-not $BuildFromSource) {
    $pair = Find-PrebuiltPair -Root $repoRoot
}

if ($null -eq $pair) {
    $cargo = Get-Command cargo -ErrorAction SilentlyContinue
    if ($null -eq $cargo) {
        throw "Rust/Cargo not found. Install Rust 1.98+ from https://rustup.rs (plus Visual Studio C++ Build Tools) or extract a release archive, then retry."
    }
    Write-Host "[cuts-install] Building cuts & cuts-mcp from source (release profile)..." -ForegroundColor Cyan
    Push-Location -LiteralPath $repoRoot
    try {
        & cargo build --locked --release --bin cuts --bin cuts-mcp
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build failed with exit code $LASTEXITCODE"
        }
    } finally {
        Pop-Location
    }
    $pair = [PSCustomObject]@{
        Dir = (Join-Path $repoRoot 'target\release')
        Cuts = (Join-Path $repoRoot 'target\release\cuts.exe')
        Mcp = (Join-Path $repoRoot 'target\release\cuts-mcp.exe')
    }
} else {
    Write-Host "[cuts-install] Using binaries from: $($pair.Dir)" -ForegroundColor Cyan
}

$destCuts = Join-Path $InstallDir 'cuts.exe'
$destMcp = Join-Path $InstallDir 'cuts-mcp.exe'
Copy-Item -LiteralPath $pair.Cuts -Destination $destCuts -Force
Copy-Item -LiteralPath $pair.Mcp -Destination $destMcp -Force
Write-Host "[cuts-install] Installed: $destCuts" -ForegroundColor Green
Write-Host "[cuts-install] Installed: $destMcp" -ForegroundColor Green

Ensure-UserPathContains -TargetDir $InstallDir

if (-not $SkipMcpSetup) {
    $mcpHome = Join-Path $HOME 'cuts'
    if (-not (Test-Path -LiteralPath $mcpHome)) {
        New-Item -ItemType Directory -Path $mcpHome -Force | Out-Null
    }
    $setupArgs = @('setup', '--project-dir', $mcpHome, '--tools', $McpTools)
    if ($ForceMcp) {
        $setupArgs += '--force'
    }
    Write-Host "[cuts-install] Running cuts-mcp setup..." -ForegroundColor Cyan
    & $destMcp @setupArgs
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "cuts-mcp setup exited with code $LASTEXITCODE (you can re-run with -ForceMcp to overwrite existing client entries)."
    }
}

Write-Host ""
& $destCuts --version
& $destMcp --version
Write-Host "[cuts-install] Done. Open a new terminal or run `cuts --help` to start." -ForegroundColor Green
