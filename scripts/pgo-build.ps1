# Profile-guided & `dist` release build script for `cuts.exe` and `cuts-mcp.exe` on Windows PowerShell.
#
# Usage:
#   powershell -ExecutionPolicy Bypass -File .\scripts\pgo-build.ps1
#   powershell -ExecutionPolicy Bypass -File .\scripts\pgo-build.ps1 -DistOnly
#   powershell -ExecutionPolicy Bypass -File .\scripts\pgo-build.ps1 -Profile dist -Candidates 2000 -InstallDir "$env:USERPROFILE\.cargo\bin"
#
# Notes:
# - Uses private temporary stores under `%LOCALAPPDATA%\cuts-pgo-*` so Windows confidential
#   directory ACL checks succeed even when the repository sits on a secondary drive.
# - When `llvm-profdata.exe` is unavailable in the active Rust sysroot (or `-DistOnly` is set),
#   falls back cleanly to an LTO `dist` build (`--profile dist`) so Windows standalone toolchains
#   always produce optimized binaries.

[CmdletBinding()]
param(
    [string]$Profile = $(if ($env:PGO_PROFILE) { $env:PGO_PROFILE } else { "dist" }),
    [string]$Target = $(if ($env:PGO_TARGET) { $env:PGO_TARGET } else { "" }),
    [string]$WorkDir = $(if ($env:PGO_WORK) { $env:PGO_WORK } else { "" }),
    [int]$Candidates = $(if ($env:PGO_CANDIDATES) { [int]$env:PGO_CANDIDATES } else { 4000 }),
    [int]$Jobs = $(if ($env:PGO_JOBS) { [int]$env:PGO_JOBS } else { 0 }),
    [string]$Features = $(if ($env:PGO_FEATURES) { $env:PGO_FEATURES } else { "" }),
    [string]$InstallDir = $(if ($env:PGO_INSTALL_DIR) { $env:PGO_INSTALL_DIR } else { "" }),
    [string]$CargoBin = $(if ($env:CARGO) { $env:CARGO } else { "cargo" }),
    [string]$RustcBin = $(if ($env:RUSTC) { $env:RUSTC } else { "rustc" }),
    [switch]$SkipCheck,
    [switch]$DistOnly
)

$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Push-Location $RepoRoot

$TempStoreRoot = $null
try {
    if (-not $Target) {
        $vv = & $RustcBin -vV
        foreach ($line in $vv) {
            if ($line -match "^host:\s+(.+)$") {
                $Target = $Matches[1].Trim()
                break
            }
        }
    }
    if (-not $Target) {
        throw "Unable to determine host target triple from $RustcBin -vV"
    }

    if (-not $WorkDir) {
        $WorkDir = Join-Path $RepoRoot "target\pgo"
    } elseif (-not [System.IO.Path]::IsPathRooted($WorkDir)) {
        $WorkDir = Join-Path $RepoRoot $WorkDir
    }

    $OutProfileDir = if ($Profile -eq "dev") { "debug" } else { $Profile }

    $Sysroot = (& $RustcBin --print sysroot).Trim()
    $ProfdataExe = $null
    if (-not $DistOnly -and (Test-Path $Sysroot)) {
        $found = Get-ChildItem -Path (Join-Path $Sysroot "lib\rustlib") -Filter "llvm-profdata.exe" -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($found) {
            $ProfdataExe = $found.FullName
        }
    }

    $CommonArgs = @("build", "--locked", "--profile", $Profile, "--target", $Target)
    if ($Jobs -gt 0) {
        $CommonArgs += @("-j", "$Jobs")
    }
    if ($Features) {
        $CommonArgs += @("--features", $Features)
    }

    $FlagSep = [char]0x1f
    $BaseFlags = if ($env:CARGO_ENCODED_RUSTFLAGS) {
        $env:CARGO_ENCODED_RUSTFLAGS
    } elseif ($env:RUSTFLAGS) {
        ($env:RUSTFLAGS -split "\s+" | Where-Object { $_ -ne "" }) -join $FlagSep
    } else {
        ""
    }

    function Invoke-CargoPhase {
        param(
            [string]$PhaseFlag,
            [string[]]$ExtraArgs
        )
        $prev = $env:CARGO_ENCODED_RUSTFLAGS
        try {
            if ($PhaseFlag) {
                $env:CARGO_ENCODED_RUSTFLAGS = if ($BaseFlags) { "$BaseFlags$FlagSep$PhaseFlag" } else { $PhaseFlag }
            } elseif ($BaseFlags) {
                $env:CARGO_ENCODED_RUSTFLAGS = $BaseFlags
            }
            & $CargoBin @CommonArgs @ExtraArgs
            if ($LASTEXITCODE -ne 0) {
                throw "cargo build failed with exit code $LASTEXITCODE"
            }
        } finally {
            $env:CARGO_ENCODED_RUSTFLAGS = $prev
        }
    }

    if ($DistOnly -or -not $ProfdataExe) {
        if (-not $DistOnly) {
            Write-Host "llvm-profdata.exe not found under $Sysroot; building optimized --profile $Profile without PGO instrumentation."
        } else {
            Write-Host "== building optimized --profile $Profile ($Target)"
        }
        Invoke-CargoPhase -PhaseFlag "" -ExtraArgs @("--bin", "cuts", "--bin", "cuts-mcp")
        $FinalDir = Join-Path $RepoRoot "target\$Target\$OutProfileDir"
    } else {
        $RawDir = Join-Path $WorkDir "raw"
        $TrainDir = Join-Path $WorkDir "train"
        $CheckDir = Join-Path $WorkDir "check"
        foreach ($d in @($RawDir, $TrainDir, $CheckDir)) {
            if (Test-Path $d) { Remove-Item -Recurse -Force $d }
        }
        New-Item -ItemType Directory -Force -Path $RawDir | Out-Null
        New-Item -ItemType Directory -Force -Path $TrainDir | Out-Null

        $LocalApp = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { [System.IO.Path]::GetTempPath() }
        $TempStoreRoot = Join-Path $LocalApp ("cuts-pgo-" + [System.Guid]::NewGuid().ToString("N").Substring(0, 10))
        New-Item -ItemType Directory -Force -Path (Join-Path $TempStoreRoot "train") | Out-Null
        $env:CUTS_STATE_DIR = Join-Path $TempStoreRoot "state"

        Write-Host "== [1/4] instrumented build ($Profile, $Target)"
        $GenTargetDir = Join-Path $WorkDir "gen"
        Invoke-CargoPhase -PhaseFlag "-Cprofile-generate=$RawDir" -ExtraArgs @("--target-dir", $GenTargetDir, "--bin", "cuts")
        $GenExe = Join-Path $GenTargetDir "$Target\$OutProfileDir\cuts.exe"

        $Inputs = @($GenExe)
        foreach ($pat in @("tests\fixtures\relocatable\*.o", "tests\fixtures\relocatable\*.obj", "tests\fixtures\macho_fixups\*.dylib")) {
            $items = Get-ChildItem -Path (Join-Path $RepoRoot $pat) -ErrorAction SilentlyContinue
            foreach ($it in $items) {
                $Inputs += $it.FullName
            }
        }

        Write-Host "== [2/4] training on $($Inputs.Count) local binaries"
        $TrainingLog = Join-Path $WorkDir "training.txt"
        Set-Content -Path $TrainingLog -Value "" -Encoding UTF8
        $idx = 0
        foreach ($inp in $Inputs) {
            $idx += 1
            $sha = (Get-FileHash -Algorithm SHA256 -Path $inp).Hash.ToLowerInvariant()
            $storePath = Join-Path $TempStoreRoot "train\s$idx"
            $impJson = (& $GenExe import $inp --store $storePath) | Out-String | ConvertFrom-Json
            $binId = $impJson.binary_id
            if (-not $binId) {
                throw "import of $inp returned no binary_id"
            }
            if ($inp -eq $GenExe) {
                Add-Content -Path $TrainingLog -Value "$sha cuts.exe (self-sweep --max-candidates $Candidates)"
                $prepJson = (& $GenExe sweep-prepare $binId --store $storePath --max-candidates $Candidates) | Out-String | ConvertFrom-Json
            } else {
                $rel = $inp.Substring($RepoRoot.Length).TrimStart('\', '/')
                Add-Content -Path $TrainingLog -Value "$sha $rel"
                $prepJson = (& $GenExe sweep-prepare $binId --store $storePath) | Out-String | ConvertFrom-Json
            }
            if ($prepJson.sweep_id) {
                & $GenExe sweep-run $binId $prepJson.sweep_id --store $storePath --all --workers 1 | Out-Null
                & $GenExe sweep-page $binId $prepJson.sweep_id --store $storePath --limit 128 | Out-Null
            }
        }

        Write-Host "== [3/4] merging profiles via llvm-profdata"
        $MergedProf = Join-Path $WorkDir "cuts.profdata"
        & $ProfdataExe merge -o $MergedProf $RawDir
        if ($LASTEXITCODE -ne 0) {
            throw "llvm-profdata merge failed with exit code $LASTEXITCODE"
        }

        Write-Host "== [4/4] PGO-optimized build ($Profile, $Target)"
        Invoke-CargoPhase -PhaseFlag "-Cprofile-use=$MergedProf" -ExtraArgs @("--bin", "cuts", "--bin", "cuts-mcp")
        $FinalDir = Join-Path $RepoRoot "target\$Target\$OutProfileDir"

        if (-not $SkipCheck) {
            Write-Host "== verifying deterministic output parity on committed fixtures"
            $PlainTargetDir = Join-Path $WorkDir "plain"
            Invoke-CargoPhase -PhaseFlag "" -ExtraArgs @("--target-dir", $PlainTargetDir, "--bin", "cuts")
            $PlainExe = Join-Path $PlainTargetDir "$Target\$OutProfileDir\cuts.exe"
            $PgoExe = Join-Path $FinalDir "cuts.exe"
            New-Item -ItemType Directory -Force -Path $CheckDir | Out-Null
            foreach ($inp in $Inputs) {
                if ($inp -eq $GenExe) { continue }
                $leaf = Split-Path -Leaf $inp
                $sPlain = Join-Path $TempStoreRoot "check\plain-$leaf"
                $sPgo = Join-Path $TempStoreRoot "check\pgo-$leaf"
                $id1 = ((& $PlainExe import $inp --store $sPlain) | Out-String | ConvertFrom-Json).binary_id
                $id2 = ((& $PgoExe import $inp --store $sPgo) | Out-String | ConvertFrom-Json).binary_id
                $sw1 = ((& $PlainExe sweep-prepare $id1 --store $sPlain) | Out-String | ConvertFrom-Json).sweep_id
                $sw2 = ((& $PgoExe sweep-prepare $id2 --store $sPgo) | Out-String | ConvertFrom-Json).sweep_id
                if ($sw1 -and $sw2) {
                    & $PlainExe sweep-run $id1 $sw1 --store $sPlain --all --workers 1 | Out-Null
                    & $PgoExe sweep-run $id2 $sw2 --store $sPgo --all --workers 1 | Out-Null
                    $r1 = (& $PlainExe sweep-page $id1 $sw1 --store $sPlain --limit 128) | Out-String
                    $r2 = (& $PgoExe sweep-page $id2 $sw2 --store $sPgo --limit 128) | Out-String
                    if ($r1 -ne $r2) {
                        throw "PGO parity mismatch on fixture $leaf"
                    }
                    Write-Host "  ${leaf}: rows identical"
                }
            }
        }
    }

    $CutsOut = Join-Path $FinalDir "cuts.exe"
    $McpOut = Join-Path $FinalDir "cuts-mcp.exe"
    Write-Host "Built: $CutsOut and $McpOut"

    if ($InstallDir) {
        New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
        Copy-Item -Force $CutsOut (Join-Path $InstallDir "cuts.exe")
        Copy-Item -Force $McpOut (Join-Path $InstallDir "cuts-mcp.exe")
        $ver = (& $CutsOut --version | Select-Object -First 1).Trim()
        $rustcVer = (& $RustcBin -V | Select-Object -First 1).Trim()
        $info = @{
            schema   = "cuts-build-info-v1"
            version  = $ver
            profile  = $Profile
            pgo      = [bool](-not $DistOnly -and $ProfdataExe)
            features = $Features
            target   = $Target
            rustc    = $rustcVer
            built_by = "scripts/pgo-build.ps1"
        } | ConvertTo-Json -Depth 4
        Set-Content -Path (Join-Path $InstallDir "build-info.json") -Value $info -Encoding UTF8
        Write-Host "Installed binaries into $InstallDir"
    }
} finally {
    if ($TempStoreRoot -and (Test-Path $TempStoreRoot)) {
        Remove-Item -Recurse -Force $TempStoreRoot -ErrorAction SilentlyContinue
    }
    Pop-Location
}
