# Precommit Script for PowerShell (Windows), the equivalent of precommit.sh

$ErrorActionPreference = "Stop"  # This is similar to set -e in Bash
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$LibaflDir = Split-Path -Parent $ScriptDir
Set-Location $LibaflDir

# Runs a command without its output and tells if it succeeded
function Test-Succeeds {
    param (
        [scriptblock]$Command
    )
    try {
        & $Command *> $null
        return $LASTEXITCODE -eq 0
    }
    catch {
        return $false
    }
}

Write-Host "[!] Running precommit script."
Write-Host ""
Write-Host ""
Write-Host "[*] Formatting this beautiful code"
Write-Host ""

# Git for Windows checks symbolic links out as plain files unless core.symlinks is set,
# and cargo can't read the manifest of libafl_libfuzzer_runtime then
if (-not (Get-Item "crates/libafl_libfuzzer_runtime/Cargo.toml").LinkType) {
    Write-Host "[!] Error: crates/libafl_libfuzzer_runtime/Cargo.toml is not a symbolic link."
    Write-Host "[*] Hint: enable Developer Mode, set core.symlinks for git and check the repository out again."
    exit 1
}

# The CI formats with the nightly rustfmt, which rustfmt.toml needs
$PreviousToolchain = $env:RUSTUP_TOOLCHAIN
$env:RUSTUP_TOOLCHAIN = "nightly"
try {
    cargo run --manifest-path "$LibaflDir/utils/libafl_repo_tools/Cargo.toml" --release -- --verbose
    if ($LASTEXITCODE -ne 0) {
        exit 1
    }
}
finally {
    $env:RUSTUP_TOOLCHAIN = $PreviousToolchain
}

if (Test-Succeeds { python -m black --version }) {
    Write-Host "[*] Formatting python files"
    python -m black $LibaflDir
    if ($LASTEXITCODE -ne 0) {
        exit 1
    }
}
elseif (Get-Command black -ErrorAction SilentlyContinue) {
    Write-Host "[*] Formatting python files"
    black $LibaflDir
    if ($LASTEXITCODE -ne 0) {
        exit 1
    }
}
else {
    Write-Host ""
    Write-Host "Warning: python black not found. Formatting skipped for python."
    Write-Host ""
}

if (Get-Command taplo -ErrorAction SilentlyContinue) {
    Write-Host "[*] Formatting TOML files"
    taplo format
}

if (Get-Command just -ErrorAction SilentlyContinue) {
    Write-Host "[*] Formatting Justfiles"
    $Justfiles = Get-ChildItem -Recurse -File -Filter "Justfile" |
        Where-Object { $_.Name -ceq "Justfile" -and $_.FullName -notlike "$LibaflDir\target\*" }
    foreach ($Justfile in $Justfiles) {
        if (-not (Test-Succeeds { just --unstable --fmt --check --justfile $Justfile.FullName })) {
            just --unstable --fmt --justfile $Justfile.FullName
            if ($LASTEXITCODE -ne 0) {
                exit 1
            }
        }
    }
}

Write-Host "[*] Done :)"
Write-Host ""
Write-Host "[*] Asking clippy how to excel"
Write-Host ""
& "$ScriptDir/clippy.ps1"
if ($LASTEXITCODE -ne 0) {
    Write-Host "[!] Error: clippy wasn't succesful."
    exit 1  # Exit the script with a non-zero status.
}
Write-Host ""
Write-Host "[!] All done. Ready to commit!"
