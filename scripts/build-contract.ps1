$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$ContractDir = Join-Path $RepoRoot "contracts\immutable-web-container"
$OutDir = Join-Path $RepoRoot "prebuilt"
$OutWasm = Join-Path $OutDir "immutable_web_container.wasm"

$CargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $env:USERPROFILE ".cargo" }
$RustupHome = if ($env:RUSTUP_HOME) { $env:RUSTUP_HOME } else { Join-Path $env:USERPROFILE ".rustup" }

# Throwaway target dir ensures reproducible bytes without stale-cache drift.
$TmpTarget = Join-Path ([System.IO.Path]::GetTempPath()) ("immutable-web-container-build-" + [System.Guid]::NewGuid().ToString("N"))

try {
    $env:CARGO_BUILD_RUSTFLAGS = @(
        "--remap-path-prefix=$CargoHome=/cargo",
        "--remap-path-prefix=$RustupHome=/rustup",
        "--remap-path-prefix=$RepoRoot=/build"
    ) -join " "

    Write-Host "Running contract unit tests..."
    cargo test --manifest-path (Join-Path $ContractDir "Cargo.toml") --target-dir $TmpTarget
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "Building reproducible WASM into fresh target dir..."
    cargo build --release --target wasm32-unknown-unknown --manifest-path (Join-Path $ContractDir "Cargo.toml") --target-dir $TmpTarget
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    $BuiltWasm = Join-Path $TmpTarget "wasm32-unknown-unknown\release\immutable_web_container.wasm"
    if (-not (Test-Path $BuiltWasm)) {
        throw "Expected WASM artifact not found at $BuiltWasm"
    }

    # Fail-closed check: refuse any WASM leaking build-machine paths
    $RawBytes = [System.IO.File]::ReadAllBytes($BuiltWasm)
    $Latin1 = [System.Text.Encoding]::GetEncoding(28591).GetString($RawBytes)
    $Probes = @($CargoHome, $RustupHome, $RepoRoot, $env:USERPROFILE) | Where-Object { $_ -and $_.Length -gt 0 }
    foreach ($Probe in $Probes) {
        if ($Latin1.Contains($Probe)) {
            throw "REFUSING: compiled WASM leaks build-machine path '$Probe'"
        }
        $SlashProbe = $Probe -replace '\\', '/'
        if ($Latin1.Contains($SlashProbe)) {
            throw "REFUSING: compiled WASM leaks build-machine path '$SlashProbe'"
        }
    }
    if ($Latin1 -match '(/Users/|/home/|C:\\Users\\|C:/Users/)') {
        throw "REFUSING: compiled WASM contains an unremapped home-directory path ($($Matches[0]))"
    }

    New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
    Copy-Item -Force $BuiltWasm $OutWasm
    Write-Host "Reproducible WASM verified and written to: $OutWasm ($($RawBytes.Length) bytes)"
} finally {
    if (Test-Path $TmpTarget) {
        Remove-Item -Recurse -Force $TmpTarget -ErrorAction SilentlyContinue
    }
}
