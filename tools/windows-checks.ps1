# Use a fresh PowerShell session for local builds and tests.
param([switch]$LlvmMinGW)

$root = Split-Path -Parent $PSScriptRoot
$cache = Join-Path $root '.tmp'
$scratch = [System.IO.Directory]::CreateDirectory((Join-Path $cache 'temp')).FullName
$env:TEMP = $scratch
$env:TMP = $scratch
$env:TMPDIR = $scratch
$env:PIP_CACHE_DIR = Join-Path $cache 'pip-cache'
$env:npm_config_cache = Join-Path $cache 'npm-cache'
$env:PLAYWRIGHT_BROWSERS_PATH = Join-Path $cache 'browser-cache'
$env:CARGO_HOME = Join-Path $cache 'cargo'

if ($LlvmMinGW) {
    $env:CARGO_BUILD_TARGET = 'x86_64-pc-windows-gnullvm'
    # Cargo also builds host tools and procedural macros, including ring for build.rs.
    $env:RUSTUP_TOOLCHAIN = "stable-$env:CARGO_BUILD_TARGET"
    $env:CARGO_TARGET_X86_64_PC_WINDOWS_GNULLVM_LINKER = 'x86_64-w64-mingw32-clang'
    $target = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $root 'target' }
    $env:NETMAP_RUST_BIN = Join-Path $target "$env:CARGO_BUILD_TARGET\debug\netmap-pinger.exe"
}
