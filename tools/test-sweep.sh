#!/usr/bin/env bash
set -eu

root=$(realpath -- "$(dirname -- "${BASH_SOURCE[0]}")/..")
toolchain="$root/.toolchains/test-sweep"
cargo="$toolchain/cargo/bin/cargo.exe"
llvm="$toolchain/llvm-mingw/bin"
if [[ ! -x "$cargo" || ! -x "$llvm/x86_64-w64-mingw32-clang.exe" ]]; then
    printf 'TESTS_ENV Netmap Rust or LLVM-MinGW is missing under %s\n' "$toolchain"
    exit 127
fi

export PATH="$toolchain/cargo/bin:$llvm:$PATH"
CARGO_HOME=$(cygpath -am "$toolchain/cargo")
RUSTUP_HOME=$(cygpath -am "$toolchain/rustup")
export CARGO_HOME RUSTUP_HOME
export RUSTUP_TOOLCHAIN=stable-x86_64-pc-windows-gnullvm
export CARGO_TARGET_X86_64_PC_WINDOWS_GNULLVM_LINKER=x86_64-w64-mingw32-clang

mkdir -p -- "$root/.tmp"
scratch=$(mktemp -d "$root/.tmp/sweep-XXXXXXXX")
trap 'rmdir -- "$scratch"' EXIT
TEMP=$(cygpath -aw "$scratch")
export TEMP TMP="$TEMP" TMPDIR="$TEMP"
"$cargo" "$@"
