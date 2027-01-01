#!/usr/bin/env bash
# Build the Rust Adthink engine (libadthink.so) for Android and copy the
# shared libraries into the app's jniLibs directory.
#
# Requirements: Rust toolchain with the aarch64-linux-android and
# x86_64-linux-android targets, plus the Android NDK (r26+).
#   rustup target add aarch64-linux-android x86_64-linux-android
#
# Environment:
#   ANDROID_NDK_HOME  NDK path (or ANDROID_HOME/ndk/<version> is used)
#   CARGO_HOME        default /tmp/tools/cargo (if it exists)
#   RUSTUP_HOME       default /tmp/tools/rustup (if it exists)
#   CARGO_TARGET_DIR  default <repo>/adthink-engine/target
#   ANDROID_API_LEVEL default 26 (matches minSdk 26)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
APP_JNI_DIR="$REPO_DIR/adthink-app/app/src/main/jniLibs"

if [[ -z "${CARGO_HOME:-}" && -d /tmp/tools/cargo ]]; then
    export CARGO_HOME=/tmp/tools/cargo
fi
if [[ -z "${RUSTUP_HOME:-}" && -d /tmp/tools/rustup ]]; then
    export RUSTUP_HOME=/tmp/tools/rustup
fi
if [[ -n "${CARGO_HOME:-}" ]]; then
    export PATH="$CARGO_HOME/bin:$PATH"
fi
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$SCRIPT_DIR/target}"

find_ndk() {
    if [[ -n "${ANDROID_NDK_HOME:-}" && -d "$ANDROID_NDK_HOME" ]]; then
        printf '%s\n' "$ANDROID_NDK_HOME"
        return 0
    fi
    if [[ -n "${ANDROID_NDK_ROOT:-}" && -d "$ANDROID_NDK_ROOT" ]]; then
        printf '%s\n' "$ANDROID_NDK_ROOT"
        return 0
    fi
    local sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
    if [[ -n "$sdk" && -d "$sdk/ndk" ]]; then
        local newest
        newest="$(ls -1d "$sdk"/ndk/* 2>/dev/null | sort -V | tail -n 1 || true)"
        if [[ -n "$newest" ]]; then
            printf '%s\n' "$newest"
            return 0
        fi
    fi
    return 1
}

NDK="$(find_ndk)" || {
    echo "error: Android NDK not found. Set ANDROID_NDK_HOME (or ANDROID_HOME)." >&2
    exit 1
}
HOST_TAG="linux-x86_64"
if [[ ! -d "$NDK/toolchains/llvm/prebuilt/$HOST_TAG" ]]; then
    HOST_TAG="$(ls -1 "$NDK/toolchains/llvm/prebuilt" 2>/dev/null | head -n 1 || true)"
fi
TOOLCHAIN="$NDK/toolchains/llvm/prebuilt/$HOST_TAG/bin"
if [[ ! -d "$TOOLCHAIN" ]]; then
    echo "error: NDK LLVM toolchain not found under $NDK" >&2
    exit 1
fi
API="${ANDROID_API_LEVEL:-26}"
export PATH="$TOOLCHAIN:$PATH"

build_one() {
    local triple="$1"
    local abi="$2"
    local clang_prefix="$3"
    local cc="$TOOLCHAIN/${clang_prefix}${API}-clang"
    local cxx="$TOOLCHAIN/${clang_prefix}${API}-clang++"
    local ar="$TOOLCHAIN/llvm-ar"
    if [[ ! -x "$cc" ]]; then
        echo "error: compiler not found: $cc" >&2
        exit 1
    fi
    local upper
    upper="$(printf '%s' "$triple" | tr 'a-z-' 'A-Z_')"
    local lower
    lower="$(printf '%s' "$triple" | tr '-' '_')"
    echo "==> Building libadthink.so for $triple ($abi, API $API)"
    (
        cd "$SCRIPT_DIR"
        env \
            "CARGO_TARGET_${upper}_LINKER=$cc" \
            "CC_${triple}=$cc" \
            "CXX_${triple}=$cxx" \
            "AR_${triple}=$ar" \
            "CC_${lower}=$cc" \
            "CXX_${lower}=$cxx" \
            "AR_${lower}=$ar" \
            cargo build --release --lib --target "$triple"
    )
    local so="$CARGO_TARGET_DIR/$triple/release/libadthink.so"
    if [[ ! -f "$so" ]]; then
        echo "error: expected library not found: $so" >&2
        exit 1
    fi
    mkdir -p "$APP_JNI_DIR/$abi"
    cp -f "$so" "$APP_JNI_DIR/$abi/libadthink.so"
    echo "    installed $APP_JNI_DIR/$abi/libadthink.so"
}

build_one aarch64-linux-android arm64-v8a aarch64-linux-android
build_one x86_64-linux-android x86_64 x86_64-linux-android
echo "Done: arm64-v8a + x86_64 libadthink.so installed in $APP_JNI_DIR"
