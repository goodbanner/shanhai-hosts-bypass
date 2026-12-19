#!/bin/sh
# Build the Zygisk module with Android NDK.
# Usage: ANDROID_NDK=/path/to/ndk ./build.sh
set -e
SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
cd "$SCRIPT_DIR"

: "${ANDROID_NDK:?set ANDROID_NDK to your NDK root}"
echo "Using NDK: $ANDROID_NDK"

cmake -S jni -B build \
  -DCMAKE_TOOLCHAIN_FILE="$ANDROID_NDK/build/cmake/android.toolchain.cmake" \
  -DANDROID_ABI=arm64-v8a \
  -DANDROID_PLATFORM=android-26 \
  -DCMAKE_BUILD_TYPE=Release

cmake --build build --target shbypass dnsd dnsclient -j"$(nproc)"

mkdir -p zygisk
cp build/libshbypass.so zygisk/arm64-v8a.so
cp build/dnsd dnsd
cp build/dnsclient dnsclient
echo "OK: $SCRIPT_DIR/zygisk/arm64-v8a.so + $SCRIPT_DIR/dnsd + $SCRIPT_DIR/dnsclient"
