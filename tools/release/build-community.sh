#!/usr/bin/env bash
# 建置社群版 APK（Windows Git Bash），輸出到 dist/，並確認簽章正確、沒有本機路徑。
# 需要：JAVA_HOME、RLPA_KEYSTORE_PROPERTIES（見 docs/community-build.md）
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${RLPA_KEYSTORE_PROPERTIES:?請指向 community-keystore.properties}"
CERT=d1c0f48b370e74d4ea4770ed4c3cd70a3198d31f
source apps/desktop/android-env.sh
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
mkdir -p dist target
rustc -O tools/release/rustc-remap.rs -o target/rustc-remap.exe
export RUSTC_WRAPPER="$(cygpath -w "$PWD/target/rustc-remap.exe")"
export REMAP_PREFIXES="$(cygpath -w "${CARGO_HOME:-$HOME/.cargo}")=/cargo;$(rustc --print sysroot)=/rust;$(cygpath -w "$PWD")=/src"
# Kotlin 編譯與 Tauri 建置腳本會同時存取 tauri 套件的 build/ 資料夾，平行執行時偶爾失敗
export GRADLE_OPTS="${GRADLE_OPTS:-} -Dorg.gradle.workers.max=1"
(cd apps/desktop && pnpm install --frozen-lockfile &&
  pnpm tauri android build --apk --target aarch64 armv7 x86_64 &&
  cp src-tauri/gen/android/app/build/outputs/apk/universal/release/app-universal-release.apk ../../dist/kettrow-community-$VERSION-universal.apk &&
  pnpm tauri android build --apk --target aarch64 &&
  cp src-tauri/gen/android/app/build/outputs/apk/universal/release/app-universal-release.apk ../../dist/kettrow-community-$VERSION-arm64-v8a.apk)
SIGNER=$(ls "$ANDROID_HOME"/build-tools/*/lib/apksigner.jar | sort -V | tail -1)
for apk in dist/kettrow-community-"$VERSION"-*.apk; do
  "$JAVA_HOME/bin/java" -jar "$SIGNER" verify --print-certs "$apk" | grep -q "SHA-1 digest: $CERT" ||
    { echo "簽章不符：$apk"; exit 1; }
  python tools/release/check_apk.py "$apk" "$(basename "$HOME")"
done
(cd dist && sha256sum kettrow-community-"$VERSION"-*.apk | tee SHA256SUMS.txt)
