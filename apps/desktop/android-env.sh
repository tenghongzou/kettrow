# Android 建置環境（Git Bash）：source apps/desktop/android-env.sh 後再跑 pnpm tauri android ...
# 已設定的環境變數優先；JAVA_HOME 必須自行設定。
export ANDROID_HOME="${ANDROID_HOME:-$(cygpath -m "$LOCALAPPDATA")/Android/Sdk}"
export NDK_HOME="$ANDROID_HOME/ndk/28.2.13676358"
export ANDROID_NDK_ROOT="$NDK_HOME"
: "${JAVA_HOME:?請設定 JAVA_HOME（Gradle/AGP 需要 JDK 17–21）}"
export PATH="$(cygpath -u "$ANDROID_HOME")/platform-tools:$(cygpath -u "$ANDROID_HOME")/emulator:$(cygpath -u "$JAVA_HOME")/bin:$PATH"
