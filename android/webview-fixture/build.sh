#!/bin/sh
# Build the synthetic web view test app: one sign-in page in the web view of an app.
# Needs JDK 17 and Android build-tools 35.0.0 with platform 35.
#   JAVA_HOME=/path/to/jdk ANDROID_SDK=/path/to/sdk android/webview-fixture/build.sh OUT.apk KEYSTORE
# KEYSTORE is made if missing (a throwaway test key, password "fixture"). Build
# twice with two keystores to test a different signing key.
set -eu
here="$(cd -- "$(dirname -- "$0")" && pwd)"
: "${JAVA_HOME:?set JAVA_HOME to a JDK 17}"
: "${ANDROID_SDK:?set ANDROID_SDK to an Android SDK with build-tools 35.0.0 and platforms/android-35}"
out="${1:?output apk}"
store="${2:?keystore path}"
tools="$ANDROID_SDK/build-tools/35.0.0"
jar="$ANDROID_SDK/platforms/android-35/android.jar"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
if [ ! -f "$store" ]; then
  "$JAVA_HOME/bin/keytool" -genkeypair -keystore "$store" -storepass fixture -keypass fixture -alias fixture \
    -keyalg RSA -keysize 2048 -validity 3650 -dname "CN=akdbx synthetic fixture" >/dev/null 2>&1
fi
mkdir "$work/classes" "$work/dex"
"$tools/aapt2" link -o "$work/base.apk" -I "$jar" --manifest "$here/AndroidManifest.xml"
"$JAVA_HOME/bin/javac" -encoding UTF-8 --release 8 -nowarn -cp "$jar" -d "$work/classes" \
  $(find "$here/src" -name '*.java') 2>&1 | grep -v 'warning: \[options\]' || true
PATH="$JAVA_HOME/bin:$PATH" "$tools/d8" --release --min-api 30 --lib "$jar" --output "$work/dex" \
  $(find "$work/classes" -name '*.class')
(cd "$work/dex" && zip -q "$work/base.apk" classes.dex)
"$tools/zipalign" -f 4 "$work/base.apk" "$work/aligned.apk"
PATH="$JAVA_HOME/bin:$PATH" "$tools/apksigner" sign --v4-signing-enabled false --ks "$store" --ks-pass pass:fixture --key-pass pass:fixture \
  --out "$out" "$work/aligned.apk"
echo "$out"
