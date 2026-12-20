#!/bin/bash
set -euo pipefail

# Build a sideload-ready (UNSIGNED) Gecko.ipa.
#
# iOS 18.1 cannot run TrollStore, and normal sideloading (Sideloadly, AltStore,
# SideStore, etc.) re-signs the app with the user's own certificate. Putting the
# private TrollStore-style entitlements from Config/Gecko.entitlements into this
# IPA only makes those tools reject or strip the signature. Leave entitlements
# out here and let the sideloading tool apply the provisioning profile.

cd "$(dirname "$0")/.."

rm -rf build/
mkdir -p build

# Every GitHub Actions run gets a distinct home-screen name, bundle identifier,
# version/build number and IPA filename. A new bundle identifier also lets the
# build install alongside earlier Gecko builds instead of overwriting them.
# A local build without Actions metadata falls back to a UTC timestamp.
BUILD_SERIAL="${GITHUB_RUN_NUMBER:-$(date -u +%s)}"
COMMIT_SHORT="$(git rev-parse --short HEAD 2>/dev/null || echo local)"
APP_NAME="Gecko r${BUILD_SERIAL}"
APP_BUNDLE_ID="com.gecko.gecko.r${BUILD_SERIAL}"
APP_VERSION="1.0.${BUILD_SERIAL}"
APP_BUILD="${GITHUB_RUN_NUMBER:-$(date -u +%Y%m%d%H%M%S)}"
ARTIFACT_NAME="Gecko-r${BUILD_SERIAL}-${COMMIT_SHORT}.ipa"

echo "Build Started!"
echo "App name: $APP_NAME"
echo "Bundle ID: $APP_BUNDLE_ID"
echo "Version: $APP_VERSION ($APP_BUILD)"
echo

xcodebuild \
  -project Gecko.xcodeproj \
  -scheme Gecko \
  -configuration Debug \
  -sdk iphoneos \
  -arch arm64e \
  CODE_SIGNING_ALLOWED=NO \
  CODE_SIGNING_REQUIRED=NO \
  CODE_SIGN_IDENTITY="" \
  CODE_SIGN_ENTITLEMENTS="" \
  archive \
  -archivePath "$PWD/build/Gecko.xcarchive" 2>&1 | tee "$PWD/build/xcodebuild.log"

APP_PATH="$PWD/build/Gecko.xcarchive/Products/Applications/Gecko.app"
if [ ! -d "$APP_PATH" ]; then
  echo "Missing app at $APP_PATH"
  exit 1
fi
rm -rf "$PWD/build/Payload"
mkdir -p "$PWD/build/Payload"
cp -R "$APP_PATH" "$PWD/build/Payload/"

# The source Info.plist already carries the required usage descriptions.
# Keep this idempotent for older checkouts too, then stamp this run's unique
# user-visible name and identity into the packaged app.
INFO_PLIST="$PWD/build/Payload/Gecko.app/Info.plist"
/usr/bin/plutil -replace UIFileSharingEnabled -bool YES "$INFO_PLIST"
/usr/bin/plutil -replace CFBundleDisplayName -string "$APP_NAME" "$INFO_PLIST"
/usr/bin/plutil -replace CFBundleName -string "$APP_NAME" "$INFO_PLIST"
/usr/bin/plutil -replace CFBundleIdentifier -string "$APP_BUNDLE_ID" "$INFO_PLIST"
/usr/bin/plutil -replace CFBundleShortVersionString -string "$APP_VERSION" "$INFO_PLIST"
/usr/bin/plutil -replace CFBundleVersion -string "$APP_BUILD" "$INFO_PLIST"

# Remove any stale signature/private entitlements from the archived app and
# embedded dylibs. The sideloading tool will sign every Mach-O during install.
if command -v codesign >/dev/null 2>&1; then
  /usr/bin/codesign --remove-signature "$PWD/build/Payload/Gecko.app/Gecko" 2>/dev/null || true
  for f in "$PWD/build/Payload/Gecko.app"/Frameworks/*.dylib; do
    [ -f "$f" ] && /usr/bin/codesign --remove-signature "$f" 2>/dev/null || true
  done
fi
rm -rf "$PWD/build/Payload/Gecko.app/_CodeSignature"
rm -f "$PWD/build/Payload/Gecko.app/embedded.mobileprovision"

(cd "$PWD/build" && rm -f Gecko*.ipa && /usr/bin/zip -qry "$ARTIFACT_NAME" Payload)

echo
echo "Build Successful (unsigned, sideload-ready)!"
echo "IPA at: build/$ARTIFACT_NAME"
exit 0
