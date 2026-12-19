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

echo "Build Started!"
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
# Keep this idempotent for older checkouts too.
/usr/bin/plutil -replace UIFileSharingEnabled -bool YES "$PWD/build/Payload/Gecko.app/Info.plist"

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

(cd "$PWD/build" && rm -f Gecko.ipa && /usr/bin/zip -qry Gecko.ipa Payload)

echo
echo "Build Successful (unsigned, sideload-ready)!"
echo "IPA at: build/Gecko.ipa"
exit 0
