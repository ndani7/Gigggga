# Gecko

Gecko is an open-source iOS identity and network toolkit built on the working
LARA v0.1 kernel-exploit base. It is a **new project name and UI**, not the
closed-source Kameleon app.

## Features

- DarkSword kernel read/write with LARA's local kernelcache/XPF offset finder
- real RemoteCall / TaskRop stack
- **Profiles** for identity save, switch and nuke:
  - Hinge, Tinder, Snapchat, Instagram, OKCupid, Reddit
  - Badoo, Feeld, TikTok, Threads, Vinted, Meta
  - keychain, container, AppGroup, TCC, cookies, MobileGestalt and IDFV handling
- **Containers** - named cross-app groups that select one saved profile per app
- **Network** tools: public IP intelligence, DNS leak test, optional IPQS lookup and proxy rotation
- **Location**: GPS spoofing through CoreLocation's `CLSimulationManager`
- **Device API**: optional local HTTP API on port 8080, documented in the app
- File manager, MobileGestalt editor, font/tweak tools, JIT and the rest of the LARA engine

## Device support

Upstream LARA supports iOS 17.1-18.7.1 and iOS 26.0-26.0.1 on arm64e devices.
**iPhone 11 (iPhone12,1, A13) on iOS 18.1 is in the supported range.** The app
is arm64e-only, contains no arm64 fallback, and is not for A10/A11 devices.
M5/A19 devices are excluded because of MIE.

Kernel exploits are version-sensitive. Upstream still lists the exploit,
RemoteCall and VFS as experimental; a reboot or a retry can be needed. This
project has not been validated on physical hardware by the packager.

## Install on iOS 18.1

TrollStore is **not available on iOS 18.1**, so the TrollStore-style private
entitlements in `Config/Gecko.entitlements` cannot be granted. Do not try to
install the ldid-signed IPA with those entitlements through a normal signer.
Free/paid Apple provisioning only grants the entitlements in the provisioning
profile (`application-identifier`, keychain groups, development entitlements).

Use Sideloadly, AltStore or SideStore with your own Apple ID and a normal
signed-in-iCloud device. The sideloader re-signs the app and every embedded
dylib. A free Apple ID signature expires after seven days; refresh it through
the same sideloader. The `com.gecko.gecko.<TEAMID>` bundle ID that signers add
is expected and does not break Profiles or Containers.

The release IPA is deliberately **unsigned** for sideloading. If you want an
ldid-signed TrollStore-style build for another environment, keep that as a
separate build format; it is not the format to hand to Sideloadly on iOS 18.1.

## First run (important)

1. Install and launch Gecko, and keep the device unlocked.
2. Tap **Run exploit** on the Home screen and wait. The kernel stage downloads
   or reuses a matching kernelcache. A successful run now automatically runs
   the sandbox escape and initializes VFS.
3. Wait until the Home SYSTEM card shows **VFS ready** (and preferably
   **Sandbox ready**). Profiles and Containers intentionally stay disabled
   until VFS is ready.
4. If the exploit fails, open **Logs**, read the last `(ds)`/`(vfs)` lines,
   and retry. A stale kernelcache can be deleted in Settings and downloaded
   again. The upstream project says a full reboot and retry fixes some VFS
   failures.

`gecko.log` is written synchronously to Documents and is intentionally kept
across launches (rotated to `gecko.previous.log` only above 8 MiB). If Gecko
closes unexpectedly, copy it with the iOS Files app or Logs -> Share after
reopening; do not clear logs until it has been saved.

Profile/Container failure summaries include diagnostic codes such as
`GE-KC-001` (keychain VFS access), `GE-ARC-001` (manifest build/read),
`GE-TGT-001` (target relaunched), `GE-ID-001` (identity preflight / proc
lookup) or `GE-PROFILE-999` (uncategorised). Save
alerts show the code after `FAILED`; the complete human-readable reason and
the final `[GE-STAGE-CAP-*]` / `[GE-STAGE-SAVE-*]` breadcrumb are in
`gecko.log`. Include those lines when reporting a failure.

Save/switch performance: the manifest is still fully integrity-checked, but
the archive is no longer hashed by a redundant confirmation pass. A save now
does two full SHA-256 inventories instead of three; a container switch reuses
the destination validation it already completed and does not re-hash the
recovery snapshot. The remaining time is dominated by copying the app's data
and by the intentional respring/sentinel waits.

In the previous IPA, the Home **Run exploit** button only started DarkSword;
it never started VFS. The workaround for that old IPA is Tools -> **Escape
Sandbox** -> **Initialise Hybrid/VFS**. The fixed source now performs that
chain from `GeckoManager.run()` so Home, Tools and Settings behave the same.

## Profiles and Containers

Profiles are snapshots of one installed app's data, keychain rows, app groups,
cookies, TCC and the device identifiers in scope, not parallel app clones.

For each app you want in a container:

1. Open the target app, log in, let it finish syncing, then bring Gecko back
   to the foreground (the target app is terminated before capture).
2. **Profiles -> app -> Save State & Reset App**, give the snapshot a clear
   name such as `main-account-A`. Immediately after tapping Save, stay on
   Gecko's saving screen with the screen unlocked; do not open the target app
   or switch apps. A save only completes after the archive is verified; it then
   resets the target app.
3. For a second identity, log into the app again with the other account and
   save a second named profile. Do not update the app between captures; the
   restore preflight checks the app build and the saved signed scope.

Then open **Containers -> New Container**, give the group a name and choose one
saved profile for each app you want (or use **Use Currently Active Profiles**).
Create as many containers as you need; the same saved profile may be reused.

Tapping **Switch** on a container checkpoints the currently active profile of
each selected app first, then resets and restores that app to the selected
snapshot. The fixed source requests a respring automatically when the switch
succeeds; wait for SpringBoard to come back before opening a target app. When
using the prebuilt patched IPA (which does not include this source change), go
back to Home and tap the respring button in the Engine card after "Switched
to ..." appears. Switching containers is sequential across apps and runs under
the same identity lock as Profiles; do not run another identity operation at
the same time.

Practical limits:

- Only one profile per app is active at a time. A container is a group of
  those per-app snapshots; it does not create a second installed app or make
  two accounts run in parallel.
- Apps sharing an App Group or keychain group (for example Instagram and
  Threads) can overwrite shared data. Group them only after testing.
- A snapshot is a local copy of credentials/tokens. If an app rotates or
  revokes a session server-side, a stale snapshot can require a new login.
- Snapshots contain live account data in Gecko's Documents directory. Export
  for backup only when needed, and delete snapshots when finished with them.
- The local Device API has no authentication. Leave it off on shared Wi-Fi;
  anyone on the same network can call its destructive endpoints.

## Build

Requirements: macOS and Xcode. `ldid` is no longer needed for the normal
sideload build.

```sh
cd "Gecko Source code"
chmod +x scripts/build_ipa.sh
./scripts/build_ipa.sh
```

The script archives `Gecko.xcodeproj` for arm64e, writes the log to
`build/xcodebuild.log`, strips any stale signature/private entitlements, and
writes an **unsigned, sideload-ready** `build/Gecko.ipa`. The GitHub Actions
workflow builds the same artifact and uploads it. Sign it with Sideloadly,
AltStore or SideStore using your own Apple ID.

`Config/Gecko.entitlements` is retained only as a reference for a separate
TrollStore/ldid-style build. It is intentionally not used by the normal build.
Ordinary free provisioning cannot grant those private entitlements.

## Status

The Swift, Objective-C and plist changes are source-level changes; they were
not compiled or device-tested on this Windows machine. Always rebuild on macOS
before installing a changed IPA.

Known caveats:

- LARA's DarkSword engine still has its upstream reliability issues.
- GPS relies on the private `CLSimulationManager` API and is not available
  after ordinary sideloading (its private entitlement is not provisioned).
- App-specific handlers use LARA's generic ProfileEngine plus keywords/groups.
  Badoo/TikTok may need extra fixes.
- Kameleon's DRM, App Attest/DeviceCheck session, diagnostics and server-only
  data are not included.

## Licence

Gecko is a modified work based on LARA (AGPL-3.0) and is distributed under
AGPL-3.0. `LICENSE` is included. Third-party notices and licence copies are in
`NOTICE.md`. If you distribute a binary, publish the corresponding source.
