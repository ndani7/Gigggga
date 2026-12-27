# Gecko

Gecko is an open-source iOS identity and network toolkit built on the working
LARA v0.1 kernel-exploit base. It is a **new project name and UI**, not the
closed-source Kameleon app.

## Features

- DarkSword kernel read/write with LARA's local kernelcache/XPF offset finder
- real RemoteCall / TaskRop stack
- **Profiles** for identity save, switch and nuke:
  - Hinge, Tinder, Snapchat, Instagram, OKCupid, Reddit
  - Badoo, Feeld, TikTok, Threads, Vinted, Meta, Clapper
  - keychain, container, AppGroup, TCC, cookies, MobileGestalt and IDFV handling
- **Containers** — Kameleon-style cross-app identity groups. A named container maps one saved profile per selected app; you can keep several containers for the same app and switch the whole group. Switching restores each app's saved state and checkpoints the active state first.
- **Network** tools:
  - public IP intelligence (country, city, ISP, ASN)
  - identity-country coherence check
  - DNS leak test via `bash.ws`
  - proxy rotation with egress verification
  - optional IPQS fraud-score / proxy / VPN / Tor lookup using your own API key
- **Location**: GPS spoofing through CoreLocation's `CLSimulationManager`
- **Device API**: Kameleon-style HTTP API on port 8080 (`/ping`, `/status`, `/spoof`, containers, GPS, `/ipintel`, `/ipintel/dns`, `/rotate/*`) with an in-app API-docs screen
- **LARA-style remote API** on port **8765** ([HTTP_ENDPOINT.md](HTTP_ENDPOINT.md)) (`X-Gecko-Token`, from the newer Spoof LARA source): status/logs, one-tap camera control, dynamic JavaScriptCore kernel modules, settings, files, VFS and Keychain explorer, plus remote nuke/respring actions
- **Deeper identity reset** from the newer LARA engine: installed-app discovery/custom targets, APN token capture/sweep/restore, TCC dump/probe, install fingerprints (birth times and `iTunesMetadata`), Safari/system containers, TCC cleanup and parallel verified resets
- **TCC & APN tools** in the Tools tab: Dump APN, Dump Keychain, Probe TCC Read Access, Dump TCC Database and Purge APN
- **Camera/kernel research upgrades**: one-tap frame capture, camring/proc-walk research modules and updated DarkSword/RemoteCall/VFS/IOReg code

- File manager, MobileGestalt editor, font/tweak tools, JIT, OTA helpers and the
  rest of the LARA engine
- full-screen **Gecko** dashboard with engine status, quick actions and system
  readiness

## Build

This repository uses the GitHub Actions macOS/Xcode workflow
`.github/workflows/build.yml`. A push to `main` builds `Gecko.xcodeproj` for
arm64e, uploads the complete Xcode log, and publishes the IPA in a GitHub
release. The workflow runs on GitHub's macOS runner; no Mac is required on the
developer's computer.

`scripts/build_ipa.sh` writes an **unsigned, sideload-ready** IPA.
`Config/Gecko.entitlements` remains in the tree as reference, but is not
embedded in this IPA: ordinary free/paid Apple provisioning cannot grant the
private entitlements. Sign the IPA with your own Apple ID using Sideloadly,
AltStore, SideStore, or a development team in Xcode.

Every build is stamped with its own identity. For GitHub run number `N`, the
home-screen name is `Gecko rN`, the bundle identifier is
`com.gecko.gecko.rN`, the version is `1.0.N`, and the artifact is
`Gecko-rN-<commit>.ipa`. This keeps builds distinguishable and lets a new one
install alongside earlier builds; each bundle has its own app container, so
profiles and settings do not carry over between differently named builds.

## First run

1. Install and launch Gecko.
2. Tap **Run exploit** on the home screen.
3. Let Gecko download a matching kernelcache, or import one in Settings.
4. Open **Profiles** to save/switch/nuke app identities.
5. Network tools and GPS are available from the home screen.
6. For cross-app containers: save one or more profiles per app first, open
   **Containers → New Container**, pick one profile per app (or tap **Use
   Currently Active Profiles**) and name the group. **Switch** restores all
   apps in that group; create another container to keep a second group for the
   same app.

Upstream LARA's supported range is iOS 17.1–18.7.1 and iOS 26.0–26.0.1, with
M5/A19 excluded. Older 16.x versions are untested.

## Exporting logs after an error

Gecko keeps its log in `Documents/gecko.log`. Although the Files app can reach
this file because file sharing is enabled, the dedicated export is easier:

1. Reopen Gecko if it closed.
2. Open the **Logs** tab.
3. Tap **Export Logs** (also available as the share icon in the Logs toolbar).
4. Choose **Save to Files**, AirDrop, Messages, or another destination.

Each export is a timestamped `.log` snapshot in `Documents/Exports` (visible in
the Files app under **On My iPhone/iPad > Gecko > Exports**). The snapshot
includes the previous rotated log when present. `gecko.log` is flushed and
synchronized as lines are written and is no longer deleted at launch; at 8 MiB
it rotates to `gecko.previous.log`. This preserves the last logged error or
operation breadcrumb across a crash, force-close, or relaunch.

Profile operations also emit stable diagnostic codes such as `GE-TCC-003`
next to each error and in the summary alert. See [docs/ERROR_CODES.md](docs/ERROR_CODES.md)
for the meaning of each code and the associated recovery step.

## What changed from LARA

The project, target, product, scheme, source folder, app display name, bundle
ID, logging/queue names, source files and UI were renamed to Gecko. The app
icon and dashboard were redesigned. The identity target roster, network tools,
GPS bridge and Kameleon-derived helpers were added.

See `docs/PROVENANCE.md` for the upstream commits and `NOTICE.md` for third-party
attribution.

## Status

The updated source is compiled by the GitHub Actions macOS/Xcode workflow.
Static build success does not replace on-device testing of the experimental
kernel, identity, and network features.

Known caveats:

- LARA's DarkSword engine still has its upstream reliability issues.
- GPS relies on the private `CLSimulationManager` and the added
  `com.apple.locationd.simulation` entitlement; test it on your device.
- App-specific handlers use LARA's generic ProfileEngine plus Kameleon
  keywords/groups. Badoo/TikTok may need extra fixes.
- Kameleon's DRM, App Attest/DeviceCheck session, diagnostics and server-only
  data are not included.

## Licence

Gecko is a modified work based on LARA (AGPL-3.0) and is distributed under
AGPL-3.0. `LICENSE` is included. Third-party notices and licence copies are in
`NOTICE.md`. If you distribute a binary, publish the corresponding source.
