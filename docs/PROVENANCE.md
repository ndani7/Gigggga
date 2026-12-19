# Provenance and upstream sync

## LARA base

Gecko starts from the supplied LARA v0.1 source tree (upstream release 0.1,
IPA SHA-256 `04e8617357d6cefae25e91e10341fa496b4178ec074e1ceb66fa4d4a8ab62ff9`,
May 2026).

Upstream main was inspected at commit
`879e3fae0822776d1f75f91d9f2d1aee505f339e` (2026-09-25). That rewrite added
PartyUI, OTA/Screen Time/App Decrypt features and removed `ProfileEngine`,
`ProfilesView`, `ContainerView` and the old VFS permission APIs. Gecko keeps the
v0.1 identity engine, so it was not replaced wholesale with that rewrite.
Upstream snapshots are in `docs/upstream/`.

## Other sources checked

- TheRealClarity/ClearSword master `a50244a5a7f61fcec91340442e19f057e0ecd138`:
  7 C source filenames and 25 of 35 functions occur in Kameleon's symbol table.
  This confirms Kameleon's ClearSword origin but is not included in Gecko.
- Rockykln/locsim main `62d2ac1fad554c368f468423f2163f104a5e2d56`: modern
  tunnel/DDI location app; not merged (separate app and entitlements needed).
- udevsharold/locsim main `7f7010de6061896237a98de950df715aa1fd61b9`: its
  `CLSimulationManager` API is used for the Gecko Location screen.

## Renamed and redesigned

- project/workspace target and product: **Gecko**
- bundle ID: `com.gecko.gecko`
- version: 1.0 (build 1)
- main app file: `Gecko/GeckoApp.swift`
- manager type: `GeckoManager`
- source directory: `Gecko/`
- icons and logo: new Gecko artwork
- root UI: new `GeckoHomeView` dashboard, with the established all-tools screen
  available from the Tools tab
