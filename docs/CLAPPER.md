# Clapper target

Clapper: Video, Live, Chat (App Store ID `1522122685`, Israel/US storefront)
reports bundle identifier `com.newsclapper.video` in Apple's lookup API.

## Built-in target

`ProfileTargets.all` now contains:

```swift
ProfileTargetDef(
    label: "Clapper",
    keywords: ["clapper", "newsclapper", "com.newsclapper.video"],
    groups: []
)
```

Why these tokens:

- `com.newsclapper.video` uniquely matches the main bundle and any nested
  extensions whose bundle identifiers start with the app's reverse-DNS ID.
- `newsclapper` matches vendor-scoped containers, plist keys, process paths,
  and cookie domains without matching generic apps.
- `clapper` covers the display/executable/process name and cookie/client
  filters. The generic word `video` is deliberately excluded because it
  would over-match unrelated containers.

`groups` is intentionally empty. `discoverAuthScope()` reads the installed
app's signed entitlements and recursively includes nested extensions'
entitlements, then unions their keychain-access-groups, application
identifiers, team-qualified default groups, and application-groups. The
discovered app identifiers and App Groups are also passed into container
matching. This is the same generic engine used by the other built-in targets.

The built-in entry is visible to every `ProfileTargets.all` consumer, so it
is available in Tools/App Profiles, Containers, and the local API. It is
compiled into the IPA; no manual `custom_targets.json` entry is needed.

## Save/switch procedure

1. Install Clapper from the App Store on the target iPhone. Do not update or
   install/remove related Clapper builds between save and switch; the final
   verification compares the signed bundle/version scope and container set.
2. Install the rebuilt Gecko rN IPA with Sideloadly. It has a fresh bundle ID
   and its own Documents container.
3. Open **Clapper**, finish login and any initial onboarding, then return to
   Gecko while Clapper is still installed.
4. Open Gecko and tap **Run exploit**. Wait until Kernel, Sandbox and VFS are
   **ready**. RemoteCall may remain off; profile actions use their own short
   RemoteCall sessions.
5. Open **Tools → Clapper** (also listed in the Profiles picker as Clapper).
   The first operation automatically prepares the hybrid environment.
6. Tap **Save State & Reset App**, enter a label, confirm, and wait for
   `save done (verified=true)`. Capture the log lines showing Clapper's scope,
   container count and keychain count.
7. Tap **Respring Now**, reopen Gecko, tap **Run exploit**, then launch Clapper
   and log in to the next account. Save another labelled profile. Repeat.
8. To restore an account, open Clapper profiles in Gecko, choose **Switch** on
   the saved profile, wait for verified completion, tap **Respring Now**, then
   launch Clapper.

Multiple saved Clapper profiles can then be combined in a named **Container**
using the built-in Clapper target.

## What to verify in exported logs

- `scope: bundles=N keychain-groups=N app-groups=N ... complete=true`
  with `N > 0`; inspect the listed keychain and app groups.
- Capture lines show Clapper's app and extension containers plus any App
  Groups discovered from entitlements.
- `kc snapshot: main=... verified=true`; zero credentials usually means the
  app was not logged in before saving.
- `capture done ... verified=true` and `save done (verified=true)`.
- On switch: keychain exact rows, containers, system, TCC and cookies PASS.

If Clapper uses an unusual shared group that is not exposed in its signed
entitlements, it will not be found by generic discovery. In that case the
group can only be added as a seed once it has been established from the
installed app's signed metadata; guessing is unsafe. Gecko does not guarantee
that Clapper's servers will accept multiple cloned identities; server-side
attestation, rate limits or risk scoring can still detect them.
