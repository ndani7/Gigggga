//
//  ContentView.swift
//  gecko
//
//  Created by ruter on 23.03.26.
//

import SwiftUI
import UniformTypeIdentifiers
import SQLite3
import AVFoundation
import CryptoKit
import Security
import Darwin

// SHA-1 of a keychain account/service name — on modern iOS the acct/svce
// columns store the DIGEST of the name, not the plaintext. Plaintext LIKE
// searches silently never match on those devices; compare digests instead.
private func kcSHA1(_ s: String) -> Data {
    Data(Insecure.SHA1.hash(data: Data(s.utf8)))
}
private func kcSHA1Hex(_ s: String) -> String {
    kcSHA1(s).map { String(format: "%02x", $0) }.joined()
}

// Keep the main app picker's ViewBuilder small. Building both profile-store
// queries and two conditional badges inline made the enclosing List expression
// exceed Swift's type-checker budget on Xcode.
private struct ProfileAppListRow: View {
    let label: String
    let savedCount: Int
    let activeLabel: String?

    var body: some View {
        HStack {
            Image(systemName: "app.badge")
                .foregroundColor(.blue)
            Text(label)
            Spacer()
            if savedCount > 0 {
                Text("\(savedCount) saved")
                    .font(.caption)
                    .foregroundColor(.secondary)
            }
            if let activeLabel {
                Text(activeLabel)
                    .font(.caption)
                    .bold()
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(Color.green.opacity(0.2))
                    .cornerRadius(4)
                    .foregroundColor(.green)
            }
        }
    }
}

// "Your Installed Apps": lists every user-installed app on the device (Apple's
// apps and gecko itself are excluded by the discovery helper) and adds any of
// them to the target list with a derived keyword set. The exact keychain and
// app-group scope is parsed from the app's entitlements when an action runs.
private struct InstalledAppsSheet: View {
    let knownTargets: [ProfileTargetDef]
    let onPrivilegedScan: (@escaping ([(bundleID: String, name: String)]) -> Void) -> Void
    let onAdd: (ProfileTargetDef) -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var apps: [(bundleID: String, name: String)] = []
    @State private var addedBundleIDs: Set<String> = []
    @State private var loaded = false
    @State private var scanning = false
    @State private var listingServiceRefused = false

    // An app is already a target when it is covered by any existing target
    // definition — same contains-matching the actions themselves use, so the
    // built-in entries (e.g. Reddit via its "reddit" keyword) hide apps the
    // way the nuke would find them.
    private func isAlreadyTarget(_ bundleID: String, name: String) -> Bool {
        let lowerBundleID = bundleID.lowercased()
        let lowerName = name.lowercased()
        for target in knownTargets {
            if target.label.caseInsensitiveCompare(name) == .orderedSame { return true }
            for keyword in target.keywords {
                let lowerKeyword = keyword.lowercased()
                if lowerBundleID.contains(lowerKeyword) || lowerName.contains(lowerKeyword) {
                    return true
                }
            }
        }
        return false
    }

    var body: some View {
        NavigationStack {
            List {
                if !loaded {
                    HStack {
                        ProgressView()
                        Text("Loading installed apps…")
                            .foregroundColor(.secondary)
                            .padding(.leading, 8)
                    }
                } else if scanning {
                    HStack {
                        ProgressView()
                        Text("Scanning installed apps with kernel access…")
                            .foregroundColor(.secondary)
                            .padding(.leading, 8)
                    }
                } else if apps.isEmpty {
                    if listingServiceRefused {
                        Section {
                            Text("The instant app listing returned nothing and the automatic kernel-access scan found no apps. This can happen while another privileged action is running — try again in a moment.")
                                .font(.caption)
                                .foregroundColor(.secondary)
                            Button {
                                startPrivilegedScan()
                            } label: {
                                Label("Scan with Kernel Access", systemImage: "scope")
                            }
                            .disabled(scanning)
                        } footer: {
                            Text("Runs the exploit once, lists every user-installed app (Apple apps and gecko excluded), then disarms the primitive. Nothing is modified.")
                        }
                    } else {
                        Text("Every user-installed app on this device is already in your list.")
                            .foregroundColor(.secondary)
                    }
                } else {
                    ForEach(apps, id: \.bundleID) { app in
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(app.name)
                                Text(app.bundleID)
                                    .font(.caption)
                                    .foregroundColor(.secondary)
                            }
                            Spacer()
                            if addedBundleIDs.contains(app.bundleID) {
                                Label("Added", systemImage: "checkmark.circle.fill")
                                    .font(.caption)
                                    .foregroundColor(.green)
                                    .labelStyle(.titleAndIcon)
                            } else {
                                Button("Add") {
                                    let target = CustomTargetStore.target(
                                        forInstalledApp: app.bundleID,
                                        name: app.name
                                    )
                                    addedBundleIDs.insert(app.bundleID)
                                    onAdd(target)
                                }
                                .buttonStyle(.borderedProminent)
                                .controlSize(.small)
                            }
                        }
                    }
                }
            }
            .navigationTitle("Your Installed Apps")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("Done") { dismiss() }
                }
            }
            .onAppear(perform: load)
        }
    }

    private func load() {
        let discovered: [[String: String]] = gecko_installed_user_apps()
        let raw = discovered.compactMap { entry -> (bundleID: String, name: String)? in
            guard let bundleID = entry["bundleIdentifier"],
                  let name = entry["name"] else { return nil }
            return (bundleID: bundleID, name: name)
        }
        listingServiceRefused = raw.isEmpty
        apps = raw.filter { !isAlreadyTarget($0.bundleID, name: $0.name) }
        loaded = true
        globallogger.log("[installed-apps] discovery found \(raw.count) user-installed app(s), \(apps.count) not already targeted")
        // An empty RAW result means the app-list service refused this sandbox
        // and the privileged scan is the only working source — run it
        // automatically. An empty FILTERED result with a working service just
        // means every installed app is already a target.
        if listingServiceRefused {
            startPrivilegedScan()
        }
    }

    private func startPrivilegedScan() {
        scanning = true
        onPrivilegedScan { found in
            apps = found.filter { !isAlreadyTarget($0.bundleID, name: $0.name) }
            loaded = true
            scanning = false
        }
    }
}

struct ContentView: View {
    @AppStorage("showfmintabs") private var showfmintabs: Bool = true
    @ObservedObject private var mgr = GeckoManager.shared
    @ObservedObject private var camResults = CameraResultsStore.shared
    @ObservedObject private var profileStore = ProfileStore.shared
    @State private var hasoffsets = true
    @State private var procCtlRunning = false
    @State private var procCtlSummary: String? = nil
    @State private var hostProbeRunning = false
    @State private var hostProbeSummary: String? = nil
    @State private var showsettings = false

    // IDFV search state
    @State private var idfvSearchRunning = false

    // Nuke state
    @State private var nukeRunning = false
    @State private var nukeResult: NukeResult?
    @State private var showNukeResult = false
    @State private var nukeWasAborted = false
    // Keychain search state
    @State private var kcSearchRunning = false
    @State private var kcSearchHits: [String] = []
    @State private var showKcSearchResult = false
    @State private var kcDumpRunning = false
    // Full keychain inventory (read-only): every row's table/agrp/svce/acct
    // plus creation/modification stamps, filterable in the results sheet.
    @State private var kcDumpText = ""
    @State private var kcDumpFilter = ""
    @State private var showKcDump = false
    // APN dump state (read-only report of com.apple.apsd keychain rows)
    @State private var apnDumpRunning = false
    @State private var apnDumpText = ""
    @State private var showApnDump = false
    // APN purge state (deletes com.apple.apsd genp rows, keeps the identity)
    @State private var apnPurgeRunning = false
    @State private var showApnPurgeConfirm = false
    // Isolated primitive test: read the TCC SQLite header inside mobile tccd.
    @State private var tccProbeRunning = false
    @State private var tccProbeText = ""
    @State private var showTCCProbeResult = false
    // Full TCC database dump through the same tccd RemoteCall primitive.
    @State private var tccDumpRunning = false
    @State private var tccDumpText = ""
    @State private var showTccDump = false
    // The manager's active flag can belong to ProfilesView or another request.
    // Only a lease acquired by this view authorizes one of its workers.
    @State private var ownsAppActionLease = false
    // "Your Installed Apps": targets added from the installed-app picker merge
    // into the built-in list and drive the same Nuke/Save/Switch flow.
    @State private var effectiveTargets: [ProfileTargetDef] = ProfileTargets.effective()
    @State private var showInstalledApps = false

    struct NukeResult {
        let appName: String
        let keychainDeleted: Int
        let containersWiped: Int
        let containerItems: Int
        let oldUUID1: String
        let newUUID1: String
        let oldUUID2: String
        let newUUID2: String
        let gestaltPlistVerified: Bool
        let gestaltRuntimeReady: Bool
        let idfvOK: Bool
        let newIDFA: String
        let killedProcs: [String]
        let matchedContainers: [String]
        let appGroupMatches: [String]
        let appGroupsScanned: Int
        let sbRemoved: Int
        let sbRegenerated: Int
        let unRemoved: Int
        let unRegenerated: Int
        let psRemoved: Int
        let psRegenerated: Int
        let apnRowsDeleted: Int
        let apnRowsRegenerated: Int
        let ckRemoved: Int
        let ckRegenerated: Int
        let pbOK: Bool
        let tccDeleted: Int
        let tccRegenerated: Int
        let sysOK: Bool
        let errors: [String]
    }

    // A nuke deletes EVERYTHING in a matched container except these: the
    // container registration metadata (without which the container breaks)
    // and the four skeleton directories themselves (emptied, but kept).
    private let nukeEssentialNames: Set<String> = [
        ".com.apple.mobile_container_manager.metadata.plist",
        ".com.apple.mobile_container_manager",
    ]
    private let nukeSkeletonDirs: Set<String> = ["Documents", "Library", "tmp", "SystemData"]
    private let nukeProtectedCacheDaemons = [
        "securityd", "apsd", "containermanagerd", "cfprefsd",
        "usernoted", "cookied", "tccd", "locationd",
        "splashboardd", "pasted",
    ]

    private let mgPath = "/var/containers/Shared/SystemGroup/systemgroup.com.apple.mobilegestaltcache/Library/Caches/com.apple.MobileGestalt.plist"

    let os = ProcessInfo().operatingSystemVersion

    var body: some View {
        actionDialogs
            .onAppear {
                refreshHasOffsets()
                RemoteAPIServer.shared.start()
            }
            // R28 remote triggers — ContentView is the always-alive root, so
            // these receivers exist from launch (unlike CameraToolsView's
            // lazy NavigationLink content).
            .onReceive(NotificationCenter.default.publisher(for: .geckoRemoteProcCtl)) { _ in
                runProcTraversalControl()
            }
            .onReceive(NotificationCenter.default.publisher(for: .geckoRemoteHostProbe)) { _ in
                runHostVisibilityProbe()
            }
            .onReceive(NotificationCenter.default.publisher(for: .geckoRemoteNuke)) { note in
                guard let app = note.userInfo?["app"] as? String, !app.isEmpty else { return }
                let attest = (note.userInfo?["attest"] as? Bool) ?? false
                nukeApp(named: app, includeAppAttest: attest)
            }
    }

    // R27: hasoffsets previously defaulted to true unconditionally, so the
    // Settings "Download Kernelcache" button and the "Setup Required" banner
    // could never appear at launch. Reality check: offsets are present when
    // the kernelcache file exists OR XPF saved gecko.kernprocoff.
    private func refreshHasOffsets() {
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first
        let hasFile = docs.map { FileManager.default.fileExists(atPath: $0.appendingPathComponent("kernelcache").path) } ?? false
        let hasSavedOffset = UserDefaults.standard.object(forKey: "gecko.kernprocoff") != nil
        hasoffsets = hasFile || hasSavedOffset
    }

    private var appNavigation: some View {
        NavigationStack {
            List {
                if !hasoffsets {
                    Section("Setup Required") {
                        Text("Kernelcache offsets are missing. Download them in Settings before running an action.")
                            .foregroundColor(.secondary)
                        Button("Open Settings") { showsettings = true }
                    }
                }

                Section {
                    NavigationLink("IP Intel, DNS Leak & Proxy") {
                        GeckoNetworkToolsView()
                    }
                    NavigationLink("GPS Spoofing") {
                        GeckoLocationToolsView()
                    }
                } header: {
                    Text("Gecko")
                }

                Section {
                    ForEach(effectiveTargets, id: \.label) { appTarget in
                        NavigationLink {
                            ProfilesView(target: appTarget) { includeAttest in
                                nukeApp(named: appTarget.label, includeAppAttest: includeAttest)
                            }
                        } label: {
                            ProfileAppListRow(
                                label: appTarget.label,
                                savedCount: profileStore.profilesFor(app: appTarget.label).count,
                                activeLabel: profileStore.activeProfile(app: appTarget.label)?.label
                            )
                        }
                    }

                    Button {
                        showInstalledApps = true
                    } label: {
                        Label("Your Installed Apps", systemImage: "square.grid.2x2.badge.plus")
                    }
                } header: {
                    Text("Apps")
                } footer: {
                    Text("Choose an app, then choose Nuke, Save, Checkpoint, or Switch. Gecko prepares the exploit and Hybrid access (SBX reads + VFS writes) automatically before the selected action runs.")
                }

                Section("Utilities") {
                    Button {
                        mgr.respring()
                    } label: {
                        Label("Respring", systemImage: "arrow.clockwise.circle")
                    }
                    .disabled(
                        nukeRunning || apnDumpRunning || apnPurgeRunning ||
                        tccProbeRunning || tccDumpRunning || mgr.appActionLeaseActive ||
                        mgr.respringPreparing
                    )

                    Button {
                        runApnDump()
                    } label: {
                        HStack {
                            Image(systemName: "antenna.radiowaves.left.and.right.circle")
                            Text("Dump APN")
                            Spacer()
                            if apnDumpRunning {
                                ProgressView().frame(width: 18, height: 18)
                            }
                        }
                    }
                    .disabled(apnDumpRunning || apnPurgeRunning || nukeRunning || tccProbeRunning || tccDumpRunning || kcDumpRunning)

                    Button {
                        runKcDump()
                    } label: {
                        HStack {
                            Image(systemName: "key.radiowaves.forward.circle")
                            Text("Dump Keychain")
                            Spacer()
                            if kcDumpRunning {
                                ProgressView().frame(width: 18, height: 18)
                            }
                        }
                    }
                    .disabled(apnDumpRunning || apnPurgeRunning || nukeRunning || tccProbeRunning || tccDumpRunning || kcDumpRunning)

                    Button(role: .destructive) {
                        showApnPurgeConfirm = true
                    } label: {
                        Label("Purge APN", systemImage: "antenna.radiowaves.left.and.right.slash")
                            .foregroundColor(.red)
                    }
                    .disabled(apnDumpRunning || apnPurgeRunning || nukeRunning || tccProbeRunning || tccDumpRunning)

                    Button {
                        runTCCReadProbe()
                    } label: {
                        HStack {
                            Image(systemName: "doc.text.magnifyingglass")
                            Text("Probe TCC Read Access")
                            Spacer()
                            if tccProbeRunning {
                                ProgressView().frame(width: 18, height: 18)
                            }
                        }
                    }
                    .disabled(
                        tccProbeRunning || nukeRunning || apnDumpRunning ||
                        apnPurgeRunning || tccDumpRunning || mgr.appActionLeaseActive ||
                        mgr.respringPreparing
                    )

                    Button {
                        runTCCDump()
                    } label: {
                        HStack {
                            Image(systemName: "cylinder.split.1x2")
                            Text("Dump TCC Database")
                            Spacer()
                            if tccDumpRunning {
                                ProgressView().frame(width: 18, height: 18)
                            }
                        }
                    }
                    .disabled(
                        tccDumpRunning || tccProbeRunning || nukeRunning ||
                        apnDumpRunning || apnPurgeRunning || mgr.appActionLeaseActive ||
                        mgr.respringPreparing
                    )

                    NavigationLink {
                        List {
                            CameraToolsView()
                        }
                        .navigationTitle("Camera Research")
                    } label: {
                        Label("Camera Pipeline Research", systemImage: "camera.aperture")
                    }

                    Button {
                        runHostVisibilityProbe()
                    } label: {
                        HStack {
                            Label("Host Visibility Probe", systemImage: "eye")
                            Spacer()
                            if hostProbeRunning {
                                ProgressView().progressViewStyle(.circular).frame(width: 18, height: 18)
                            }
                        }
                    }
                    .disabled(hostProbeRunning)
                    .alert("Host Visibility Probe", isPresented: Binding(
                        get: { hostProbeSummary != nil },
                        set: { if !$0 { hostProbeSummary = nil } })) {
                        Button("OK", role: .cancel) {}
                    } message: {
                        Text(hostProbeSummary ?? "")
                    }

                    Button {
                        runProcTraversalControl()
                    } label: {
                        HStack {
                            Label("Process Traversal Control", systemImage: "point.3.connected.trianglepath.dotted")
                            Spacer()
                            if procCtlRunning {
                                ProgressView().progressViewStyle(.circular).frame(width: 18, height: 18)
                            }
                        }
                    }
                    .disabled(procCtlRunning)
                    .alert("Traversal Control Result", isPresented: Binding(
                        get: { procCtlSummary != nil },
                        set: { if !$0 { procCtlSummary = nil } })) {
                        Button("OK", role: .cancel) {}
                    } message: {
                        Text(procCtlSummary ?? "")
                    }
                }
            }
            .navigationTitle("All Tools")
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button {
                        showsettings = true
                    } label: {
                        Image(systemName: "gear")
                    }
                }
            }
        }
    }

    private var actionSheets: some View {
        appNavigation
        .overlay {
            if nukeRunning || apnDumpRunning || apnPurgeRunning || tccProbeRunning || tccDumpRunning || mgr.respringPreparing || mgr.actionPreparationRunning {
                RunningActionOverlay(detail: rootActionOverlayDetail)
            }
        }
        .sheet(isPresented: $showsettings) {
            SettingsView(mgr: mgr, hasoffsets: $hasoffsets)
        }
        // Camera-tools results sheet, hosted here at the stable root
        // anchor. When the sheet was attached inside the List row hosting
        // CameraToolsView, opening it coincided with the row's state flip
        // (ioScanRunning -> false hides the ProgressViews + re-enables the
        // buttons); the List reused the row cell and tore the sheet down
        // ~0.2s after it opened. See CameraResultsStore.
        .sheet(isPresented: $camResults.showResults) {
            CameraResultsSheetView()
        }
    }


    private func runHostVisibilityProbe() {
        guard !hostProbeRunning else { return }
        hostProbeRunning = true
        globallogger.log("=== host visibility probe (R24) ===")
        // No kernel walk, no exploit needed — pure host-API authorization test.
        DispatchQueue.global(qos: .userInitiated).async {
            let r = host_visibility_probe()
            let selfVisible = (r & 0x10000) != 0
            let nonSelf = r & 0xFFFF
            let msg: String
            if r < 0 {
                msg = "Probe did not run — see gecko log."
            } else if nonSelf > 0 {
                msg = "\(nonSelf) unique non-self pid(s) returned a name — cross-verification may be possible. Detail in gecko log."
            } else if selfVisible {
                msg = "Self visible; no non-self identity evidence for the pids TESTED in this context (errno in log — not an OS-wide claim). Traversal stays INCONCLUSIVE by policy."
            } else {
                msg = "No identity evidence at all — even SELF was unavailable. APIs unusable here; see errno in gecko log."
            }
            DispatchQueue.main.async {
                hostProbeSummary = msg
                hostProbeRunning = false
            }
        }
    }

    private func runProcTraversalControl() {
        guard !procCtlRunning else { return }
        procCtlRunning = true
        // R21: ARM THE PRIMITIVE FIRST — on a fresh boot nothing has run
        // the exploit; the previous version silently failed with
        // "exploit not ready" and no on-screen feedback.
        func runControl() {
            DispatchQueue.global(qos: .userInitiated).async {
                utils_set_log_callback { msg in
                    guard let msg = msg else { return }
                    globallogger.log(String(cString: msg))
                }
                proc_walk_control_begin()   // whole-run lock across both candidates
                globallogger.log("--- candidate le_next offset 0x0 (configured) ---")
                let fwd0 = proc_walk_control(0)
                globallogger.log("--- candidate le_next offset 0x8 (historical control — was the pre-R27 fallback, no longer used by proclist) ---")
                let fwd8 = proc_walk_control(8)
                func verdict(_ r: Int32) -> String {
                    switch r { case -3: return "STOPPED mid-walk (partial only)"
                    case -2: return "INCONCLUSIVE (host evidence)"
                    case -1: return "error/abort"
                    case 0: return "rejected (no verified hops)"
                    default: return r >= 1 ? "VALIDATED (\(r) hops)" : "unexpected code \(r)" }
                }
                globallogger.log("control summary: 0x0 -> \(verdict(fwd0)); 0x8 -> \(verdict(fwd8))")
                proc_walk_control_end()
                let summaryText = "le_next 0x0 (configured): \(verdict(fwd0))\nle_next 0x8 (fallback): \(verdict(fwd8))\n\nFull detail: gecko log file."
                DispatchQueue.main.async {
                    procCtlSummary = summaryText
                    procCtlRunning = false
                }
            }
        }
        if GeckoManager.shared.dsready {
            globallogger.log("(procctl) primitive already armed")
            runControl()
        } else if GeckoManager.shared.dsrunning {
            // R23: GeckoManager.run silently ignores a second arm attempt while
            // one is in flight (completion never fires) — refuse visibly.
            globallogger.log("(procctl) manager already arming (dsrunning) — control deferred; tap again after it completes")
            DispatchQueue.main.async {
                procCtlSummary = "Kernel primitive is being armed by another action. Wait for it to finish, then tap again."
                procCtlRunning = false
            }
        } else {
            globallogger.log("(procctl) arming DarkSword first...")
            GeckoManager.shared.run { success in
                if success {
                    runControl()
                } else {
                    globallogger.log("(procctl) exploit FAILED — control aborted")
                    DispatchQueue.main.async {
                        procCtlSummary = "DarkSword exploit failed — control aborted. See gecko log."
                        procCtlRunning = false
                    }
                }
            }
        }
    }

    private var resultAlerts: some View {
        actionSheets
        .alert(
            nukeResultTitle,
            isPresented: $showNukeResult
        ) {
            if !nukeWasAborted && nukeResult?.idfvOK == true {
                Button("Reboot") { mgr.forceReboot() }
                // nukeRotateIDFV already hard-restarted lsd and required a
                // settled post-restart readback before exposing this action.
                // Repeating that privileged restart here can wedge RemoteCall
                // and prevents the actual SpringBoard respring from starting.
                Button("Respring (Apply changes)") { mgr.respring() }
            }
            Button("Copy") {
                if let r = nukeResult { UIPasteboard.general.string = nukeConsoleText(r) }
            }
            Button("Share") {
                if let r = nukeResult { shareText(nukeConsoleText(r)) }
            }
            Button("OK", role: .cancel) {}
        } message: {
            if let r = nukeResult {
                Text(nukeConsoleText(r))
                    .font(.system(.caption, design: .monospaced))
            }
        }
        .alert("Zoom Auth Keychain Search", isPresented: $showKcSearchResult) {
            Button("Copy") { UIPasteboard.general.string = kcSearchHits.joined(separator: "\n") }
            Button("OK", role: .cancel) {}
        } message: {
            Text(kcSearchHits.isEmpty
                 ? "No keychain rows contain that string."
                 : kcSearchHits.joined(separator: "\n\n"))
        }
        .alert("TCC Read Probe", isPresented: $showTCCProbeResult) {
            Button("Copy") { UIPasteboard.general.string = tccProbeText }
            Button("OK", role: .cancel) {}
        } message: {
            Text(tccProbeText)
                .font(.system(.caption, design: .monospaced))
        }
    }

    private var actionDialogs: some View {
        resultAlerts
        .sheet(isPresented: $showInstalledApps) {
            InstalledAppsSheet(
                knownTargets: effectiveTargets,
                onPrivilegedScan: { completion in
                    runInstalledAppsPrivilegedScan(completion: completion)
                }
            ) { added in
                CustomTargetStore.add(added)
                effectiveTargets = ProfileTargets.effective()
                globallogger.log("[installed-apps] added target '\(added.label)' (keywords: \(added.keywords.joined(separator: ", ")))")
            }
        }
        .sheet(isPresented: $showApnDump) {
            apnDumpSheet
        }
        .sheet(isPresented: $showKcDump) {
            kcDumpSheet
        }
        .sheet(isPresented: $showTccDump) {
            tccDumpSheet
        }
        .confirmationDialog("Purge APN", isPresented: $showApnPurgeConfirm, titleVisibility: .visible) {
            Button("Delete all com.apple.apsd token rows", role: .destructive) { runApnPurge() }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Deletes every com.apple.apsd genp row (the per-topic push tokens). The APNs client identity (cert + key) is KEPT. apsd re-registers each topic on the next app launch — then Dump APN / MITM shows whether the new tokens differ.")
        }
    }

    private var apnDumpSheet: some View {
        NavigationStack {
            ScrollView {
                Text(apnDumpText)
                    .font(.system(.caption, design: .monospaced))
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .textSelection(.enabled)
                    .padding(8)
            }
            .navigationTitle("APN Dump")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItemGroup(placement: .navigationBarTrailing) {
                    Button("Copy") { UIPasteboard.general.string = apnDumpText }
                    Button("Share") { shareText(apnDumpText) }
                }
            }
        }
    }

    private var tccDumpSheet: some View {
        NavigationStack {
            ScrollView {
                Text(tccDumpText)
                    .font(.system(.caption, design: .monospaced))
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .textSelection(.enabled)
                    .padding(8)
            }
            .navigationTitle("TCC Dump")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItemGroup(placement: .navigationBarTrailing) {
                    Button("Copy") { UIPasteboard.general.string = tccDumpText }
                    Button("Share") { shareText(tccDumpText) }
                }
            }
        }
    }

    private var nukeResultTitle: String {
        if nukeWasAborted { return "Nuke Aborted" }
        if nukeResult?.sysOK == true && nukeResult?.errors.isEmpty == true {
            return "Nuke Complete"
        }
        if nukeResult?.idfvOK == true { return "IDFV Applied with Other Errors" }
        return "Nuke Completed with Errors"
    }

    private var rootActionOverlayDetail: String {
        if mgr.actionPreparationRunning {
            return mgr.actionPreparationStage
        }
        if mgr.respringPreparing { return "Preparing respring..." }
        if nukeRunning { return "Nuking..." }
        if tccProbeRunning { return "Probing TCC read access..." }
        if tccDumpRunning { return "Dumping TCC database..." }
        if apnPurgeRunning { return "Purging APN..." }
        if apnDumpRunning { return "Reading APN..." }
        return "Running..."
    }

    // (camera tools moved to CameraToolsView.swift)

    // MARK: - TCC Remote Read Probe

    private func runTCCReadProbe() {
        guard !tccProbeRunning else { return }
        tccProbeRunning = true
        tccProbeText = ""

        mgr.prepareForAppAction { success, preparationError in
            guard success else {
                let finish: (String?) -> Void = { teardownError in
                    let detail = [preparationError, teardownError]
                        .compactMap { $0 }
                        .joined(separator: "\n")
                    tccProbeText = detail.isEmpty
                        ? "Primitive preparation failed."
                        : detail
                    tccProbeRunning = false
                    showTCCProbeResult = true
                }
                // A concurrent action owns its lease and must not be torn down
                // by this rejected probe. A partial unowned preparation is
                // cleaned up through the normal verified teardown path.
                if mgr.appActionLeaseActive {
                    finish(nil)
                } else {
                    mgr.teardownAppAction { _, teardownError in
                        finish(teardownError)
                    }
                }
                return
            }

            ownsAppActionLease = true
            DispatchQueue.global(qos: .userInitiated).async {
                // Query only: these calls never request access or display a
                // permission prompt. They make the per-user TCC service live
                // before the kernel process walk resolves its exact identity.
                _ = AVCaptureDevice.authorizationStatus(for: .video)
                _ = AVCaptureDevice.authorizationStatus(for: .audio)
                let result = rc_tcc_read_probe()
                let probeStatus: String
                switch result.status {
                case Int32(RC_TCC_PROBE_OK):
                    probeStatus = "PASS: mobile tccd read the TCC SQLite header."
                case Int32(RC_TCC_PROBE_PRIMITIVE_UNAVAILABLE):
                    probeStatus = "FAIL: the kernel primitive was not ready."
                case Int32(RC_TCC_PROBE_TARGET_NOT_FOUND):
                    probeStatus = "FAIL: no uid 501 tccd instance was found."
                case Int32(RC_TCC_PROBE_TARGET_AMBIGUOUS):
                    probeStatus = "FAIL: more than one uid 501 tccd instance matched."
                case Int32(RC_TCC_PROBE_SESSION_INIT_FAILED):
                    probeStatus = "FAIL: the tccd RemoteCall session could not initialize."
                case Int32(RC_TCC_PROBE_IDENTITY_FAILED):
                    probeStatus = "FAIL: the remote getpid/target identity check failed."
                case Int32(RC_TCC_PROBE_REMOTE_ALLOC_FAILED):
                    probeStatus = "FAIL: tccd scratch memory could not be allocated or written."
                case Int32(RC_TCC_PROBE_OPEN_TRANSPORT_FAILED):
                    probeStatus = "FAIL: RemoteCall did not complete the read-only open call."
                case Int32(RC_TCC_PROBE_OPEN_FAILED):
                    probeStatus = "FAIL: tccd completed open(), but the database was denied or unavailable."
                case Int32(RC_TCC_PROBE_READ_TRANSPORT_FAILED):
                    probeStatus = "FAIL: RemoteCall did not complete the read operation."
                case Int32(RC_TCC_PROBE_READ_FAILED):
                    probeStatus = "FAIL: tccd opened the database but read() failed."
                case Int32(RC_TCC_PROBE_HEADER_MISMATCH):
                    probeStatus = "FAIL: bytes were read, but they were not a SQLite database header."
                case Int32(RC_TCC_PROBE_CLEANUP_FAILED):
                    probeStatus = "FAIL: the read probe ran, but RemoteCall teardown did not verify cleanly."
                default:
                    probeStatus = "FAIL: probe status \(result.status)."
                }

                let report = [
                    probeStatus,
                    "",
                    "target pid: \(result.target_pid)",
                    "target uid: \(result.target_uid)",
                    "target proc: 0x\(String(result.target_proc, radix: 16))",
                    "remote getpid: \(result.remote_getpid)",
                    "open rc: \(result.open_rc)",
                    "remote errno: \(result.remote_errno)",
                    "bytes read: \(result.bytes_read)",
                    "SQLite header: \(result.sqlite_header_matches ? "MATCH" : "NO MATCH")",
                    "close rc: \(result.close_rc)",
                    "RemoteCall cleanup: \(result.cleanup_rc)",
                    "",
                    "Persistent trace: Files > On My iPhone > Gecko > gecko_tcc_read_probe.txt",
                ].joined(separator: "\n")

                DispatchQueue.main.async {
                    mgr.teardownAppAction { _, teardownError in
                        ownsAppActionLease = false
                        tccProbeText = teardownError.map {
                            report + "\nApp primitive teardown: FAILED\n\($0)"
                        } ?? (report + "\nApp primitive teardown: PASS")
                        tccProbeRunning = false
                        showTCCProbeResult = true
                    }
                }
            }
        }
    }

    // MARK: - TCC Database Dump

    private func runTCCDump() {
        guard !tccDumpRunning else { return }
        tccDumpRunning = true
        tccDumpText = ""

        mgr.prepareForAppAction { success, preparationError in
            guard success else {
                let finish: (String?) -> Void = { teardownError in
                    let detail = [preparationError, teardownError]
                        .compactMap { $0 }
                        .joined(separator: "\n")
                    tccDumpText = detail.isEmpty
                        ? "Primitive preparation failed."
                        : detail
                    tccDumpRunning = false
                    showTccDump = true
                }
                // A concurrent action owns its lease and must not be torn down
                // by this rejected dump. A partial unowned preparation is
                // cleaned up through the normal verified teardown path.
                if mgr.appActionLeaseActive {
                    finish(nil)
                } else {
                    mgr.teardownAppAction { _, teardownError in
                        finish(teardownError)
                    }
                }
                return
            }

            ownsAppActionLease = true
            DispatchQueue.global(qos: .userInitiated).async {
                // Query-only: these calls never request access or display a
                // permission prompt. They make the per-user TCC service live
                // before the kernel process walk resolves its exact identity.
                _ = AVCaptureDevice.authorizationStatus(for: .video)
                _ = AVCaptureDevice.authorizationStatus(for: .audio)
                let outcome = TCCDumpTool.run()
                DispatchQueue.main.async {
                    mgr.teardownAppAction { _, teardownError in
                        ownsAppActionLease = false
                        var text = outcome.report
                        text += teardownError.map {
                            "\nApp primitive teardown: FAILED\n\($0)"
                        } ?? "\nApp primitive teardown: PASS"
                        tccDumpText = text
                        tccDumpRunning = false
                        showTccDump = true
                    }
                }
            }
        }
    }

    // MARK: - IDFV Search

    private func searchForIDFV() {
        let target = "EE764485-975D-4D56-95F1-766EBABAE11C"
        let targetLower = target.lowercased()
        let targetNoHyphens = target.replacingOccurrences(of: "-", with: "")
        let targetNoHyphensLower = targetNoHyphens.lowercased()
        globallogger.log("[idfv-search] searching for \(target)")

        // 1. Search our own app container first (no VFS needed)
        globallogger.log("[idfv-search] === phase 1: own container ===")
        let home = NSHomeDirectory()
        scanDirForIDFV(home + "/Library", recursive: true, depth: 0, target: targetLower, targetAlt: targetNoHyphensLower, useVFS: false)
        scanDirForIDFV(home + "/Documents", recursive: true, depth: 0, target: targetLower, targetAlt: targetNoHyphensLower, useVFS: false)

        // 2. Search keychain for the IDFV
        globallogger.log("[idfv-search] === phase 2: keychain ===")
        searchKeychainForIDFV(target)

        // 3. Scan system plist/db directories with VFS
        globallogger.log("[idfv-search] === phase 3: system dirs ===")
        let systemDirs: [(String, Bool)] = [
            ("/var/containers/Shared/SystemGroup", true),
            ("/var/mobile/Library/Preferences", false),
            ("/var/mobile/Library/IdentityServices", true),
            ("/var/mobile/Library/AppleMediaServices", true),
            ("/var/mobile/Library/com.apple.lsd", true),
            ("/private/var/preferences", false),
        ]

        for (dir, recursive) in systemDirs {
            globallogger.log("[idfv-search] scanning \(dir)")
            vfs_make_accessible(dir, false)
            scanDirForIDFV(dir, recursive: recursive, depth: 0, target: targetLower, targetAlt: targetNoHyphensLower, useVFS: true)
        }

        // 4. Target specific databases
        globallogger.log("[idfv-search] === phase 4: databases ===")
        let dbPaths = [
            "/private/var/root/Library/MobileContainerManager/containers.sqlite3",
            "/var/mobile/Library/FrontBoard/applicationState.db",
            "/var/mobile/Library/Accounts/Accounts3.sqlite",
            "/private/var/db/CoreDuet/Knowledge/knowledgeC.db",
        ]
        for dbPath in dbPaths {
            searchSQLiteForIDFV(dbPath, target: target)
        }

        // 5. Scan app container metadata plists for all installed apps
        globallogger.log("[idfv-search] === phase 5: app container metadata ===")
        let containerRoots = [
            "/private/var/mobile/Containers/Data/Application",
            "/private/var/containers/Data/Application",
        ]
        for root in containerRoots {
            let uuids: [String]
            if let fm = try? FileManager.default.contentsOfDirectory(atPath: root) {
                uuids = fm
            } else {
                vfs_make_accessible(root, false)
                if let vfs = mgr.vfslistdir(path: root) {
                    uuids = vfs.filter { $0.isDir }.map { $0.name }
                } else {
                    globallogger.log("[idfv-search] cannot list \(root)")
                    continue
                }
            }
            for uuid in uuids {
                let cp = "\(root)/\(uuid)"
                let metaPaths = [
                    "\(cp)/.com.apple.mobile_container_manager.metadata.plist",
                    "\(cp)/.com.apple.mobile_container_manager/metadata.plist",
                ]
                for mp in metaPaths {
                    vfs_make_accessible(mp, false)
                    if let data = try? Data(contentsOf: URL(fileURLWithPath: mp)) {
                        if let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) {
                            let desc = String(describing: plist).lowercased()
                            if desc.contains(targetLower) || desc.contains(targetNoHyphensLower) {
                                globallogger.log("[idfv-search] FOUND in container metadata: \(mp)")
                            }
                        }
                    } else if let data = mgr.vfsread(path: mp) {
                        if let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) {
                            let desc = String(describing: plist).lowercased()
                            if desc.contains(targetLower) || desc.contains(targetNoHyphensLower) {
                                globallogger.log("[idfv-search] FOUND in container metadata (vfs): \(mp)")
                            }
                        }
                    }
                }
            }
            globallogger.log("[idfv-search] scanned \(uuids.count) containers in \(root)")
        }

        // 6. Raw byte search in specific binary files
        globallogger.log("[idfv-search] === phase 6: raw byte scan ===")
        let rawTargets = [
            "/var/mobile/Library/DeviceRegistry.state",
            "/var/mobile/Library/com.apple.itunesstored/IdentifierService.plist",
        ]
        for path in rawTargets {
            vfs_make_accessible(path, false)
            if let data = try? Data(contentsOf: URL(fileURLWithPath: path)) {
                let str = String(data: data, encoding: .utf8)?.lowercased() ?? ""
                if str.contains(targetLower) || str.contains(targetNoHyphensLower) {
                    globallogger.log("[idfv-search] FOUND raw match: \(path)")
                } else {
                    globallogger.log("[idfv-search] no match: \(path) (\(data.count) bytes)")
                }
            } else if let data = mgr.vfsread(path: path) {
                let str = String(data: data, encoding: .utf8)?.lowercased() ?? ""
                if str.contains(targetLower) || str.contains(targetNoHyphensLower) {
                    globallogger.log("[idfv-search] FOUND raw match (vfs): \(path)")
                } else {
                    globallogger.log("[idfv-search] no match (vfs): \(path) (\(data.count) bytes)")
                }
            } else {
                globallogger.log("[idfv-search] cannot read: \(path)")
            }
        }

        globallogger.log("[idfv-search] done")
    }

    private func scanDirForIDFV(_ path: String, recursive: Bool, depth: Int, target: String, targetAlt: String, useVFS: Bool) {
        guard depth < 5 else { return }
        let entries: [String]
        if let fm = try? FileManager.default.contentsOfDirectory(atPath: path) {
            entries = fm
        } else if useVFS {
            vfs_make_accessible(path, false)
            if let vfs = mgr.vfslistdir(path: path) {
                entries = vfs.map { $0.name }
            } else { return }
        } else { return }

        for name in entries {
            let full = "\(path)/\(name)"
            let lower = name.lowercased()

            if lower.hasSuffix(".plist") {
                if useVFS { vfs_make_accessible(full, false) }
                if let data = try? Data(contentsOf: URL(fileURLWithPath: full)) {
                    checkPlistData(data, path: full, target: target, targetAlt: targetAlt)
                } else if useVFS, let data = mgr.vfsread(path: full) {
                    checkPlistData(data, path: full, target: target, targetAlt: targetAlt)
                }
            }

            if lower.hasSuffix(".db") || lower.hasSuffix(".sqlite") || lower.hasSuffix(".sqlite3") || lower.hasSuffix(".sqlitedb") {
                let targetUpper = "EE764485-975D-4D56-95F1-766EBABAE11C"
                searchSQLiteForIDFV(full, target: targetUpper)
            }

            if recursive {
                var isDir = ObjCBool(false)
                if FileManager.default.fileExists(atPath: full, isDirectory: &isDir), isDir.boolValue {
                    scanDirForIDFV(full, recursive: true, depth: depth + 1, target: target, targetAlt: targetAlt, useVFS: useVFS)
                } else if useVFS {
                    if let vfs = mgr.vfslistdir(path: full), !vfs.isEmpty {
                        scanDirForIDFV(full, recursive: true, depth: depth + 1, target: target, targetAlt: targetAlt, useVFS: useVFS)
                    }
                }
            }
        }
    }

    private func checkPlistData(_ data: Data, path: String, target: String, targetAlt: String) {
        let raw = String(data: data, encoding: .utf8)?.lowercased() ?? ""
        if raw.contains(target) || raw.contains(targetAlt) {
            globallogger.log("[idfv-search] FOUND in plist (text): \(path)")
        }
        if let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) {
            let desc = String(describing: plist).lowercased()
            if desc.contains(target) || desc.contains(targetAlt) {
                globallogger.log("[idfv-search] FOUND in plist (parsed): \(path)")
            }
        }
    }

    private func searchKeychainForIDFV(_ target: String) {
        let dbNames = [
            "/private/var/Keychains/keychain-2.db",
            "/private/var/Keychains/keychain_2.db",
        ]
        for dbPath in dbNames {
            vfs_make_accessible(dbPath, false)
        var db: OpaquePointer?
        // Plain READONLY open — deliberately NOT immutable. immutable=1 makes
        // SQLite ignore the WAL entirely, and fresh writes (e.g. a FaceTec
        // key written seconds ago after a ZoOm session) may live ONLY in
        // keychain-2.db-wal. READONLY honors the WAL, and
        // vfs_make_accessible above already patched the -wal/-shm siblings.
        let rc = sqlite3_open_v2(dbPath, &db, SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX, nil)
            guard rc == SQLITE_OK, db != nil else { continue }
            sqlite3_busy_timeout(db, 5000)
            defer { sqlite3_close(db) }

            globallogger.log("[idfv-search] searching keychain: \(dbPath)")
            let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
            let pattern = "%\(target)%"

            for table in ["genp", "inet", "cert", "keys"] {
                let sql = """
                    SELECT CAST("agrp" AS TEXT), CAST("svce" AS TEXT), CAST("acct" AS TEXT) \
                    FROM "\(table)" WHERE \
                    CAST("agrp" AS TEXT) LIKE ? COLLATE NOCASE \
                    OR CAST("svce" AS TEXT) LIKE ? COLLATE NOCASE \
                    OR CAST("acct" AS TEXT) LIKE ? COLLATE NOCASE \
                    OR hex("v_Data") LIKE ? COLLATE NOCASE
                    """
                var stmt: OpaquePointer?
                guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { continue }
                sqlite3_bind_text(stmt, 1, pattern, -1, transient)
                sqlite3_bind_text(stmt, 2, pattern, -1, transient)
                sqlite3_bind_text(stmt, 3, pattern, -1, transient)
                sqlite3_bind_text(stmt, 4, pattern, -1, transient)
                while sqlite3_step(stmt) == SQLITE_ROW {
                    let agrp = sqlite3_column_text(stmt, 0).map { String(cString: $0) } ?? "?"
                    let svce = sqlite3_column_text(stmt, 1).map { String(cString: $0) } ?? "?"
                    let acct = sqlite3_column_text(stmt, 2).map { String(cString: $0) } ?? "?"
                    globallogger.log("[idfv-search] FOUND in keychain \(table): agrp=\(agrp) svce=\(svce) acct=\(acct)")
                }
                sqlite3_finalize(stmt)
            }
            break
        }
    }

    private func searchSQLiteForIDFV(_ dbPath: String, target: String) {
        vfs_make_accessible(dbPath, false)

        var db: OpaquePointer?
        let rc = sqlite3_open_v2(dbPath, &db, SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX, nil)
        guard rc == SQLITE_OK, db != nil else {
            globallogger.log("[idfv-search] DB open failed: \(dbPath) rc=\(rc)")
            return
        }
        sqlite3_busy_timeout(db, 3000)
        defer { sqlite3_close(db) }

        var tables: [String] = []
        var tblStmt: OpaquePointer?
        if sqlite3_prepare_v2(db, "SELECT name FROM sqlite_master WHERE type='table'", -1, &tblStmt, nil) == SQLITE_OK {
            while sqlite3_step(tblStmt) == SQLITE_ROW {
                if let p = sqlite3_column_text(tblStmt, 0) {
                    tables.append(String(cString: p))
                }
            }
        }
        sqlite3_finalize(tblStmt)

        if tables.isEmpty {
            globallogger.log("[idfv-search] DB has no tables: \(dbPath)")
            return
        }
        globallogger.log("[idfv-search] DB opened: \(dbPath) tables=\(tables.joined(separator: ","))")

        for table in tables {
            var colStmt: OpaquePointer?
            var cols: [String] = []
            if sqlite3_prepare_v2(db, "PRAGMA table_info(\"\(table)\")", -1, &colStmt, nil) == SQLITE_OK {
                while sqlite3_step(colStmt) == SQLITE_ROW {
                    if let p = sqlite3_column_text(colStmt, 1) {
                        cols.append(String(cString: p))
                    }
                }
            }
            sqlite3_finalize(colStmt)

            for col in cols {
                let sql = "SELECT COUNT(*) FROM \"\(table)\" WHERE CAST(\"\(col)\" AS TEXT) LIKE '%\(target)%' COLLATE NOCASE"
                var stmt: OpaquePointer?
                guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { continue }
                if sqlite3_step(stmt) == SQLITE_ROW {
                    let count = sqlite3_column_int(stmt, 0)
                    if count > 0 {
                        globallogger.log("[idfv-search] FOUND in DB \(dbPath) table=\(table) col=\(col) count=\(count)")
                    }
                }
                sqlite3_finalize(stmt)
            }
        }
    }

    // MARK: - Nuke App Identity

    private func nukeApp(named label: String, includeAppAttest: Bool = false) {
        guard let target = effectiveTargets.first(where: { $0.label == label }) else {
            globallogger.log("[nuke] no target definition for \(label)")
            return
        }
        nukeTrace(
            "TRACE_VERSION=5 sandbox_kernel_mutation=false single_launchd=true checked_vfs_restore=true REQUEST app=\(target.label) os=\(ProcessInfo.processInfo.operatingSystemVersionString)",
            reset: true
        )
        nukeApp(target, includeAppAttest: includeAppAttest)
    }

    private func nukeApp(_ target: ProfileTargetDef, includeAppAttest: Bool = false) {
        nukeWasAborted = false
        nukeRunning = true
        guard ownsAppActionLease else {
            nukeTrace("BEGIN PREPARE exploit_and_hybrid", pauseAfterMicros: 250_000)
            mgr.prepareForAppAction { success, error in
                nukeTrace("END PREPARE success=\(success) error=\(error ?? "none")")
                guard success else {
                    // A rejected concurrent request does not own the existing
                    // lease and therefore must not tear another action down.
                    if mgr.appActionLeaseActive {
                        presentNukePreparationFailure(
                            target,
                            message: error ?? "Another privileged app action is still active."
                        )
                        return
                    }
                    mgr.teardownAppAction { _, teardownError in
                        let detail = [error, teardownError]
                            .compactMap { $0 }
                            .joined(separator: " ")
                        presentNukePreparationFailure(
                            target,
                            message: detail.isEmpty ? "Primitive preparation failed." : detail
                        )
                    }
                    return
                }
                ownsAppActionLease = true
                nukeApp(target)
            }
            return
        }

        let launchdQuarantineMessage = "a launchd thread is still parked from an interrupted identity reload; a full device reboot is required, and a respring is not sufficient"
        // A latched marker gets one residue-repair probe before the nuke
        // refuses: an armed-but-unfired thread left by a dead Gecko instance is
        // disarmable, only a genuinely parked thread stays reboot-fatal.
        let launchdRemoteCallQuarantined = RemoteCall.launchdRemoteCallRequiresReboot()
            && !RemoteCall.repairLaunchdResidueIfNeeded()
        let workflowReserved = !launchdRemoteCallQuarantined && mgr.reserveIDFVWorkflow()
        let activeProfile = ProfileStore.shared.activeProfile(app: target.label)
        DispatchQueue.global(qos: .userInitiated).async {
            nukeTrace("BEGIN NUKE_WORKER", pauseAfterMicros: 250_000)
            var errors: [String] = []
            Self.nukeT0 = Date()
            // fresh per-nuke caches: one kernel proc walk + one container
            // family resolution each, reused by every phase that follows
            nukeResetCaches()
            nukeRefreshProcCache()
            nlog("=== nuke \(target.label) start (keywords: \(target.keywords.joined(separator: ", "))) ===")

            func abortBeforeCleanup(_ message: String) {
                nukeTrace("ABORT before_cleanup reason=\(message)")
                nlog("=== nuke \(target.label) ABORTED before cleanup: \(message) ===")
                nukeTrace("BEGIN ABORT_TEARDOWN", pauseAfterMicros: 250_000)
                let teardownError = teardownAppActionSynchronously()
                nukeTrace("END ABORT_TEARDOWN error=\(teardownError ?? "none")")
                let finalMessage = [message, teardownError].compactMap { $0 }.joined(separator: "; ")
                let result = NukeResult(
                    appName: target.label,
                    keychainDeleted: 0,
                    containersWiped: 0,
                    containerItems: 0,
                    oldUUID1: "?",
                    newUUID1: "?",
                    oldUUID2: "?",
                    newUUID2: "?",
                    gestaltPlistVerified: false,
                    gestaltRuntimeReady: false,
                    idfvOK: false,
                    newIDFA: "?",
                    killedProcs: [],
                    matchedContainers: [],
                    appGroupMatches: [],
                    appGroupsScanned: 0,
                    sbRemoved: 0,
                    sbRegenerated: 0,
                    unRemoved: 0,
                    unRegenerated: 0,
                    psRemoved: 0,
                    psRegenerated: 0,
                    apnRowsDeleted: 0,
                    apnRowsRegenerated: 0,
                    ckRemoved: 0,
                    ckRegenerated: 0,
                    pbOK: false,
                    tccDeleted: 0,
                    tccRegenerated: 0,
                    sysOK: false,
                    errors: ["Nuke aborted before cleanup: \(finalMessage)"]
                )
                DispatchQueue.main.async {
                    ownsAppActionLease = false
                    nukeResult = result
                    nukeRunning = false
                    nukeWasAborted = true
                    showNukeResult = true
                }
            }

            if launchdRemoteCallQuarantined {
                abortBeforeCleanup(launchdQuarantineMessage)
                return
            }

            guard workflowReserved else {
                abortBeforeCleanup("another identity operation is active or an IDFV respring was already committed")
                return
            }
            guard mgr.beginReservedIDFVWorkflow() else {
                abortBeforeCleanup(
                    RemoteCall.launchdRemoteCallRequiresReboot()
                        ? launchdQuarantineMessage
                        : "another identity operation is active or an IDFV respring was already committed"
                )
                return
            }
            defer { mgr.endIDFVWorkflow() }
            guard !RemoteCall.launchdRemoteCallRequiresReboot() else {
                abortBeforeCleanup(launchdQuarantineMessage)
                return
            }

            // An online app can rotate its refresh credential after every
            // launch. Before destroying an active container, transactionally
            // check the newest live state back into that profile. Replaying an
            // older immutable archive produces a logged-in offline UI that the
            // server rejects as soon as the network returns.
            if let activeProfile {
                nukeTrace("BEGIN 005_ACTIVE_PROFILE_CHECKPOINT", pauseAfterMicros: 250_000)
                guard let profileTarget = effectiveTargets.first(where: { $0.label == target.label }) else {
                    abortBeforeCleanup("profile target definition is missing")
                    return
                }
                nlog("profile check-in: updating active '\(activeProfile.label)' before nuke")
                let checkpoint = ProfileEngine.shared.checkpointProfile(
                    target: profileTarget,
                    dir: ProfileStore.shared.profileDir(activeProfile.id)
                )
                guard !RemoteCall.launchdRemoteCallRequiresReboot() else {
                    abortBeforeCleanup(launchdQuarantineMessage)
                    return
                }
                guard checkpoint.archiveVerified && checkpoint.verified else {
                    abortBeforeCleanup(
                        checkpoint.errors.isEmpty
                            ? "active profile checkpoint did not verify"
                            : checkpoint.errors.joined(separator: ", ")
                    )
                    return
                }
                DispatchQueue.main.sync {
                    ProfileStore.shared.recordCheckpoint(id: activeProfile.id, outcome: checkpoint)
                    ProfileStore.shared.save()
                }
                nukeTrace("END 005_ACTIVE_PROFILE_CHECKPOINT archive=\(checkpoint.archiveVerified) verified=\(checkpoint.verified)")
                nlog("profile check-in: PASS; destructive nuke may proceed")
            }
            guard !RemoteCall.launchdRemoteCallRequiresReboot() else {
                abortBeforeCleanup(launchdQuarantineMessage)
                return
            }

            // fd headroom for the parallel delete storm (same treatment as
            // the profile save): iOS apps start with a low NOFILE soft
            // limit; dozens of concurrent deletes + listings can hit it.
            var nofile = rlimit()
            getrlimit(RLIMIT_NOFILE, &nofile)
            let prevNofile = nofile.rlim_cur
            nofile.rlim_cur = nofile.rlim_max
            setrlimit(RLIMIT_NOFILE, &nofile)
            defer {
                var back = rlimit(rlim_cur: prevNofile, rlim_max: nofile.rlim_max)
                setrlimit(RLIMIT_NOFILE, &back)
            }

            // Resolve the installed app and extension entitlements while a
            // running process can still provide the fallback entitlement blob.
            let profileTarget = ProfileTargetDef(label: target.label, keywords: target.keywords, groups: target.groups)
            let authScope = ProfileEngine.shared.nukeAuthScope(for: profileTarget)
            // Exact groups, system groups, and entitlement wildcards all feed
            // the same sweep. Wildcards are expanded against the live agrp
            // column, so a team-wide group cannot hide behind an opaque name.
            let keychainGroups = Array(Set(target.groups).union(authScope.keychainGroups)).sorted()
            let exactBundleIDs = Set(authScope.bundleIdentifiers)
            let exactAppGroupIDs = Set(authScope.appGroupIdentifiers)
            let identitySelectors = Array(Set(
                target.keywords
                    + authScope.bundleIdentifiers.map { $0.lowercased() }
                    + authScope.appGroupIdentifiers.map { $0.lowercased() }
            )).sorted()
            nlog("signed scope: bundles=\(exactBundleIDs.count) app-groups=\(exactAppGroupIDs.count) keychain-groups=\(keychainGroups.count) sources=\(authScope.entitlementSources) complete=\(authScope.discoveryComplete)")
            guard authScope.discoveryComplete,
                  authScope.entitlementSources > 0,
                  !exactBundleIDs.isEmpty,
                  !keychainGroups.isEmpty else {
                abortBeforeCleanup(
                    "signed app/extension scope is incomplete; refusing a partial identity wipe"
                )
                return
            }

            // --- 0. Kill the target app FIRST: a backgrounded app holds its
            // session in memory and can rewrite token files into the freshly
            // wiped container on resume.
            nukeTrace("BEGIN 010_KILL_TARGET", pauseAfterMicros: 250_000)
            let killedProcs = nukeKillTargetProcs(target.keywords, bundleIdentifiers: exactBundleIDs)
            nlog("phase kill: \(killedProcs.count) proc(s) terminated")
            if !killedProcs.isEmpty {
                usleep(150_000)
            }
            // verify: no target process should still be alive
            let survivors = nukeKillTargetProcs(target.keywords, bundleIdentifiers: exactBundleIDs).count
            nukeTrace("END 010_KILL_TARGET killed=\(killedProcs.count) survivors=\(survivors)")
            nlog("verify kill: \(survivors == 0 ? "PASS (no target procs alive)" : "FAIL (\(survivors) still alive)")")

            // --- 0.5. App Attest identities (optional variant) ---
            // Removes EVERY App Attest identity on the device (all rows in
            // the system access group com.apple.appattest.identities,
            // regardless of owning app — the per-app binding is SEP-encrypted
            // and not selectable). Per-row logging keeps the deletion
            // auditable. Affected apps regenerate + re-attest on next launch.
            var appAttestDeleted = 0
            if includeAppAttest {
                nukeTrace("BEGIN 019_APPATTEST_SWEEP", pauseAfterMicros: 250_000)
                appAttestDeleted = nukeAppAttestSweep(errors: &errors)
                nlog("phase app-attest: \(appAttestDeleted) row(s) deleted (all apps)")
                nukeTrace("END 019_APPATTEST_SWEEP deleted=\(appAttestDeleted)")
            }

            // --- 1. Clear Keychain (keyword net + exact entitlement groups) ---
            // Nuke is a local identity reset. Publishing synchronizable-item
            // tombstones makes an immutable saved profile unrestorable after
            // the next respring, because iCloud keeps rejecting its UUIDs.
            nukeTrace("BEGIN 020_KEYCHAIN_FIRST", pauseAfterMicros: 250_000)
            let keychainSweep = nukeKeychain(
                target.keywords,
                groups: keychainGroups,
                publishSyncedDeletion: false,
                flushSecurityd: false,
                errors: &errors
            )
            var keychainDeleted = keychainSweep.deleted
            nlog("phase keychain: \(keychainDeleted) entries deleted")
            var residual = nukeKeychainResidual(target.keywords, groups: keychainGroups, sweep: keychainSweep)
            nukeTrace("END 020_KEYCHAIN_FIRST deleted=\(keychainDeleted) residual=\(residual)")
            nlog("verify keychain: \(residual == 0 ? "PASS (0 residual rows)" : "FAIL (\(residual) residual rows or read error)")")

            // --- 2. Wipe App Data (app container AND shared App Groups) ---
            // churn sentinel: keeps cache/cloud daemons down for the whole
            // wipe window (they'd respawn mid-wipe and recreate files —
            // the ENOTEMPTY treadmill behind uid-501 dirs refusing to die)
            nlog("nuke: churn sentinel up (cloudd/bird/nsurlsessiond/deleted/duetexpertd)")
            nukeTrace("BEGIN 030_CONTAINERS_FIRST", pauseAfterMicros: 250_000)
            let stopChurnSentinel = ProfileEngine.shared.startChurnSentinel()
            let firstContainers = nukeContainers(
                target.keywords,
                appIdentifiers: exactBundleIDs,
                groupIdentifiers: exactAppGroupIDs,
                errors: &errors
            )
            let containersWiped = firstContainers.wiped
            var containerItems = firstContainers.items
            let matchedContainers = firstContainers.matched
            let appGroupMatches = firstContainers.groupMatched
            let appGroupsScanned = firstContainers.groupsScanned
            var containersOK = firstContainers.verified
            stopChurnSentinel()
            nukeTrace("END 030_CONTAINERS_FIRST matched=\(containersWiped) items=\(containerItems) ok=\(containersOK)")
            nlog("phase containers: \(containerItems) top-level entries from \(containersWiped) container(s), \(appGroupMatches.count)/\(appGroupsScanned) appgroups")
            for m in matchedContainers {
                nlog("container: \(m)")
            }
            for m in appGroupMatches {
                nlog("appgroup wiped: \(m)")
            }

            // --- 2b/2c. Install fingerprint: iTunesMetadata + birth times ---
            // The bundle container's plist carries the purchasing Apple ID and
            // download dates; the containers' APFS birth times ARE the install
            // date every SDK reads (AppsFlyer's traced to the data container's
            // birth second). Both are cross-account links that survive every
            // other phase.
            nukeTrace("BEGIN 035_INSTALL_FINGERPRINT", pauseAfterMicros: 250_000)
            let iTunes = nukeITunesMetadata(exactBundleIDs, errors: &errors)
            nukeTrace("END 035_INSTALL_FINGERPRINT found=\(iTunes.found) deleted=\(iTunes.deleted) birthSet=\(iTunes.timesSet) birthFailed=\(iTunes.timesFailed) ok=\(iTunes.ok)")
            // verify: no non-essential items left in matched containers
            // (paths live inside nukeContainers — it self-verifies per dir)

            // cfprefsd holds Library/Preferences in RAM — if it survives the
            // wipe it rewrites cached plists back into the empty container.
            // Same kill is mandatory after any future restore pass too.
            // (mobile-owned, so the direct path usually wins; the launchd
            // fallback makes it uniform and exit-proven either way)
            nukeTrace("BEGIN 035_CFPREFSD_STAGE", pauseAfterMicros: 250_000)
            let cfprefsdDirect = nukeFlushDaemon("cfprefsd")
            nukeTrace("END 035_CFPREFSD_STAGE direct=\(cfprefsdDirect)")
            usleep(100_000)

            // --- 3. Spoof Device IDs via MobileGestalt ---
            nukeTrace("BEGIN 040_GESTALT_WRITE", pauseAfterMicros: 250_000)
            let newUUID1 = UUID().uuidString
            let newUUID2 = UUID().uuidString
            let (oldUUID1, oldUUID2, gestaltWriteSucceeded) = nukeSpoofDeviceIDs(
                newUUID1: newUUID1,
                newUUID2: newUUID2
            )
            nukeTrace("END 040_GESTALT_WRITE ok=\(gestaltWriteSucceeded)")
            nlog("phase gestalt write: UUID1 \(oldUUID1)->\(newUUID1) UUID2 \(oldUUID2)->\(newUUID2)")

            // --- 4. Stage every remaining mutable store before opening the
            // single launchd session. The cache owners are invalidated together
            // after these commits, then every surface receives a settled pass.
            nukeTrace("BEGIN 050_SPLASHBOARD_FIRST", pauseAfterMicros: 250_000)
            var (sbRemoved, sbOK) = nukeSplashBoard(errors: &errors)
            nukeTrace("END 050_SPLASHBOARD_FIRST removed=\(sbRemoved) ok=\(sbOK)")
            nlog("phase splashboard: \(sbRemoved) snapshot item(s) removed \(sbOK ? "VERIFIED" : "FAILED")")

            nukeTrace("BEGIN 051_NOTIFICATIONS_FIRST", pauseAfterMicros: 250_000)
            var (unRemoved, unOK) = nukeUserNotifications(errors: &errors)
            nukeTrace("END 051_NOTIFICATIONS_FIRST removed=\(unRemoved) ok=\(unOK)")
            nlog("phase notifications: \(unRemoved) store item(s) removed \(unOK ? "VERIFIED" : "FAILED")")

            nukeTrace("BEGIN 052_PUSHSTORE_FIRST", pauseAfterMicros: 250_000)
            var (psRemoved, apnDeleted, psOK) = nukePushStore(errors: &errors, reloadApsd: false)
            nukeTrace("END 052_PUSHSTORE_FIRST removed=\(psRemoved) apn=\(apnDeleted) ok=\(psOK)")
            nlog("phase pushstore: \(psRemoved) pushstore(s) removed \(psOK ? "VERIFIED" : "FAILED")")

            nukeTrace("BEGIN 053_PASTEBOARD", pauseAfterMicros: 250_000)
            let (_, pbOK) = nukePasteboard()
            nukeTrace("END 053_PASTEBOARD ok=\(pbOK)")
            nlog("phase pasteboard: \(pbOK ? "CLEARED+VERIFIED" : "FAILED")")

            // Do not modify cr_label, the sandbox pointer, or live extension
            // objects here. Those iOS 18 kernel mutations caused the immediate
            // device reboot. Use only the access already established by the
            // exploit and let ordinary EPERM results fail this phase cleanly.
            nukeTrace("BEGIN 060_SAFARI_FIRST", pauseAfterMicros: 250_000)
            var (ckRemoved, ckOK) = nukeSafariWebState(errors: &errors)
            nukeTrace("END 060_SAFARI_FIRST removed=\(ckRemoved) ok=\(ckOK)")
            nukeTrace("BEGIN 061_TCC_FIRST", pauseAfterMicros: 250_000)
            var (tccDeleted, tccOK) = nukeTCCReset(identitySelectors, errors: &errors)
            nukeTrace("END 061_TCC_FIRST deleted=\(tccDeleted) ok=\(tccOK)")
            nlog("phase safari: \(ckRemoved) shared web-state item(s) removed \(ckOK ? "VERIFIED" : "FAILED")")
            nlog("phase tcc: \(tccDeleted) row(s) deleted \(tccOK ? "VERIFIED" : "FAILED")")

            // Repeat every mutable sweep before the only protected-daemon
            // barrier. The old cache owners remain alive through both passes,
            // then one identity-checked launchd session invalidates them all.
            nukeTrace("BEGIN 070_KEYCHAIN_FINAL", pauseAfterMicros: 250_000)
            if keychainDeleted == 0 && residual == 0 && keychainSweep.completed {
                nukeTrace("END 070_KEYCHAIN_FINAL skipped=zero-delta")
                nlog("final keychain: skipped (first pass deleted nothing, zero residual)")
            } else {
                let finalKeychainSweep = nukeKeychain(
                    target.keywords,
                    groups: keychainGroups,
                    publishSyncedDeletion: false,
                    flushSecurityd: false,
                    errors: &errors
                )
                keychainDeleted += finalKeychainSweep.deleted
                let combinedKeychainSweep = KeychainSweepResult(
                    deleted: keychainDeleted,
                    syncedUUIDs: keychainSweep.syncedUUIDs.union(finalKeychainSweep.syncedUUIDs),
                    accessGroups: keychainSweep.accessGroups.union(finalKeychainSweep.accessGroups),
                    completed: keychainSweep.completed && finalKeychainSweep.completed
                )
                residual = nukeKeychainResidual(
                    target.keywords,
                    groups: keychainGroups,
                    sweep: combinedKeychainSweep
                )
                nukeTrace("END 070_KEYCHAIN_FINAL deleted=\(finalKeychainSweep.deleted) residual=\(residual)")
                nlog("final post-batch keychain: \(residual == 0 ? "PASS" : "FAIL (\(residual))")")
                if residual != 0 { errors.append("keychain: post-batch residual verification failed (\(residual))") }
            }

            nukeTrace("BEGIN 071_CONTAINERS_FINAL", pauseAfterMicros: 250_000)
            if containerItems == 0 && containersOK {
                nukeTrace("END 071_CONTAINERS_FINAL skipped=zero-delta")
                nlog("final containers: skipped (first pass removed nothing)")
            } else {
                let stopFinalChurnSentinel = ProfileEngine.shared.startChurnSentinel()
                let finalContainers = nukeContainers(
                    target.keywords,
                    appIdentifiers: exactBundleIDs,
                    groupIdentifiers: exactAppGroupIDs,
                    errors: &errors
                )
                stopFinalChurnSentinel()
                containerItems += finalContainers.items
                containersOK = containersOK && finalContainers.verified
                nukeTrace("END 071_CONTAINERS_FINAL items=\(finalContainers.items) ok=\(finalContainers.verified)")
            }

            var sbRegenerated = 0
            nukeTrace("BEGIN 072_SPLASHBOARD_FINAL", pauseAfterMicros: 250_000)
            if sbRemoved == 0 && sbOK {
                nukeTrace("END 072_SPLASHBOARD_FINAL skipped=zero-delta")
            } else {
                let finalSB = nukeSplashBoard(errors: &errors)
                sbRegenerated = finalSB.removed
                sbRemoved += finalSB.removed
                sbOK = sbOK && finalSB.ok
                nukeTrace("END 072_SPLASHBOARD_FINAL removed=\(finalSB.removed) ok=\(finalSB.ok)")
            }
            var unRegenerated = 0
            nukeTrace("BEGIN 073_NOTIFICATIONS_FINAL", pauseAfterMicros: 250_000)
            if unRemoved == 0 && unOK {
                nukeTrace("END 073_NOTIFICATIONS_FINAL skipped=zero-delta")
            } else {
                let finalUN = nukeUserNotifications(errors: &errors)
                unRegenerated = finalUN.removed
                unRemoved += finalUN.removed
                unOK = unOK && finalUN.ok
                nukeTrace("END 073_NOTIFICATIONS_FINAL removed=\(finalUN.removed) ok=\(finalUN.ok)")
            }
            var psRegenerated = 0
            var apnRowsRegenerated = 0
            nukeTrace("BEGIN 074_PUSHSTORE_FINAL", pauseAfterMicros: 250_000)
            if psRemoved == 0 && apnDeleted == 0 && psOK {
                nukeTrace("END 074_PUSHSTORE_FINAL skipped=zero-delta")
            } else {
                let finalPS = nukePushStore(errors: &errors, reloadApsd: false)
                psRegenerated = finalPS.removed
                apnRowsRegenerated = finalPS.apnDeleted
                psRemoved += finalPS.removed
                apnDeleted += finalPS.apnDeleted
                psOK = psOK && finalPS.ok
                nukeTrace("END 074_PUSHSTORE_FINAL removed=\(finalPS.removed) apn=\(finalPS.apnDeleted) ok=\(finalPS.ok)")
            }
            var ckRegenerated = 0
            nukeTrace("BEGIN 080_SAFARI_FINAL", pauseAfterMicros: 250_000)
            if ckRemoved == 0 && ckOK {
                nukeTrace("END 080_SAFARI_FINAL skipped=zero-delta")
            } else {
                let finalCK = nukeSafariWebState(errors: &errors)
                ckRegenerated = finalCK.removed
                ckRemoved += finalCK.removed
                ckOK = ckOK && finalCK.ok
                nukeTrace("END 080_SAFARI_FINAL removed=\(finalCK.removed) ok=\(finalCK.ok)")
            }
            // TCC final pass removed: the first pass (061) already deleted
            // the rows via tccd RemoteCall. The verification pass was
            // redundant and failed intermittently (new tccd instance after
            // daemon bounce doesn't always deliver the first exception).
            var tccRegenerated = 0

            // --- 8.5. Rotate the app's data-container UUID (both variants) ---
            // The wipe preserves the registration plist, so the container
            // would otherwise keep its old directory UUID forever. Rotation
            // renames the directory to a fresh UUID and re-stamps
            // MCMMetadataUUID while the bundle-id binding stays intact — the
            // live-proven method from the Reddit migration. containermanagerd
            // rebinds on its next respawn (direct kill is EPERM; the launchd
            // session belongs to the identity phases below).
            nukeTrace("BEGIN 085_CONTAINER_UUID_ROTATE", pauseAfterMicros: 250_000)
            let rotatedUUIDs = nukeRotateContainerUUIDs(
                keywords: target.keywords,
                appIdentifiers: exactBundleIDs,
                errors: &errors
            )
            for r in rotatedUUIDs {
                nlog("uuid-rotate: \(r.old) -> \(r.new)")
            }
            nlog("phase uuid-rotate: \(rotatedUUIDs.count) container(s) rotated; rebind on containermanagerd respawn")
            nukeTrace("END 085_CONTAINER_UUID_ROTATE rotated=\(rotatedUUIDs.count)")

            // Restore every tracked inode mutation while the paths are still
            // warm. If a verified restoration cannot complete, do not open a
            // launchd session: teardown keeps KRW alive and retries safely.
            let vfsMetadataReady = nukeRestoreVFSBeforeDaemonReload(
                context: "before identity writes",
                tracePhase: "090_VFS_RESTORE_PRE_IDENTITY",
                errors: &errors
            )

            var idfvOK = false
            var identityRuntimeReady = false
            if vfsMetadataReady {
                nukeTrace("BEGIN 100_SINGLE_LAUNCHD_IDENTITY_BATCH", pauseAfterMicros: 500_000)
                let identityReload = nukeRotateIDFV(
                    keywords: identitySelectors,
                    newUUID1: newUUID1,
                    newUUID2: newUUID2,
                    gestaltWriteSucceeded: gestaltWriteSucceeded,
                    additionalDaemons: nukeProtectedCacheDaemons,
                    errors: &errors
                )
                idfvOK = identityReload.idfvOK
                identityRuntimeReady = identityReload.gestaltRuntimeReady
                nukeTrace("END 100_SINGLE_LAUNCHD_IDENTITY_BATCH idfv=\(idfvOK) gestalt_runtime=\(identityRuntimeReady)")
            } else {
                nukeTrace("SKIP 100_SINGLE_LAUNCHD_IDENTITY_BATCH vfs_restore_failed")
            }

            let gestaltOK = gestaltWriteSucceeded
                && nukeVerifyGestalt(newUUID1: newUUID1, newUUID2: newUUID2)
            let gestaltRuntimeReady = identityRuntimeReady && gestaltOK
            nlog("verify gestalt settled: \(gestaltOK ? "PASS (readback held)" : "FAIL (readback mismatch)")")
            if !gestaltOK {
                errors.append("MobileGestalt plist write did not verify")
            } else if !gestaltRuntimeReady {
                errors.append("MobileGestalt plist verified, but its runtime cache was not invalidated; IDFV status is reported separately")
            }
            nlog("phase gestalt plist: \(gestaltOK ? "WRITTEN+VERIFIED" : "FAILED")")
            if gestaltOK {
                nlog("phase gestalt runtime: \(gestaltRuntimeReady ? "READY" : "WARNING: CACHE NOT INVALIDATED (see separate IDFV status)")")
            }
            nlog("phase idfv: \(idfvOK ? "OK" : "FAILED") (IDFA untouched by design)")
            nlog("final post-mutation cache barrier: combined with the single identity daemon batch")
            nlog("final post-batch surfaces: containers=\(containersOK ? "PASS" : "FAIL") system=\((sbOK && unOK && psOK && ckOK && tccOK) ? "PASS" : "FAIL")")

            nukeTrace("BEGIN 110_PRIMITIVE_TEARDOWN", pauseAfterMicros: 500_000)
            let teardownError = teardownAppActionSynchronously()
            nukeTrace("END 110_PRIMITIVE_TEARDOWN error=\(teardownError ?? "none")")
            if let teardownError {
                errors.append("primitive teardown: \(teardownError)")
            }

            // This is the aggregate success bit shown in the result sheet and
            // summary log. It must cover every destructive/identity phase,
            // rather than only the shared system-store tail of the pipeline.
            let sysOK = survivors == 0
                && residual == 0
                && containersOK
                && gestaltOK
                && gestaltRuntimeReady
                && idfvOK
                && vfsMetadataReady
                && sbOK && unOK && psOK && ckOK && pbOK && tccOK
                && errors.isEmpty

            for e in errors { nlog("err: \(e)") }
            nlog("=== nuke \(target.label) done ===")
            nukeTrace("COMPLETE sysOK=\(sysOK) errors=\(errors.count)")

            let result = NukeResult(
                appName: target.label,
                keychainDeleted: keychainDeleted,
                containersWiped: containersWiped,
                containerItems: containerItems,
                oldUUID1: oldUUID1,
                newUUID1: newUUID1,
                oldUUID2: oldUUID2,
                newUUID2: newUUID2,
                gestaltPlistVerified: gestaltOK,
                gestaltRuntimeReady: gestaltRuntimeReady,
                idfvOK: idfvOK,
                newIDFA: "untouched (ATT denied)",
                killedProcs: killedProcs,
                matchedContainers: matchedContainers,
                appGroupMatches: appGroupMatches,
                appGroupsScanned: appGroupsScanned,
                sbRemoved: sbRemoved,
                sbRegenerated: sbRegenerated,
                unRemoved: unRemoved,
                unRegenerated: unRegenerated,
                psRemoved: psRemoved,
                psRegenerated: psRegenerated,
                apnRowsDeleted: apnDeleted,
                apnRowsRegenerated: apnRowsRegenerated,
                ckRemoved: ckRemoved,
                ckRegenerated: ckRegenerated,
                pbOK: pbOK,
                tccDeleted: tccDeleted,
                tccRegenerated: tccRegenerated,
                sysOK: sysOK,
                errors: errors
            )

            let gestaltSummary = !gestaltOK
                ? "failed"
                : (gestaltRuntimeReady ? "verified+runtime-ready" : "verified+runtime-cache-failed")
            DispatchQueue.main.async {
                ownsAppActionLease = false
                // the device no longer matches any saved state — nothing is "active"
                ProfileStore.shared.deactivateAll(app: target.label)
                ProfileStore.shared.save()
                nukeResult = result
                nukeRunning = false
                nukeWasAborted = false
                showNukeResult = true
                globallogger.log("[nuke] \(target.label): killed=\(killedProcs.count) keychain=\(keychainDeleted) containers=\(containersWiped) items=\(containerItems) appgroups=\(appGroupMatches.count)/\(appGroupsScanned) gestalt=\(gestaltSummary) idfv=\(idfvOK ? "rotated+verified" : "failed") sys=\(sysOK ? "ok" : "partial") total(sb/un/push/safari/tcc)=\(sbRemoved)/\(unRemoved)/\(psRemoved)/\(ckRemoved)/\(tccDeleted) regenerated=\(sbRegenerated)/\(unRegenerated)/\(psRegenerated)/\(ckRegenerated)/\(tccRegenerated) apn=\(apnDeleted)(regen \(apnRowsRegenerated))")
            }
        }
    }

    private func presentNukePreparationFailure(_ target: ProfileTargetDef, message: String) {
        globallogger.log("[nuke] preparation failed for \(target.label): \(message)")
        nukeResult = NukeResult(
            appName: target.label,
            keychainDeleted: 0,
            containersWiped: 0,
            containerItems: 0,
            oldUUID1: "?",
            newUUID1: "?",
            oldUUID2: "?",
            newUUID2: "?",
            gestaltPlistVerified: false,
            gestaltRuntimeReady: false,
            idfvOK: false,
            newIDFA: "?",
            killedProcs: [],
            matchedContainers: [],
            appGroupMatches: [],
            appGroupsScanned: 0,
            sbRemoved: 0,
            sbRegenerated: 0,
            unRemoved: 0,
            unRegenerated: 0,
            psRemoved: 0,
            psRegenerated: 0,
            apnRowsDeleted: 0,
            apnRowsRegenerated: 0,
            ckRemoved: 0,
            ckRegenerated: 0,
            pbOK: false,
            tccDeleted: 0,
            tccRegenerated: 0,
            sysOK: false,
            errors: ["Nuke aborted before cleanup: \(message)"]
        )
        nukeRunning = false
        nukeWasAborted = true
        showNukeResult = true
    }

    // Background-only bridge used so the action result is not published until
    // VFS restoration and socket disarm have both completed. The manager always
    // delivers its completion on the main queue, which remains free while this
    // worker waits.
    private func teardownAppActionSynchronously() -> String? {
        precondition(!Thread.isMainThread)
        let done = DispatchSemaphore(value: 0)
        var teardownError: String?
        mgr.teardownAppAction { success, error in
            if !success { teardownError = error ?? "unknown teardown failure" }
            done.signal()
        }
        done.wait()
        return teardownError
    }

    private enum KeychainBinding: Hashable {
        case text(String)
        case blob(Data)
    }

    private struct KeychainSweepResult {
        let deleted: Int
        let syncedUUIDs: Set<KeychainBinding>
        let accessGroups: Set<String>
        let completed: Bool
    }

    // One predicate is used for collection, deletion, and verification. The
    // cert/keys tables have no acct or svce columns, so their matches use agrp.
    private func keychainSweepFilter(
        table: String, keywords: [String], groups: [String]
    ) -> (String, [KeychainBinding]) {
        let named = table == "genp" || table == "inet"
        var clauses: [String] = []
        var bindings: [KeychainBinding] = []

        func like(_ column: String, _ pattern: String) {
            clauses.append("CAST(\"\(column)\" AS TEXT) LIKE ? COLLATE NOCASE")
            bindings.append(.text(pattern))
        }
        func digest(_ column: String, _ value: String) {
            clauses.append("\"\(column)\" = ?")
            bindings.append(.blob(kcSHA1(value)))
        }

        for keyword in keywords where !keyword.isEmpty {
            let pattern = "%\(keyword)%"
            like("agrp", pattern)
            if named {
                for column in ["svce", "acct"] {
                    like(column, pattern)
                    digest(column, keyword)
                }
            }
        }
        for group in groups where !group.isEmpty {
            if group.contains("*") {
                like("agrp", group.replacingOccurrences(of: "*", with: "%"))
            } else {
                clauses.append("\"agrp\" = ?")
                bindings.append(.text(group))
            }
        }

        if named {
            for column in ["acct", "svce"] {
                like(column, "%ZoomAuthenticationKeychainItem%")
                digest(column, "ZoomAuthenticationKeychainItem")
            }
        }
        for pattern in ["%incognia%", "%inlocomedia%",
                        "%firebase.installations%", "%firebaseinstallations%"] {
            like("agrp", pattern)
            if named {
                like("svce", pattern)
                like("acct", pattern)
            }
        }
        if named {
            for value in ["incognia", "inlocomedia", "firebase.installations", "firebaseinstallations"] {
                digest("svce", value)
                digest("acct", value)
            }
        }
        return ("(" + clauses.joined(separator: " OR ") + ")", bindings)
    }

    private func bindKeychainValues(_ values: [KeychainBinding], to stmt: OpaquePointer?) -> Bool {
        let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
        for (offset, value) in values.enumerated() {
            let index = Int32(offset + 1)
            let rc: Int32
            switch value {
            case .text(let string):
                rc = sqlite3_bind_text(stmt, index, string, -1, transient)
            case .blob(let data):
                rc = data.withUnsafeBytes { bytes in
                    sqlite3_bind_blob(stmt, index, bytes.baseAddress, Int32(data.count), transient)
                }
            }
            if rc != SQLITE_OK { return false }
        }
        return true
    }

    private func keychainTables(in db: OpaquePointer?) -> Set<String>? {
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, "SELECT name FROM sqlite_master WHERE type = 'table'", -1, &stmt, nil) == SQLITE_OK else {
            return nil
        }
        defer { sqlite3_finalize(stmt) }
        var names = Set<String>()
        while true {
            let rc = sqlite3_step(stmt)
            if rc == SQLITE_DONE { return names }
            if rc != SQLITE_ROW { return nil }
            if let name = sqlite3_column_text(stmt, 0) { names.insert(String(cString: name)) }
        }
    }

    private func nukeKeychain(
        _ keywords: [String],
        groups: [String] = [],
        publishSyncedDeletion: Bool = false,
        flushSecurityd: Bool = true,
        errors: inout [String]
    ) -> KeychainSweepResult {
        let empty = KeychainSweepResult(deleted: 0, syncedUUIDs: [], accessGroups: [], completed: false)
        let keychainDir = "/private/var/Keychains"
        var path: String?
        for name in ["keychain-2.db", "keychain_2.db"] {
            let candidate = "\(keychainDir)/\(name)"
            var st = stat()
            if stat(candidate, &st) == 0 && (st.st_mode & S_IFMT) == S_IFREG {
                path = candidate
                break
            }
        }
        guard let dbPath = path else { errors.append("keychain DB not found"); return empty }
        vfs_make_accessible(dbPath, true)
        if flushSecurityd,
           nukeFindPid("securityd") != nil,
           !nukeFlushDaemon("securityd") {
            errors.append("keychain: securityd cache could not be invalidated before deletion")
        }

        var db: OpaquePointer?
        let openRC = sqlite3_open_v2(dbPath, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX, nil)
        guard openRC == SQLITE_OK, db != nil else {
            errors.append("keychain open failed rc=\(openRC)")
            if db != nil { sqlite3_close(db) }
            return empty
        }
        defer { sqlite3_close(db) }
        sqlite3_busy_timeout(db, 8000)

        let itemTables = ["genp", "inet", "cert", "keys"]
        guard let tables = keychainTables(in: db), Set(itemTables).isSubset(of: tables) else {
            errors.append("keychain: item tables or schema inventory unavailable")
            return empty
        }
        guard sqlite3_exec(db, "BEGIN IMMEDIATE", nil, nil, nil) == SQLITE_OK else {
            errors.append("keychain: BEGIN IMMEDIATE failed: \(String(cString: sqlite3_errmsg(db)))")
            return empty
        }
        var committed = false
        defer { if !committed { sqlite3_exec(db, "ROLLBACK", nil, nil, nil) } }

        var syncedUUIDs = Set<KeychainBinding>()
        var matchedGroups = Set<String>()
        var total = 0
        for table in itemTables {
            let (filter, values) = keychainSweepFilter(table: table, keywords: keywords, groups: groups)
            let sql = "SELECT \"UUID\", \"agrp\", \"sync\" FROM \"\(table)\" WHERE \(filter)"
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK,
                  bindKeychainValues(values, to: stmt) else {
                if stmt != nil { sqlite3_finalize(stmt) }
                errors.append("keychain: \(table) collection failed: \(String(cString: sqlite3_errmsg(db)))")
                return empty
            }
            while true {
                let rc = sqlite3_step(stmt)
                if rc == SQLITE_DONE { break }
                guard rc == SQLITE_ROW else {
                    sqlite3_finalize(stmt)
                    errors.append("keychain: \(table) collection read failed rc=\(rc)")
                    return empty
                }
                if let group = sqlite3_column_text(stmt, 1) {
                    matchedGroups.insert(String(cString: group))
                }
                if sqlite3_column_int(stmt, 2) == 1 {
                    switch sqlite3_column_type(stmt, 0) {
                    case SQLITE_TEXT:
                        guard let uuid = sqlite3_column_text(stmt, 0) else {
                            sqlite3_finalize(stmt)
                            errors.append("keychain: synced \(table) row has an unreadable UUID")
                            return empty
                        }
                        syncedUUIDs.insert(.text(String(cString: uuid)))
                    case SQLITE_BLOB:
                        guard let bytes = sqlite3_column_blob(stmt, 0), sqlite3_column_bytes(stmt, 0) > 0 else {
                            sqlite3_finalize(stmt)
                            errors.append("keychain: synced \(table) row has an empty UUID")
                            return empty
                        }
                        syncedUUIDs.insert(.blob(Data(bytes: bytes, count: Int(sqlite3_column_bytes(stmt, 0)))))
                    default:
                        sqlite3_finalize(stmt)
                        errors.append("keychain: synced \(table) row has no usable UUID")
                        return empty
                    }
                }
            }
            sqlite3_finalize(stmt)
        }

        // Clear all local sync paths for the exact rows about to be deleted,
        // including rows found only by a service/account or default SDK pass.
        for uuid in syncedUUIDs {
            for (table, column) in [("ckmirror", "UUID"), ("currentitems", "currentItemUUID"),
                                    ("synckeys", "UUID"), ("incomingqueue", "UUID")] where tables.contains(table) {
                let sql = "DELETE FROM \"\(table)\" WHERE \"\(column)\" = ?"
                var stmt: OpaquePointer?
                guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK,
                      bindKeychainValues([uuid], to: stmt) else {
                    if stmt != nil { sqlite3_finalize(stmt) }
                    errors.append("keychain: \(table) queue cleanup failed: \(String(cString: sqlite3_errmsg(db)))")
                    return empty
                }
                let rc = sqlite3_step(stmt)
                sqlite3_finalize(stmt)
                guard rc == SQLITE_DONE else { errors.append("keychain: \(table) queue cleanup rc=\(rc)"); return empty }
            }
        }
        if tables.contains("outgoingqueue") {
            for group in matchedGroups {
                var stmt: OpaquePointer?
                guard sqlite3_prepare_v2(db, "DELETE FROM outgoingqueue WHERE \"accessgroup\" = ?", -1, &stmt, nil) == SQLITE_OK,
                      bindKeychainValues([.text(group)], to: stmt) else {
                    if stmt != nil { sqlite3_finalize(stmt) }
                    errors.append("keychain: outgoingqueue cleanup failed: \(String(cString: sqlite3_errmsg(db)))")
                    return empty
                }
                let rc = sqlite3_step(stmt)
                sqlite3_finalize(stmt)
                guard rc == SQLITE_DONE else { errors.append("keychain: outgoingqueue cleanup rc=\(rc)"); return empty }
            }
        }

        if publishSyncedDeletion {
            // Nuke callers currently pass false to avoid deleting profile
            // copies on other devices. Do not silently claim a cloud wipe.
            errors.append("keychain: cloud deletion requested but unsupported by this sweep")
            return empty
        }
        for table in itemTables {
            let (filter, values) = keychainSweepFilter(table: table, keywords: keywords, groups: groups)
            let sql = "DELETE FROM \"\(table)\" WHERE \(filter)"
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK,
                  bindKeychainValues(values, to: stmt) else {
                if stmt != nil { sqlite3_finalize(stmt) }
                errors.append("keychain: \(table) delete preparation failed: \(String(cString: sqlite3_errmsg(db)))")
                return empty
            }
            let rc = sqlite3_step(stmt)
            if rc == SQLITE_DONE { total += Int(sqlite3_changes(db)) }
            sqlite3_finalize(stmt)
            guard rc == SQLITE_DONE else { errors.append("keychain: \(table) delete rc=\(rc)"); return empty }
        }
        guard sqlite3_exec(db, "COMMIT", nil, nil, nil) == SQLITE_OK else {
            errors.append("keychain: COMMIT failed: \(String(cString: sqlite3_errmsg(db)))")
            return empty
        }
        committed = true
        if flushSecurityd,
           nukeFindPid("securityd") != nil,
           !nukeFlushDaemon("securityd") {
            errors.append("keychain: securityd cache could not be invalidated after deletion")
        }
        let checkpointRC = sqlite3_exec(db, "PRAGMA wal_checkpoint(FULL)", nil, nil, nil)
        if checkpointRC != SQLITE_OK { nlog("keychain: WAL checkpoint rc=\(checkpointRC); readback verification will decide") }
        nlog("keychain: deleted \(total) item(s), cleaned \(syncedUUIDs.count) synced UUID(s) and \(matchedGroups.count) outgoing access group(s)")
        return KeychainSweepResult(deleted: total, syncedUUIDs: syncedUUIDs,
                                   accessGroups: matchedGroups, completed: true)
    }

    // MARK: - Share container (zip + airdrop)

    // Minimal store-mode zip (no compression, no deps): PK zip with CRC32.
    private let zipCRC32Table: [UInt32] = (0...255).map { i -> UInt32 in
        var c = UInt32(i)
        for _ in 0..<8 { c = (c & 1) != 0 ? (0xEDB88320 ^ (c >> 1)) : (c >> 1) }
        return c
    }
    private func zipCRC32(_ data: Data) -> UInt32 {
        var c: UInt32 = 0xFFFFFFFF
        for b in data { c = zipCRC32Table[Int((c ^ UInt32(b)) & 0xFF)] ^ (c >> 8) }
        return c ^ 0xFFFFFFFF
    }

    private struct ZipEntry {
        let name: String
        let data: Data
        let crc: UInt32
        let offset: UInt32
    }

    private func writeZip(entries: [ZipEntry], to url: URL) throws {
        var out = Data()
        for e in entries {
            let nameData = e.name.data(using: .utf8)!
            var h = Data()
            h.append(contentsOf: [0x50, 0x4B, 0x03, 0x04])
            h.append(contentsOf: [0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
            h.append(contentsOf: withUnsafeBytes(of: e.crc.littleEndian) { Data($0) })
            h.append(contentsOf: withUnsafeBytes(of: UInt32(e.data.count).littleEndian) { Data($0) })
            h.append(contentsOf: withUnsafeBytes(of: UInt32(e.data.count).littleEndian) { Data($0) })
            h.append(contentsOf: withUnsafeBytes(of: UInt16(nameData.count).littleEndian) { Data($0) })
            h.append(contentsOf: [0x00, 0x00])
            h.append(nameData)
            h.append(e.data)
            out.append(h)
        }
        var cd = Data()
        for e in entries {
            let nameData = e.name.data(using: .utf8)!
            cd.append(contentsOf: [0x50, 0x4B, 0x01, 0x02])
            cd.append(contentsOf: [0x14, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
            cd.append(contentsOf: withUnsafeBytes(of: e.crc.littleEndian) { Data($0) })
            cd.append(contentsOf: withUnsafeBytes(of: UInt32(e.data.count).littleEndian) { Data($0) })
            cd.append(contentsOf: withUnsafeBytes(of: UInt32(e.data.count).littleEndian) { Data($0) })
            cd.append(contentsOf: withUnsafeBytes(of: UInt16(nameData.count).littleEndian) { Data($0) })
            // extra(2) comment(2) disk(2) internal(2) external(4) = 12 zero bytes
            cd.append(contentsOf: [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
            cd.append(contentsOf: withUnsafeBytes(of: e.offset.littleEndian) { Data($0) })
            cd.append(nameData)
        }
        let cdOffset = UInt32(out.count)
        out.append(cd)
        out.append(contentsOf: [0x50, 0x4B, 0x05, 0x06])
        out.append(contentsOf: [0x00, 0x00, 0x00, 0x00])
        out.append(contentsOf: withUnsafeBytes(of: UInt16(entries.count).littleEndian) { Data($0) })
        out.append(contentsOf: withUnsafeBytes(of: UInt16(entries.count).littleEndian) { Data($0) })
        out.append(contentsOf: withUnsafeBytes(of: UInt32(cd.count).littleEndian) { Data($0) })
        out.append(contentsOf: withUnsafeBytes(of: cdOffset.littleEndian) { Data($0) })
        out.append(contentsOf: [0x00, 0x00])
        try out.write(to: url, options: .atomic)
    }

    private func shareContainer(_ target: ProfileTargetDef) {
        DispatchQueue.global(qos: .userInitiated).async {
            nlog("share: packaging \(target.label) container…")
            let fm = FileManager.default
            let roots = [
                "/private/var/mobile/Containers/Data/Application",
                "/var/mobile/Containers/Data/Application",
                "/private/var/containers/Data/Application",
            ]
            var containerPath: String? = nil
            for root in roots {
                guard let uuids = try? fm.contentsOfDirectory(atPath: root) else { continue }
                for uuid in uuids {
                    let cp = "\(root)/\(uuid)"
                    if let bid = self.nukeReadBundleID(cp), target.keywords.contains(where: { bid.lowercased().contains($0) }) {
                        containerPath = cp
                        break
                    }
                }
                if containerPath != nil { break }
            }
            guard let path = containerPath else {
                nlog("share: FAIL — no container found for \(target.label)")
                return
            }
            nlog("share: container found at \(path)")

            var entries: [ZipEntry] = []
            var offset: UInt32 = 0
            var fileCount = 0
            func addFile(_ full: String, arcname: String) {
                guard let data = fm.contents(atPath: full) else { return }
                let e = ZipEntry(name: arcname, data: data, crc: self.zipCRC32(data), offset: offset)
                offset += UInt32(30 + (e.name.data(using: .utf8)!.count) + e.data.count)
                entries.append(e)
                fileCount += 1
            }
            func walk(_ dir: String, prefix: String) {
                guard let items = fm.enumerator(atPath: dir) else { return }
                while let rel = items.nextObject() as? String {
                    let full = "\(dir)/\(rel)"
                    var st = stat()
                    guard lstat(full, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else { continue }
                    if st.st_size > 32 * 1024 * 1024 { continue }
                    addFile(full, arcname: "\(prefix)/\(rel)")
                }
            }
            walk(path, prefix: "container")

            let docs = fm.urls(for: .documentDirectory, in: .userDomainMask)[0]
            let zipURL = docs.appendingPathComponent("\(target.label.lowercased())-container.zip")
            try? fm.removeItem(at: zipURL)
            do {
                try self.writeZip(entries: entries, to: zipURL)
                nlog("share: zip written — \(fileCount) files, \(entries.count) entries -> \(zipURL.lastPathComponent)")
                DispatchQueue.main.async {
                    let av = UIActivityViewController(activityItems: [zipURL], applicationActivities: nil)
                    if let scene = UIApplication.shared.connectedScenes.first as? UIWindowScene,
                       let root = scene.windows.first?.rootViewController {
                        if let pop = av.popoverPresentationController {
                            pop.sourceView = root.view
                            pop.sourceRect = CGRect(x: root.view.bounds.midX, y: root.view.bounds.midY, width: 0, height: 0)
                            pop.permittedArrowDirections = []
                        }
                        root.present(av, animated: true)
                    }
                }
            } catch {
                nlog("share: FAIL — zip write error: \(error)")
            }
        }
    }

    // MARK: - IDFA/IDFV everywhere (filesystem search)

    @State private var idSearchRunning = false
    @State private var idSearchExtra = ""

    // Candidate lsd stores across iOS versions — the search seeds from any of
    // these that exist, so IDFV/IDFA are found even when Apple moves the file.
    private let lsdCandidates = [
        "/private/var/db/lsd/com.apple.lsdidentifiers.plist",
        "/private/var/mobile/Library/com.apple.lsdidentifiers.plist",
        "/private/var/mobile/Library/Preferences/com.apple.lsdidentifiers.plist",
        "/private/var/containers/Shared/SystemGroup/com.apple.lsdidentifiers.plist",
    ]

    private func runIdentifierSearch() {
        idSearchRunning = true
        DispatchQueue.global(qos: .userInitiated).async {
            var values: [Data] = []
            var valueNames: [String] = []
            // seed from the lsd store (any candidate that exists)
            for p in lsdCandidates {
                var st = stat()
                guard stat(p, &st) == 0, let dict = NSDictionary(contentsOfFile: p) else { continue }
                nlog("idsearch: lsd store found at \(p)")
                for (_, sub) in dict {
                    if let d = sub as? NSDictionary {
                        if let v = (d["LSVendorIdentifier"] as? String)?.uppercased(), let vd = v.data(using: .utf8) {
                            values.append(vd); valueNames.append(v)
                        }
                    }
                }
                if let v = (dict["LSAdvertiserIdentifier"] as? String)?.uppercased(), let vd = v.data(using: .utf8) {
                    values.append(vd); valueNames.append(v)
                }
            }
            // seed fallback: Incognia's NSUserDefaults cache (com.incognia.idfv)
            // inside any app container's Preferences — a reliable IDFV source
            // on any device where an Incognia SDK app ever ran.
            let fm = FileManager.default
            for root in ["/private/var/mobile/Containers/Data/Application"] {
                guard let apps = try? fm.contentsOfDirectory(atPath: root) else { continue }
                for app in apps {
                    let prefsDir = "\(root)/\(app)/Library/Preferences"
                    guard let plists = try? fm.contentsOfDirectory(atPath: prefsDir) else { continue }
                    for pl in plists where pl.hasSuffix(".plist") {
                        guard let d = NSDictionary(contentsOfFile: "\(prefsDir)/\(pl)") else { continue }
                        for key in ["com.incognia.idfv", "idfv", "IDFV", "com.incognia.idfa", "idfa", "IDFA"] {
                            if let v = (d[key] as? String)?.uppercased(), v.count >= 8, let vd = v.data(using: .utf8) {
                                values.append(vd); valueNames.append(v)
                                nlog("idsearch: seeded \(key)=\(v) from \(pl)")
                            }
                        }
                    }
                }
            }
            for part in idSearchExtra.split(whereSeparator: { $0 == "," || $0 == " " || $0 == "\n" }) {
                let v = String(part).trimmingCharacters(in: .whitespaces).uppercased()
                if v.count >= 8, let vd = v.data(using: .utf8) { values.append(vd); valueNames.append(v) }
            }
            nlog("idsearch: hunting \(values.count) value(s)")

            // PHASE 1 — enumerate the FS, log candidate files by name/type.
            // No contents read here; cheap lstat-only walk so nothing can die
            // from loading a multi-GB db into memory.
            var candidates: [String] = []
            let interestingExts: Set<String> = ["plist", "db", "sqlite", "sqlite3", "txt", "json", "log", "strings", "conf", "dat", "data", "bin"]
            let interestingDirs = ["preferences", "application support", "cookies", "httpstorages", "keychains", "lsd", "installd", "mobilegestaltcache"]
            func walk(_ root: String) {
                guard let en = fm.enumerator(atPath: root) else { return }
                while let rel = en.nextObject() as? String {
                    let full = "\(root)/\(rel)"
                    var st = stat()
                    guard lstat(full, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else { continue }
                    if st.st_size == 0 || st.st_size > 2 * 1024 * 1024 { continue }
                    let lower = rel.lowercased()
                    let ext = (lower as NSString).pathExtension
                    if interestingExts.contains(ext) || interestingDirs.contains(where: { lower.contains($0) }) {
                        candidates.append(full)
                    }
                }
            }
            walk("/private/var/mobile")
            walk("/private/var/db")
            walk("/private/var/Keychains")
            nlog("idsearch: phase 1 — \(candidates.count) candidate file(s) found")
            for c in candidates { nlog("idsearch: candidate \(c)") }

            // PHASE 2 — byte-range search inside candidates only (no UTF8
            // decode, no whole-file strings; safe on binary content).
            var hits: [String] = []
            for (i, path) in candidates.enumerated() {
                guard let data = fm.contents(atPath: path) else { continue }
                for (j, vd) in values.enumerated() {
                    if data.range(of: vd) != nil {
                        hits.append("\(path)  <- \(valueNames[j].prefix(13))…")
                    }
                }
                if i % 500 == 0 && i > 0 { nlog("idsearch: phase 2 progress \(i)/\(candidates.count)") }
            }

            DispatchQueue.main.async {
                idSearchRunning = false
                kcSearchHits = hits.isEmpty
                    ? ["no occurrences under /private/var (phase 1: \(candidates.count) candidates)"]
                    : hits
                showKcSearchResult = true
                nlog("idsearch: done — \(hits.count) hit(s) across \(candidates.count) candidates")
            }
        }
    }

    // MARK: - IDFV rotation (lsd)

    // Rotates the IDFV (LSVendorIdentifier per vendor dict) in lsd's identifier
    // store, then SIGKILLs lsd so it re-reads from disk. IDFA is deliberately
    // left alone — ATT denied means apps only ever see zeros, so the real
    // value is dead weight either way. Same proven overwrite pattern as the MG
    // spoof. Every step logs; readback verification is mandatory.
    private let lsdLegacyStoreCandidates = [
        "/private/var/db/lsd/com.apple.lsdidentifiers.plist",
        "/private/var/mobile/Library/com.apple.lsdidentifiers.plist",
        "/private/var/mobile/Library/Preferences/com.apple.lsdidentifiers.plist",
        "/private/var/containers/Shared/SystemGroup/com.apple.lsdidentifiers.plist",
    ]
    private let lsdSystemGroupIdentifier = "systemgroup.com.apple.lsdidentifiers"

    // iOS 15+: the identifiers store lives inside the systemgroup lsdidentifiers
    // container. Resolve its UUID cheaply from authoritative MCM registration
    // metadata and touch only matching containers. If any registration metadata
    // is unreadable or resolution is ambiguous, retain the exhaustive scan.
    // Every resolved SystemGroup store plus every legacy store is still returned
    // so the caller preserves its all-store write/verification semantics.
    private func identifierStorePaths() -> [String]? {
        var out = Set<String>()
        let root = "/private/var/containers/Shared/SystemGroup"

        func pathIsDefinitelyAbsent(_ path: String) -> Bool {
            var status = stat()
            if lstat(path, &status) == 0 { return false }
            return errno == ENOENT || errno == ENOTDIR
        }

        _ = vfs_make_accessible(root, false)
        let dirs: [String]
        if let listed = try? FileManager.default.contentsOfDirectory(atPath: root) {
            dirs = listed.sorted()
        } else if let listed = mgr.vfslistdir(path: root) {
            dirs = listed.filter { $0.isDir }.map { $0.name }.sorted()
        } else if pathIsDefinitelyAbsent(root) {
            dirs = []
        } else {
            nlog("idfv: SystemGroup root exists but cannot be enumerated")
            return nil
        }

        var storeLookupFailed = false

        func appendReadableStore(_ path: String, logPrefix: String) -> Bool {
            if out.contains(path) { return true }
            if NSDictionary(contentsOfFile: path) != nil {
                out.insert(path)
                nlog("idfv:   HIT  \(logPrefix)\(path)")
                return true
            }
            // Avoid an exploit-backed path walk when POSIX can already prove
            // that an optional store does not exist. EACCES still uses VFS.
            if pathIsDefinitelyAbsent(path) { return false }
            _ = vfs_make_accessible((path as NSString).deletingLastPathComponent, false)
            _ = vfs_make_accessible(path, false)
            guard NSDictionary(contentsOfFile: path) != nil else {
                if !pathIsDefinitelyAbsent(path) {
                    storeLookupFailed = true
                    nlog("idfv: existing candidate store is unreadable or malformed: \(path)")
                }
                return false
            }
            out.insert(path)
            nlog("idfv:   HIT  \(logPrefix)\(path)")
            return true
        }

        var metadataComplete = true
        var matchingContainers = 0
        var readableMatches = 0
        for directory in dirs {
            let container = "\(root)/\(directory)"
            // Some system groups expose their identifier as the directory name;
            // UUID-backed groups carry the same value in MCM metadata.
            let identifier: String?
            if directory.lowercased().hasPrefix("systemgroup.") {
                identifier = directory
            } else {
                identifier = nukeReadBundleID(container)
            }
            guard let identifier else {
                metadataComplete = false
                continue
            }
            guard identifier.caseInsensitiveCompare(lsdSystemGroupIdentifier) == .orderedSame else {
                continue
            }
            matchingContainers += 1
            let path = "\(container)/Library/Caches/com.apple.lsdidentifiers.plist"
            if appendReadableStore(path, logPrefix: "metadata-resolved ") {
                readableMatches += 1
            }
        }

        let needsExhaustiveFallback = !metadataComplete
            || matchingContainers == 0
            || readableMatches != matchingContainers
        if needsExhaustiveFallback {
            let reason = !metadataComplete
                ? "incomplete MCM metadata"
                : (matchingContainers == 0 ? "no metadata match" : "metadata-resolved store unreadable")
            nlog("idfv: direct SystemGroup resolution unavailable (\(reason)); exhaustive fallback across \(dirs.count) group dir(s)")
            for directory in dirs {
                let path = "\(root)/\(directory)/Library/Caches/com.apple.lsdidentifiers.plist"
                let hit = appendReadableStore(path, logPrefix: "fallback ")
                nlog("idfv:   \(hit ? "HIT " : "—   ") \(path)")
            }
        } else {
            nlog("idfv: direct SystemGroup resolution -> \(readableMatches) readable registered store(s); exhaustive fallback not needed")
        }

        for legacy in lsdLegacyStoreCandidates where !out.contains(legacy) {
            _ = appendReadableStore(legacy, logPrefix: "legacy ")
        }
        guard !storeLookupFailed else {
            nlog("idfv: store discovery failed because an existing candidate was unreadable")
            return nil
        }
        let result = out.sorted()
        nlog("idfv: store discovery -> \(result.count) readable store(s)")
        return result
    }

    private func mutableIdentifierStore(at path: String) -> NSMutableDictionary? {
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: path)),
              let dictionary = try? PropertyListSerialization.propertyList(
                from: data,
                options: .mutableContainersAndLeaves,
                format: nil
              ) as? NSMutableDictionary else { return nil }
        return dictionary
    }

    // Vendor keys are seller names ("REDDIT, INC."), but every vendor dict also
    // carries LSApplications — the bundle ids, which are the ground truth the
    // keyword sets were built from (toyopagroup/picabo, burbn, cardify…).
    // Match against both.
    private func identifierVendorMatches(key: String, sub: NSDictionary, keywords: [String]) -> Bool {
        let k = key.lowercased()
        if keywords.contains(where: { k.contains($0) }) { return true }
        if let apps = sub["LSApplications"] as? [String] {
            for app in apps {
                let a = app.lowercased()
                if keywords.contains(where: { a.contains($0) }) { return true }
            }
        }
        return false
    }

    // Restore tracked inode metadata before any launchd-backed cache eviction.
    // Three checked passes cover a concurrent file replacement without ever
    // writing through a stale cached fsnode. Failure leaves KRW armed so common
    // teardown can retry rather than risking a kernel-state teardown.
    private func nukeRestoreVFSBeforeDaemonReload(
        context: String,
        tracePhase: String,
        errors: inout [String]
    ) -> Bool {
        guard vfs_isready() else {
            nukeTrace("SKIP \(tracePhase) vfs_not_ready")
            errors.append("vfs: privileged filesystem state was unavailable \(context); protected daemon reload was skipped")
            return false
        }
        nukeTrace("BEGIN \(tracePhase)", pauseAfterMicros: 250_000)
        var restored = vfs_restore_permissions_checked()
        for _ in 0..<2 {
            if restored { break }
            usleep(50_000)
            restored = vfs_restore_permissions_checked()
        }
        nukeTrace("END \(tracePhase) ok=\(restored)")
        if !restored {
            errors.append("vfs: metadata restoration did not verify \(context); protected daemon reload was skipped")
            nlog("vfs restore: FAILED \(context); keeping primitive and skipping launchd cache eviction")
        } else {
            nlog("vfs restore: PASS \(context)")
        }
        return restored
    }

    private func nukeRotateIDFV(
        keywords: [String],
        newUUID1: String,
        newUUID2: String,
        gestaltWriteSucceeded: Bool,
        additionalDaemons: [String] = [],
        errors: inout [String]
    ) -> (idfvOK: Bool, gestaltRuntimeReady: Bool) {
        guard mgr.beginIDFVTransaction() else {
            errors.append("idfv: another identity transaction or respring is already committed")
            return (false, false)
        }
        defer { mgr.endIDFVTransaction() }
        let result = nukeRotateIDFVTransaction(
            keywords: keywords,
            newUUID1: newUUID1,
            newUUID2: newUUID2,
            gestaltWriteSucceeded: gestaltWriteSucceeded,
            additionalDaemons: additionalDaemons,
            errors: &errors
        )
        if result.daemonPhaseHandled {
            return (result.idfvOK, result.gestaltRuntimeReady)
        }

        // Other Nuke phases have already committed by the time IDFV rotation
        // runs. A missing or unwritable LaunchServices store must not skip the
        // cache-owner barrier for those earlier mutations.
        let gestaltBeforeReload = gestaltWriteSucceeded
            && nukeVerifyGestalt(newUUID1: newUUID1, newUUID2: newUUID2)
        guard nukeRestoreVFSBeforeDaemonReload(
            context: "after an early IDFV write exit",
            tracePhase: "101_VFS_RESTORE_IDFV_FALLBACK",
            errors: &errors
        ) else {
            return (false, false)
        }
        nlog("identity write exited before daemon reload; running the shared protected-daemon batch")
        let reload = mgr.reloadIdentityDaemonsForCache(
            includeMobileGestalt: gestaltBeforeReload,
            additionalDaemons: additionalDaemons
        )
        if !reload.launchServices {
            errors.append(reload.requiresReboot
                ? "idfv fallback: lsd survived every signal path"
                : "idfv fallback: lsd cache reload did not complete")
        }
        let failedAdditional = reload.additionalDaemons
            .filter { !$0.value }
            .map { $0.key }
            .sorted()
        if !failedAdditional.isEmpty {
            errors.append("protected daemon invalidation failed: \(failedAdditional.joined(separator: ", "))")
        }
        if reload.requiresReboot {
            errors.append("identity daemon reload cleanup was unsafe; reboot required before respring")
        }
        let gestaltAfterReload = gestaltWriteSucceeded
            && nukeVerifyGestalt(newUUID1: newUUID1, newUUID2: newUUID2)
        let gestaltRuntimeReady = gestaltBeforeReload
            && reload.mobileGestalt
            && !reload.requiresReboot
            && gestaltAfterReload
        return (false, gestaltRuntimeReady)
    }

    private func nukeRotateIDFVTransaction(
        keywords: [String],
        newUUID1: String,
        newUUID2: String,
        gestaltWriteSucceeded: Bool,
        additionalDaemons: [String],
        errors: inout [String]
    ) -> (idfvOK: Bool, gestaltRuntimeReady: Bool, daemonPhaseHandled: Bool) {
        guard let stores = identifierStorePaths() else {
            nlog("idfv: identifier store discovery failed")
            errors.append("idfv: identifier store discovery failed")
            return (false, false, false)
        }
        guard !stores.isEmpty else {
            nlog("idfv: no identifier store found (Shared/SystemGroup + legacy)")
            errors.append("idfv: identifier store not found")
            return (false, false, false)
        }

        // phase 1: mint fresh values ONCE per matching vendor key, unioned across
        // every discovered store — then every store gets the SAME values, so no
        // stale copy survives anywhere to resurrect the old IDFV.
        var rotated: [String: String] = [:]
        var vendorKeysByStore: [String: Set<String>] = [:]
        var expectedKeysByStore: [String: Set<String>] = [:]
        for path in stores {
            guard let dict = NSDictionary(contentsOfFile: path) else {
                nlog("idfv: scan FAIL — store became unreadable at \(path)")
                errors.append("idfv: identifier store became unreadable")
                return (false, false, false)
            }
            let vendors = (dict["LSVendors"] as? NSDictionary) ?? dict
            var vendorKeys = Set<String>()
            nlog("idfv: scanning \(vendors.count) vendor entrie(s) in \(path)")
            for (key, val) in vendors {
                guard let sub = val as? NSDictionary, sub["LSVendorIdentifier"] != nil else { continue }
                let k = String(describing: key)
                vendorKeys.insert(k)
                let apps = (sub["LSApplications"] as? [String]) ?? []
                let matched = identifierVendorMatches(key: k, sub: sub, keywords: keywords)
                nlog("idfv:   vendor[\(k)] apps=\(apps) -> \(matched ? "MATCH" : "skip")")
                guard matched else { continue }
                if rotated[k] == nil {
                    rotated[k] = UUID().uuidString
                    nlog("idfv:   ROTATE vendor[\(k)] \(sub["LSVendorIdentifier"] as? String ?? "?") -> \(rotated[k]!)")
                }
            }
            vendorKeysByStore[path] = vendorKeys
        }
        nlog("idfv: \(rotated.count) vendor id(s) to rotate across \(stores.count) store(s)")
        if rotated.isEmpty {
            nlog("idfv: WARNING — no vendor key matched; IDFV unchanged")
            errors.append("idfv: no vendor key matched target keywords")
            return (false, false, false)
        }
        let rotatedKeys = Set(rotated.keys)
        for path in stores {
            expectedKeysByStore[path] = (vendorKeysByStore[path] ?? []).intersection(rotatedKeys)
        }

        // IDFA intentionally untouched — ATT denied means apps only see zeros.

        // phase 2: write every store
        var allOK = true
        var wroteAny = false
        for path in stores {
            _ = vfs_make_accessible((path as NSString).deletingLastPathComponent, false)
            _ = vfs_make_accessible(path, true)
            guard let dict = mutableIdentifierStore(at: path) else {
                nlog("idfv: store unreadable at \(path) — skipping it")
                errors.append("idfv: store unreadable at \(path)")
                allOK = false
                continue
            }
            let vendors = (dict["LSVendors"] as? NSMutableDictionary) ?? dict
            var touched = 0
            for (key, val) in vendors {
                guard let sub = val as? NSMutableDictionary, sub["LSVendorIdentifier"] != nil,
                      let want = rotated[String(describing: key)] else { continue }
                sub["LSVendorIdentifier"] = want
                touched += 1
            }
            let expectedCount = expectedKeysByStore[path]?.count ?? 0
            if touched != expectedCount {
                nlog("idfv: FAIL — mutable store exposed \(touched)/\(expectedCount) expected vendor entries at \(path)")
                errors.append("idfv: not all vendor entries were mutable")
                allOK = false
            }
            do {
                let data = try PropertyListSerialization.data(fromPropertyList: dict, format: .binary, options: 0)
                let result = mgr.gecko_overwritefile(target: path, data: data)
                if !result.ok {
                    nlog("idfv: FAIL — overwrite failed on \(path): \(result.message)")
                    errors.append("idfv: overwrite failed (\(result.message))")
                    allOK = false
                    continue
                }
                nlog("idfv: \(path) overwritten (\(data.count) bytes, \(touched) vendor id(s))")
                if touched > 0 { wroteAny = true }
            } catch {
                nlog("idfv: FAIL — serialization error: \(error)")
                allOK = false
                continue
            }
        }

        guard wroteAny else {
            errors.append("idfv: no matching vendor entry was written")
            return (false, false, false)
        }

        // Confirm the MobileGestalt payload still exists immediately before the
        // shared daemon reload. Only include its cache owner when its write is
        // proven; a failed secondary write must not endanger the primary IDFV
        // reload.
        let gestaltBeforeReload = gestaltWriteSucceeded
            && nukeVerifyGestalt(newUUID1: newUUID1, newUUID2: newUUID2)
        nlog("verify gestalt before daemon reload: \(gestaltBeforeReload ? "PASS" : "FAIL/SKIPPED")")

        // IDFV store writes above can create fresh VFS restoration records.
        // Clear and verify those records immediately before the sole launchd
        // session. Mark the daemon phase handled on failure so the outer
        // fallback cannot accidentally open another session.
        guard nukeRestoreVFSBeforeDaemonReload(
            context: "after IDFV store writes",
            tracePhase: "101_VFS_RESTORE_AFTER_IDFV_WRITE",
            errors: &errors
        ) else {
            return (false, false, true)
        }

        // Every protected daemon rejects a direct signal from gecko on this
        // device, so none are sent: the manager signals every cache owner
        // through one checked launchd RemoteCall and proves each exact old
        // proc exited before returning.
        let reload = mgr.reloadIdentityDaemonsForCache(
            includeMobileGestalt: gestaltBeforeReload,
            additionalDaemons: additionalDaemons
        )
        nlog("identity daemon reload: lsd=\(reload.launchServices ? "verified" : "FAILED") "
            + "gestalt=\(gestaltBeforeReload ? (reload.mobileGestalt ? "verified" : "FAILED") : "not-requested") "
            + "rebootRequired=\(reload.requiresReboot)")
        if !reload.launchServices {
            // Without a latched quarantine this is a retryable failure (most
            // commonly the first-exception timeout), not a poisoned boot.
            errors.append(reload.requiresReboot
                ? "idfv: lsd survived every signal path"
                : "idfv: lsd cache reload did not complete; the nuke can be retried without a reboot")
            allOK = false
        }
        if reload.requiresReboot {
            errors.append("identity daemon reload cleanup was unsafe; reboot required before respring")
            allOK = false
        }
        let failedAdditional = reload.additionalDaemons
            .filter { !$0.value }
            .map { $0.key }
            .sorted()
        if !failedAdditional.isEmpty {
            errors.append("protected daemon invalidation failed: \(failedAdditional.joined(separator: ", "))")
            allOK = false
        }
        usleep(150_000)

        // Read back every (store, vendor key) pair that existed before the
        // rewrite. A matching copy in one store must not mask a revert in another.
        for path in stores {
            guard let check = NSMutableDictionary(contentsOfFile: path) else {
                nlog("idfv: verify FAIL — post-write plist unreadable at \(path)")
                errors.append("idfv: post-write plist unreadable")
                allOK = false
                continue
            }
            let checkVendors = (check["LSVendors"] as? NSDictionary) ?? check
            for key in expectedKeysByStore[path] ?? [] {
                guard let want = rotated[key],
                      let sub = checkVendors[key] as? NSDictionary,
                      sub["LSVendorIdentifier"] != nil else {
                    nlog("idfv: verify FAIL — \(path) is missing vendor[\(key)]")
                    errors.append("idfv: post-write vendor entry missing")
                    allOK = false
                    continue
                }
                let got = sub["LSVendorIdentifier"] as? String
                nlog("idfv:   verify \(path) vendor[\(key)] = \(got ?? "nil") (want \(want)) \(got == want ? "OK" : "MISMATCH")")
                if got != want {
                    errors.append("idfv: readback mismatch on \(key)")
                    allOK = false
                }
            }
        }
        nlog("verify idfv write: \(allOK ? "PASS (all stores match)" : "FAIL (see above)")")

        // delayed re-read: reboot applied the change but respring didn't, so
        // watch whether warm-restarted lsd RE-derives the plist from its own
        // database and silently reverts our write after the kill.
        usleep(1_500_000)
        for path in stores {
            guard let later = NSDictionary(contentsOfFile: path) else {
                nlog("idfv: post-kill verify FAIL — store unreadable at \(path)")
                errors.append("idfv: post-kill store unreadable")
                allOK = false
                continue
            }
            let lv = (later["LSVendors"] as? NSDictionary) ?? later
            for key in expectedKeysByStore[path] ?? [] {
                guard let want = rotated[key],
                      let sub = lv[key] as? NSDictionary,
                      sub["LSVendorIdentifier"] != nil else {
                    nlog("idfv: post-kill verify FAIL — \(path) is missing vendor[\(key)]")
                    errors.append("idfv: vendor entry missing after lsd restart")
                    allOK = false
                    continue
                }
                let got = sub["LSVendorIdentifier"] as? String ?? "nil"
                if got != want {
                    nlog("idfv: POST-KILL REVERT at \(path) — vendor[\(key)] back to \(got) (lsd regenerated)")
                    errors.append("idfv: store reverted after lsd restart")
                    allOK = false
                } else {
                    nlog("idfv:   post-kill hold \(path) vendor[\(key)] = \(got) HELD")
                }
            }
        }
        nlog("verify idfv: \(allOK ? "PASS (write held after lsd restart)" : "FAIL (see above)")")

        // Share the same settling interval with MobileGestalt verification. A
        // matching pre-reload plist is insufficient: the fresh helper can
        // regenerate the cache after it starts.
        let gestaltAfterSettle = gestaltWriteSucceeded
            && nukeVerifyGestalt(newUUID1: newUUID1, newUUID2: newUUID2)
        nlog("verify gestalt after daemon reload: \(gestaltAfterSettle ? "PASS (write held)" : "FAIL/SKIPPED")")
        let gestaltRuntimeReady = gestaltBeforeReload
            && reload.mobileGestalt
            && !reload.requiresReboot
            && gestaltAfterSettle
        return (allOK, gestaltRuntimeReady, true)
    }

    // MARK: - MobileGestalt spoof verification

    // Re-open the live WAL-backed database and use the identical match rules
    // as deletion, then check every local sync path collected by the sweep.
    // App Attest identities live in the system access group
    // com.apple.appattest.identities with the per-app binding SEP-encrypted,
    // so they cannot be selected per app. This sweep removes EVERY row in
    // that group across keys + genp (all apps on the device). Every deleted
    // row is logged with table, rowid, UUID, and timestamps for audit.
    private func nukeAppAttestSweep(errors: inout [String]) -> Int {
        let keychainDir = "/private/var/Keychains"
        var dbPath: String?
        for name in ["keychain-2.db", "keychain_2.db"] {
            let candidate = "\(keychainDir)/\(name)"
            var st = stat()
            if stat(candidate, &st) == 0 && (st.st_mode & S_IFMT) == S_IFREG {
                dbPath = candidate
                break
            }
        }
        guard let path = dbPath else {
            errors.append("app-attest: keychain DB not found")
            return 0
        }
        vfs_make_accessible(path, true)
        var db: OpaquePointer?
        guard sqlite3_open_v2(path, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX, nil) == SQLITE_OK, db != nil else {
            errors.append("app-attest: keychain open failed")
            if db != nil { sqlite3_close(db) }
            return 0
        }
        defer { sqlite3_close(db) }
        sqlite3_busy_timeout(db, 8000)
        guard sqlite3_exec(db, "BEGIN IMMEDIATE", nil, nil, nil) == SQLITE_OK else {
            errors.append("app-attest: BEGIN IMMEDIATE failed: \(String(cString: sqlite3_errmsg(db)))")
            return 0
        }
        var committed = false
        defer { if !committed { sqlite3_exec(db, "ROLLBACK", nil, nil, nil) } }

        var deleted = 0
        for table in ["keys", "genp"] {
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(
                db,
                "SELECT rowid, cdat, mdat, UUID FROM \"\(table)\" WHERE agrp = 'com.apple.appattest.identities'",
                -1, &stmt, nil
            ) == SQLITE_OK, stmt != nil else {
                errors.append("app-attest: row read failed on \(table)")
                return 0
            }
            struct AttestRow {
                let rowid: Int64
                let cdat: Double
                let mdat: Double
                let uuid: String
            }
            var matches: [AttestRow] = []
            while sqlite3_step(stmt) == SQLITE_ROW {
                let rowid = sqlite3_column_int64(stmt, 0)
                var times: [Double] = []
                for col in Int32(1)...2 where sqlite3_column_type(stmt, col) == SQLITE_FLOAT {
                    times.append(sqlite3_column_double(stmt, col))
                }
                let uuid = sqlite3_column_text(stmt, 3).map { String(cString: $0) } ?? "?"
                matches.append(AttestRow(rowid: rowid, cdat: times.first ?? 0, mdat: times.last ?? 0, uuid: uuid))
            }
            sqlite3_finalize(stmt)
            guard !matches.isEmpty else { continue }
            var del: OpaquePointer?
            guard sqlite3_prepare_v2(db, "DELETE FROM \"\(table)\" WHERE rowid = ?", -1, &del, nil) == SQLITE_OK, del != nil else {
                errors.append("app-attest: delete prepare failed on \(table)")
                return 0
            }
            for m in matches {
                nlog("app-attest: \(table)#\(m.rowid) UUID=\(m.uuid) cdat=\(String(format: "%.3f", m.cdat)) mdat=\(String(format: "%.3f", m.mdat)) -> DELETE")
                sqlite3_reset(del)
                sqlite3_bind_int64(del, 1, m.rowid)
                if sqlite3_step(del) == SQLITE_DONE { deleted += 1 }
            }
            sqlite3_finalize(del)
        }

        guard sqlite3_exec(db, "COMMIT", nil, nil, nil) == SQLITE_OK else {
            errors.append("app-attest: COMMIT failed: \(String(cString: sqlite3_errmsg(db)))")
            return 0
        }
        committed = true
        return deleted
    }

    // Both nuke variants rotate the app's data-container UUID after the wipe:
    // rename to a fresh UUID, then re-stamp the registration plist so the
    // bundle-id binding survives under the new directory name (identical to
    // the manually-proven Reddit migration: MCMMetadataUUID = directory UUID,
    // MCMMetadataIdentifier unchanged, creator installd).
    private func nukeRotateContainerUUIDs(
        keywords: [String],
        appIdentifiers: Set<String>,
        errors: inout [String]
    ) -> [(old: String, new: String)] {
        let fm = FileManager.default
        let roots = [
            "/private/var/mobile/Containers/Data/Application",
            "/private/var/mobile/Containers/Data/PluginKitPlugin",
        ]
        let exactLower = Set(appIdentifiers.map { $0.lowercased() })
        let plistName = "/.com.apple.mobile_container_manager.metadata.plist"
        let workT0 = CFAbsoluteTimeGetCurrent()

        // Work list straight from the per-nuke scan cache — no plist
        // re-resolution pass over the container families.
        var work: [(root: String, uuid: String, path: String, identifier: String)] = []
        for root in roots {
            guard let cached = Self.nukeContainerScanCache[root] else { continue }
            for entry in cached.entries {
                guard let identifier = entry.identifier else { continue }
                let lower = identifier.lowercased()
                guard exactLower.contains(lower) || keywords.contains(where: { lower.contains($0) }) else { continue }
                let uuid = (entry.path as NSString).lastPathComponent
                work.append((root, uuid, entry.path, identifier))
            }
        }
        guard !work.isEmpty else { return [] }

        // Stage 1 — serial native renames. No pre-rename vfs_make_accessible:
        // a permission record tracked on the OLD path can never be
        // re-resolved after the rename, which wedges the restore pass and
        // skips the identity batch.
        var staged: [(old: String, new: String, destination: String, identifier: String)] = []
        for item in work {
            let newUUID = UUID().uuidString.uppercased()
            let destination = "\(item.root)/\(newUUID)"
            do {
                try fm.moveItem(atPath: item.path, toPath: destination)
            } catch {
                errors.append("uuid-rotate: rename failed for \(item.uuid): \(error.localizedDescription)")
                continue
            }
            staged.append((item.uuid, newUUID, destination, item.identifier))
        }
        guard !staged.isEmpty else { return [] }
        let stage1MS = Int((CFAbsoluteTimeGetCurrent() - workT0) * 1000)

        // Stage 2 — parallel NATIVE warm: one userspace lstat per renamed
        // plist performs the full path lookup and populates the kernel name
        // cache, so the VFS resolver inside the re-stamps (and later the
        // permission-restore pass) resolves the new components instantly.
        var warmed = [Bool](repeating: false, count: staged.count)
        let stage2T0 = CFAbsoluteTimeGetCurrent()
        warmed.withUnsafeMutableBufferPointer { buffer in
            DispatchQueue.concurrentPerform(iterations: staged.count) { i in
                var st = stat()
                buffer[i] = lstat(staged[i].destination + plistName, &st) == 0
            }
        }
        let stage2MS = Int((CFAbsoluteTimeGetCurrent() - stage2T0) * 1000)

        // Stage 3 — re-stamp pool: plist read/parse/write is the bulk of the
        // per-container cost and is independent; the kernel-touching calls
        // are short now that the names resolve.
        var reStamped = [Bool](repeating: false, count: staged.count)
        let stage3T0 = CFAbsoluteTimeGetCurrent()
        reStamped.withUnsafeMutableBufferPointer { buffer in
            DispatchQueue.concurrentPerform(iterations: staged.count) { i in
                guard warmed[i] else {
                    buffer[i] = false
                    return
                }
                var ok = ProfileEngine.shared.rotateRegistrationMetadata(
                    identifier: staged[i].identifier,
                    containerPath: staged[i].destination
                )
                if !ok {
                    usleep(300_000)
                    ok = ProfileEngine.shared.rotateRegistrationMetadata(
                        identifier: staged[i].identifier,
                        containerPath: staged[i].destination
                    )
                }
                buffer[i] = ok
            }
        }
        let stage3MS = Int((CFAbsoluteTimeGetCurrent() - stage3T0) * 1000)

        var rotated: [(old: String, new: String)] = []
        for (i, item) in staged.enumerated() {
            if !warmed[i] {
                // No registration plist (common for plugin/group containers):
                // the rename itself is complete and resolution is by
                // identifier, so this is a benign skip, not an error.
                nlog("uuid-rotate: \(item.new) has no registration plist — nothing to re-stamp (identifier=\(item.identifier))")
                rotated.append((old: item.old, new: item.new))
            } else if reStamped[i] {
                nlog("uuid-rotate: \(item.old) -> \(item.new)")
                rotated.append((old: item.old, new: item.new))
            } else {
                errors.append("uuid-rotate: registration re-stamp failed for \(item.new); identifier=\(item.identifier)")
            }
        }
        // The persisted UUID map must follow the renames: the identifier
        // moves with the directory, so re-point every successfully staged
        // container (including re-stamp refusals — the rename already
        // happened) and drop the old UUID.
        if !staged.isEmpty {
            for rootDir in roots {
                if let cached = Self.nukeContainerScanCache[rootDir] {
                    var entries = cached.entries
                    var touched = false
                    for item in staged where item.destination.hasPrefix(rootDir + "/") {
                        entries.removeAll { $0.path == "\(rootDir)/\(item.old)" }
                        entries.append((item.destination, item.identifier))
                        touched = true
                    }
                    if touched {
                        Self.nukeContainerScanCache[rootDir] = (entries: entries, scanOK: cached.scanOK)
                    }
                }
            }
            nukePersistContainerCache()
        }
        nukeTrace("ROTATE_TIMING stage1_renames_ms=\(stage1MS) stage2_warm_ms=\(stage2MS) stage3_restamp_ms=\(stage3MS) staged=\(staged.count) rotated=\(rotated.count)")
        if !rotated.isEmpty {
            // Best-effort rebind hint: direct kill of the root daemon is
            // EPERM by design; the identity phases own the launchd session.
            _ = nukeFlushDaemon("containermanagerd")
        }
        return rotated
    }

    private func nukeKeychainResidual(
        _ keywords: [String], groups: [String] = [], sweep: KeychainSweepResult
    ) -> Int {
        guard sweep.completed else { nlog("verify keychain: sweep did not commit"); return -1 }
        let keychainDir = "/private/var/Keychains"
        var path: String?
        for name in ["keychain-2.db", "keychain_2.db"] {
            let candidate = "\(keychainDir)/\(name)"
            var st = stat()
            if stat(candidate, &st) == 0 && (st.st_mode & S_IFMT) == S_IFREG { path = candidate; break }
        }
        guard let dbPath = path else { return -1 }
        var db: OpaquePointer?
        guard sqlite3_open_v2(dbPath, &db, SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX, nil) == SQLITE_OK,
              db != nil else {
            if db != nil { sqlite3_close(db) }
            return -1
        }
        defer { sqlite3_close(db) }
        sqlite3_busy_timeout(db, 8000)
        let itemTables = ["genp", "inet", "cert", "keys"]
        guard let tables = keychainTables(in: db), Set(itemTables).isSubset(of: tables) else { return -1 }
        var residual = 0

        func count(_ sql: String, _ values: [KeychainBinding]) -> Int? {
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK,
                  bindKeychainValues(values, to: stmt) else {
                if stmt != nil { sqlite3_finalize(stmt) }
                return nil
            }
            defer { sqlite3_finalize(stmt) }
            guard sqlite3_step(stmt) == SQLITE_ROW else { return nil }
            return Int(sqlite3_column_int64(stmt, 0))
        }

        for table in itemTables {
            let (filter, values) = keychainSweepFilter(table: table, keywords: keywords, groups: groups)
            guard let rows = count("SELECT COUNT(*) FROM \"\(table)\" WHERE \(filter)", values) else { return -1 }
            residual += rows
        }
        for uuid in sweep.syncedUUIDs {
            for (table, column) in [("ckmirror", "UUID"), ("currentitems", "currentItemUUID"),
                                    ("synckeys", "UUID"), ("incomingqueue", "UUID")] where tables.contains(table) {
                guard let rows = count("SELECT COUNT(*) FROM \"\(table)\" WHERE \"\(column)\" = ?", [uuid]) else { return -1 }
                residual += rows
            }
        }
        if tables.contains("outgoingqueue") {
            for group in sweep.accessGroups {
                guard let rows = count("SELECT COUNT(*) FROM outgoingqueue WHERE \"accessgroup\" = ?", [.text(group)]) else { return -1 }
                residual += rows
            }
        }
        if residual > 0 { nlog("verify keychain: \(residual) item or sync-queue row(s) remain") }
        return residual
    }

    // Pure readback: daemon invalidation is owned by the single batched identity
    // reload so verification can never trigger a second launchd injection.
    private func nukeVerifyGestalt(newUUID1: String, newUUID2: String) -> Bool {
        guard let mg = try? NSMutableDictionary(contentsOf: URL(fileURLWithPath: mgPath), error: ()),
              let cacheExtra = mg["CacheExtra"] as? NSMutableDictionary else { return false }
        let v1 = cacheExtra["4qfpxrvLtWillIHpIsVgMA"] as? String
        let v2 = cacheExtra["qwXfFvH5jPXPxrny0XuGtQ"] as? String
        let ok = (v1 == newUUID1) && (v2 == newUUID2)
        if !ok {
            nlog("verify gestalt: readback v1=\(v1 ?? "?") v2=\(v2 ?? "?")")
        }
        return ok
    }

    // MARK: - Keychain Search (read-only)

    private func runKeychainSearch() {
        kcSearchRunning = true
        DispatchQueue.global(qos: .userInitiated).async {
            var errors: [String] = []
            let hits = searchKeychainFor("ZoomAuthenticationKeychainItem", errors: &errors)
            globallogger.log("[kcsearch] hits=\(hits.count) errors=\(errors.count)")
            for h in hits { globallogger.log("[kcsearch] \(h)") }
            for e in errors { globallogger.log("[kcsearch] ERR: \(e)") }
            DispatchQueue.main.async {
                kcSearchHits = hits + errors.map { "ERR: \($0)" }
                kcSearchRunning = false
                showKcSearchResult = true
            }
        }
    }

    // Search EVERY field of EVERY row (text AND blob columns) in all four
    // keychain tables for a needle. Read-only. Reports table, rowid, the
    // column that matched, identity fields, and the data blob's size/prefix.
    private func searchKeychainFor(_ needle: String, errors: inout [String]) -> [String] {
        var hits: [String] = []
        let keychainDir = "/private/var/Keychains"
        var path: String? = nil
        for name in ["keychain-2.db", "keychain_2.db"] {
            let p = "\(keychainDir)/\(name)"
            var st = stat()
            if stat(p, &st) == 0 && (st.st_mode & S_IFMT) == S_IFREG { path = p; break }
        }
        guard let dbPath = path else { errors.append("keychain DB not found"); return hits }

        vfs_make_accessible(dbPath, true)
        if let pid = nukeFindPid("securityd") {
            kill(pid, SIGKILL)
            usleep(200_000)
        }

        var db: OpaquePointer?
        let rc = sqlite3_open_v2(dbPath, &db, SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX, nil)
        guard rc == SQLITE_OK, db != nil else {
            errors.append("keychain open failed rc=\(rc)")
            if db != nil { sqlite3_close(db) }
            return hits
        }
        sqlite3_busy_timeout(db, 8000)
        defer { sqlite3_close(db) }

        let needleData = needle.data(using: .utf8)!
        let needleDigest = kcSHA1(needle)
        let identityCols: Set<String> = ["agrp", "svce", "acct", "labl", "desc", "srvr"]

        for table in ["genp", "inet", "cert", "keys"] {
            var stmt: OpaquePointer?
            let sql = "SELECT rowid, * FROM \"\(table)\""
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { continue }
            let ncols = sqlite3_column_count(stmt)
            while sqlite3_step(stmt) == SQLITE_ROW {
                let rowid = sqlite3_column_int64(stmt, 0)
                var matchedCol: String? = nil
                var idFields: [String] = []
                var dataInfo = ""
                for c in 1..<ncols {
                    let colName = String(cString: sqlite3_column_name(stmt, c))
                    var textVal = ""
                    var colHit = false
                    if sqlite3_column_type(stmt, c) == SQLITE_BLOB {
                        if let ptr = sqlite3_column_blob(stmt, c) {
                            let blen = Int(sqlite3_column_bytes(stmt, c))
                            let blob = Data(bytes: ptr, count: blen)
                            if blob.range(of: needleData) != nil { colHit = true }
                            // digest compare: modern iOS stores SHA-1 of the
                            // name in acct/svce — match the hashed needle
                            if (colName == "acct" || colName == "svce"), blob == needleDigest { colHit = true }
                            if colName == "data", blen > 0 {
                                let prefixLen = min(16, blen)
                                let hex = blob.prefix(prefixLen).map { String(format: "%02x", $0) }.joined()
                                dataInfo = " data=\(blen)B [\(hex)\(blen > prefixLen ? "…" : "")]"
                            }
                        }
                    } else if let txt = sqlite3_column_text(stmt, c) {
                        textVal = String(cString: txt)
                        if textVal.contains(needle) { colHit = true }
                    }
                    if colHit && matchedCol == nil { matchedCol = colName }
                    if identityCols.contains(colName), !textVal.isEmpty {
                        idFields.append("\(colName)=\(textVal)")
                    }
                }
                if let mc = matchedCol {
                    hits.append("[\(table)#\(rowid)] matched \(mc)\n  \(idFields.joined(separator: "  "))\(dataInfo)")
                }
            }
            sqlite3_finalize(stmt)
        }
        return hits
    }

    // MARK: - APN Dump (read-only)

    // Dump every com.apple.apsd keychain row — the APNs client identity
    // (cert + private key) and the per-topic token items (genp rows whose
    // v_Data holds _SFAuthenticatedCiphertext blobs; the 32-byte cipher is
    // token-sized). Values are AES-GCM sealed with SEP-held class keys, so
    // the report shows ciphertexts + SHA-256 digests — enough to diff
    // across nuke cycles without decrypting: identical cipher bytes = the
    // stored token is unchanged; new bytes = the item was rewritten.
    private func runInstalledAppsPrivilegedScan(completion: @escaping ([(bundleID: String, name: String)]) -> Void) {
        guard ownsAppActionLease else {
            mgr.prepareForAppAction { success, error in
                guard success else {
                    globallogger.log("[installed-apps] privileged scan preparation failed: \(error ?? "another privileged app action is still active")")
                    if !mgr.appActionLeaseActive {
                        mgr.teardownAppAction { _, _ in completion([]) }
                        return
                    }
                    completion([])
                    return
                }
                ownsAppActionLease = true
                runInstalledAppsPrivilegedScan(completion: completion)
            }
            return
        }
        DispatchQueue.global(qos: .userInitiated).async {
            let found = ProfileEngine.shared.discoverInstalledAppsPrivileged()
            if let teardownError = teardownAppActionSynchronously() {
                globallogger.log("[installed-apps] primitive teardown: \(teardownError)")
            }
            DispatchQueue.main.async {
                ownsAppActionLease = false
                completion(found)
            }
        }
    }

    // Full keychain inventory, read-only: one line per row across genp/inet/
    // cert/keys with table, access group, service, account, data length, and
    // the creation/modification stamps. The stamps are the point — a row whose
    // cdat predates the last nuke survived the sweep, which is exactly what
    // you look for when hunting persistent SDK state (e.g. AppsFlyer).
    private func runKcDump() {
        kcDumpRunning = true
        guard ownsAppActionLease else {
            mgr.prepareForAppAction { success, error in
                guard success else {
                    if mgr.appActionLeaseActive {
                        kcDumpText = "[kc] Preparation failed: \(error ?? "Another privileged app action is still active.")"
                        kcDumpRunning = false
                        showKcDump = true
                        return
                    }
                    mgr.teardownAppAction { _, teardownError in
                        let detail = [error, teardownError].compactMap { $0 }.joined(separator: " ")
                        kcDumpText = "[kc] Preparation failed: \(detail.isEmpty ? "Primitive preparation failed." : detail)"
                        kcDumpRunning = false
                        showKcDump = true
                    }
                    return
                }
                ownsAppActionLease = true
                runKcDump()
            }
            return
        }
        DispatchQueue.global(qos: .userInitiated).async {
            let report = dumpKeychainInventory()
            if let teardownError = teardownAppActionSynchronously() {
                globallogger.log("[kc-dump] primitive teardown: \(teardownError)")
            }
            globallogger.log("[kc-dump] lines=\(report.split(separator: "\n").count)")
            DispatchQueue.main.async {
                ownsAppActionLease = false
                kcDumpText = report
                kcDumpRunning = false
                showKcDump = true
            }
        }
    }

    private func dumpKeychainInventory() -> String {
        let dbNames = [
            "/private/var/Keychains/keychain-2.db",
            "/private/var/Keychains/keychain_2.db",
        ]
        var lines: [String] = []
        lines.append("[kc-dump] === keychain inventory ===")
        lines.append("[kc-dump] date: \(ISO8601DateFormatter().string(from: Date()))")
        for dbPath in dbNames {
            vfs_make_accessible(dbPath, false)
            var db: OpaquePointer?
            // READONLY, not immutable: fresh writes can live only in the WAL,
            // and READONLY honors it (same reasoning as the profile flows).
            let rc = sqlite3_open_v2(dbPath, &db, SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX, nil)
            guard rc == SQLITE_OK, db != nil else { continue }
            sqlite3_busy_timeout(db, 5000)
            defer { sqlite3_close(db) }
            lines.append("[kc-dump] db: \(dbPath)")
            let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

            for table in ["genp", "inet", "cert", "keys"] {
                // cdat/mdat can be text or blob depending on schema age —
                // render blobs as hex so both forms stay comparable across
                // dumps. v_Data itself is never read: only its length.
                let sql = """
                    SELECT rowid, CAST("agrp" AS TEXT), CAST("svce" AS TEXT), \
                    CAST("acct" AS TEXT), length("v_Data"), \
                    CASE typeof("cdat") WHEN 'blob' THEN hex("cdat") ELSE CAST("cdat" AS TEXT) END, \
                    CASE typeof("mdat") WHEN 'blob' THEN hex("mdat") ELSE CAST("mdat" AS TEXT) END \
                    FROM "\(table)" ORDER BY CAST("agrp" AS TEXT), rowid
                    """
                var stmt: OpaquePointer?
                guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { continue }
                var count = 0
                while sqlite3_step(stmt) == SQLITE_ROW {
                    let rowid = sqlite3_column_int64(stmt, 0)
                    let agrp = sqlite3_column_text(stmt, 1).map { String(cString: $0) } ?? "∅"
                    let svce = sqlite3_column_text(stmt, 2).map { String(cString: $0) } ?? "∅"
                    let acct = sqlite3_column_text(stmt, 3).map { String(cString: $0) } ?? "∅"
                    let dlen = sqlite3_column_int64(stmt, 4)
                    let cdat = sqlite3_column_text(stmt, 5).map { String(cString: $0) } ?? "?"
                    let mdat = sqlite3_column_text(stmt, 6).map { String(cString: $0) } ?? "?"
                    lines.append("[\(table)] agrp=\(agrp) svce=\(svce) acct=\(acct) len=\(dlen) cdat=\(cdat) mdat=\(mdat) rowid=\(rowid)")
                    count += 1
                }
                sqlite3_finalize(stmt)
                lines.append("[kc-dump] \(table): \(count) row(s)")
            }
            break
        }
        return lines.joined(separator: "\n")
    }

    private var kcDumpSheet: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 8) {
                    TextField("Filter (e.g. reddit, appsflyer, agrp)", text: $kcDumpFilter)
                        .textFieldStyle(.roundedBorder)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                        .padding(.horizontal, 8)
                    let filter = kcDumpFilter.trimmingCharacters(in: .whitespacesAndNewlines)
                    let rows = filter.isEmpty
                        ? kcDumpText.split(separator: "\n")
                        : kcDumpText.split(separator: "\n").filter { $0.localizedCaseInsensitiveContains(filter) }
                    Text(rows.joined(separator: "\n"))
                        .font(.system(.caption2, design: .monospaced))
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .textSelection(.enabled)
                        .padding(8)
                }
            }
            .navigationTitle("Keychain Dump")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItemGroup(placement: .navigationBarTrailing) {
                    Button("Copy") { UIPasteboard.general.string = kcDumpText }
                    Button("Share") { shareText(kcDumpText) }
                    Button("Done") { showKcDump = false }
                }
            }
        }
    }

    private func runApnDump() {
        apnDumpRunning = true
        guard ownsAppActionLease else {
            mgr.prepareForAppAction { success, error in
                guard success else {
                    if mgr.appActionLeaseActive {
                        apnDumpText = "[apn] Preparation failed: \(error ?? "Another privileged app action is still active.")"
                        apnDumpRunning = false
                        showApnDump = true
                        return
                    }
                    mgr.teardownAppAction { _, teardownError in
                        let detail = [error, teardownError].compactMap { $0 }.joined(separator: " ")
                        apnDumpText = "[apn] Preparation failed: \(detail.isEmpty ? "Primitive preparation failed." : detail)"
                        apnDumpRunning = false
                        showApnDump = true
                    }
                    return
                }
                ownsAppActionLease = true
                runApnDump()
            }
            return
        }
        DispatchQueue.global(qos: .userInitiated).async {
            var errors: [String] = []
            let report = dumpAPNKeychainRows(errors: &errors)
            if let teardownError = teardownAppActionSynchronously() {
                errors.append("primitive teardown: \(teardownError)")
            }
            globallogger.log("[apndump] lines=\(report.split(separator: "\n").count) errors=\(errors.count)")
            for e in errors { globallogger.log("[apndump] ERR: \(e)") }
            DispatchQueue.main.async {
                ownsAppActionLease = false
                apnDumpText = errors.isEmpty ? report : report + "\n\n" + errors.map { "ERR: \($0)" }.joined(separator: "\n")
                apnDumpRunning = false
                showApnDump = true
            }
        }
    }

    private func dumpAPNKeychainRows(errors: inout [String]) -> String {
        let keychainDir = "/private/var/Keychains"
        var path: String? = nil
        var lookupFailures: [(String, Int32)] = []
        for name in ["keychain-2.db", "keychain_2.db"] {
            let p = "\(keychainDir)/\(name)"
            var st = stat()
            let statRC = stat(p, &st)
            if statRC == 0 {
                if (st.st_mode & S_IFMT) == S_IFREG { path = p; break }
                lookupFailures.append((p, EINVAL))
                continue
            }
            var code = errno
            if code != ENOENT && code != ENOTDIR {
                _ = vfs_make_accessible(p, false)
                let retryRC = stat(p, &st)
                if retryRC == 0 {
                    if (st.st_mode & S_IFMT) == S_IFREG { path = p; break }
                    lookupFailures.append((p, EINVAL))
                    continue
                }
                code = errno
                if code != ENOENT && code != ENOTDIR { lookupFailures.append((p, code)) }
            }
        }
        guard let dbPath = path else {
            if lookupFailures.isEmpty {
                errors.append("keychain DB not found")
                return "[apn] keychain DB not found"
            }
            let detail = lookupFailures.map { "\($0.0) errno=\($0.1)" }.joined(separator: ", ")
            errors.append("keychain DB lookup failed (\(detail))")
            return "[apn] keychain DB lookup failed: \(detail)"
        }

        vfs_make_accessible(dbPath, true)
        // securityd respawns instantly; one kill for a consistent snapshot
        // (same discipline as the keychain search)
        if let pid = nukeFindPid("securityd") {
            kill(pid, SIGKILL)
            usleep(200_000)
        }

        var db: OpaquePointer?
        // READWRITE, deliberately NOT immutable: immutable opens ignore the
        // WAL, and freshly written rows may exist ONLY in keychain-2.db-wal.
        let rc = sqlite3_open_v2(dbPath, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX, nil)
        guard rc == SQLITE_OK, db != nil else {
            errors.append("keychain open failed rc=\(rc)")
            if db != nil { sqlite3_close(db) }
            return "[apn] keychain open failed rc=\(rc)"
        }
        sqlite3_busy_timeout(db, 8000)
        defer { sqlite3_close(db) }

        var walBytes = -1
        var walSt = stat()
        if stat(dbPath + "-wal", &walSt) == 0 { walBytes = Int(walSt.st_size) }

        var lines: [String] = []
        lines.append("[apn] === com.apple.apsd keychain dump ===")
        lines.append("[apn] dumpver: 5 (api plaintext read)")
        lines.append("[apn] date: \(ISO8601DateFormatter().string(from: Date()))")
        lines.append("[apn] db: \(dbPath) (wal \(walBytes < 0 ? "absent" : "\(walBytes)B"))")
        lines.append("[apn] genp rows = per-topic token items; cipher<=64B is token-sized and shown in full")
        lines.append("[apn] identical cipher bytes across dumps = stored token unchanged; new bytes = rewritten")

        var genpCount = 0, certCount = 0, keysCount = 0

        // --- genp: the token items ---
        genpBlock: do {
            let sql = """
                SELECT rowid, cdat, mdat, acct, svce, agrp, pdmn, sync, tomb, UUID, persistref, data
                FROM genp WHERE CAST(agrp AS TEXT) = 'com.apple.apsd' ORDER BY rowid
                """
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
                errors.append("genp prepare failed")
                break genpBlock
            }
            defer { sqlite3_finalize(stmt) }
            while sqlite3_step(stmt) == SQLITE_ROW {
                genpCount += 1
                let rowid = sqlite3_column_int64(stmt, 0)
                let cdat = sqlite3_column_double(stmt, 1)
                let mdat = sqlite3_column_double(stmt, 2)
                let acct = columnBlobHex(stmt, 3)
                let svce = columnBlobHex(stmt, 4)
                let pdmn = columnText(stmt, 6) ?? "?"
                let sync = sqlite3_column_int64(stmt, 7)
                let tomb = sqlite3_column_int64(stmt, 8)
                let uuid = columnText(stmt, 9) ?? "?"
                let persistref = columnBlobHex(stmt, 10)
                lines.append("")
                lines.append("[genp#\(rowid)] \(apnDate(cdat)) | m \(apnDate(mdat)) | pdmn=\(pdmn) sync=\(sync) tomb=\(tomb)")
                lines.append("  uuid=\(uuid)")
                lines.append("  acct=\(acct)")
                lines.append("  svce=\(svce)")
                lines.append("  persistref=\(persistref)")
                if let vdata = columnBlob(stmt, 11) {
                    lines.append("  vdata=\(vdata.count)B sha256=\(apnSHA256(vdata))")
                    lines.append(contentsOf: parseVdataRecords(vdata))
                } else {
                    lines.append("  vdata=MISSING")
                }
            }
        }

        // --- cert: the APNs client identity certificate ---
        certBlock: do {
            let sql = """
                SELECT rowid, cdat, mdat, labl, subj, issr, data
                FROM cert WHERE CAST(agrp AS TEXT) = 'com.apple.apsd' ORDER BY rowid
                """
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
                errors.append("cert prepare failed")
                break certBlock
            }
            defer { sqlite3_finalize(stmt) }
            while sqlite3_step(stmt) == SQLITE_ROW {
                certCount += 1
                let rowid = sqlite3_column_int64(stmt, 0)
                let cdat = sqlite3_column_double(stmt, 1)
                let mdat = sqlite3_column_double(stmt, 2)
                lines.append("")
                lines.append("[cert#\(rowid)] \(apnDate(cdat)) | m \(apnDate(mdat))")
                lines.append("  labl=\(columnBlobHex(stmt, 3))")
                lines.append("  subj=\(columnBlobHex(stmt, 4))")
                lines.append("  issr=\(columnBlobHex(stmt, 5))")
                if let data = columnBlob(stmt, 6) {
                    lines.append("  certData=\(data.count)B sha256=\(apnSHA256(data))")
                } else {
                    lines.append("  certData=MISSING")
                }
            }
        }

        // --- keys: the APNs client identity private key ---
        keysBlock: do {
            let sql = """
                SELECT rowid, cdat, mdat, klbl, kcls, bsiz, type, data
                FROM keys WHERE CAST(agrp AS TEXT) = 'com.apple.apsd' ORDER BY rowid
                """
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
                errors.append("keys prepare failed")
                break keysBlock
            }
            defer { sqlite3_finalize(stmt) }
            while sqlite3_step(stmt) == SQLITE_ROW {
                keysCount += 1
                let rowid = sqlite3_column_int64(stmt, 0)
                let cdat = sqlite3_column_double(stmt, 1)
                let mdat = sqlite3_column_double(stmt, 2)
                let bsiz = sqlite3_column_int64(stmt, 5)
                let ktype = sqlite3_column_int64(stmt, 6)
                lines.append("")
                lines.append("[keys#\(rowid)] \(apnDate(cdat)) | m \(apnDate(mdat)) | bsiz=\(bsiz) type=\(ktype)")
                lines.append("  klbl=\(columnBlobHex(stmt, 3))")
                lines.append("  kcls=\(columnBlobHex(stmt, 4))")
                if let data = columnBlob(stmt, 7) {
                    lines.append("  keyData=\(data.count)B sha256=\(apnSHA256(data))")
                } else {
                    lines.append("  keyData=MISSING")
                }
            }
        }

        // --- API read: ask securityd to DECRYPT the com.apple.apsd items ---
        // The DB walk above shows ciphertext; SecItemCopyMatching returns the
        // plaintext acct/svce strings and the decrypted value. Requires the
        // keychain-access-groups entitlement (Config/gecko.entitlements).
        lines.append("")
        lines.append("[apn] === api read: SecItemCopyMatching com.apple.apsd ===")
        apnApiRead(into: &lines)

        lines.append("")
        lines.append("[apn] === done: \(genpCount) genp, \(certCount) cert, \(keysCount) keys rows under com.apple.apsd ===")
        return lines.joined(separator: "\n")
    }

    private func apnApiRead(into lines: inout [String]) {
        let knownRedditToken = "e0b55361040b083cff6611381900d7ea1ace966e71f4b45f8ac2e56d752482ff"
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccessGroup as String: "com.apple.apsd",
            kSecReturnAttributes as String: true,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll,
        ]
        var out: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &out)
        guard status == errSecSuccess, let items = out as? [[String: Any]], !items.isEmpty else {
            var hint = "see SecBase.h"
            if status == errSecItemNotFound { hint = "no items visible under this access group (entitlement or item ACL)" }
            else if status == errSecMissingEntitlement { hint = "keychain-access-groups entitlement missing — rebuild with Config/gecko.entitlements" }
            else if status == errSecInteractionNotAllowed { hint = "item ACL restricts access to the creating process (apsd)" }
            else if status == errSecNotAvailable { hint = "securityd unavailable" }
            lines.append("[apn-api] FAILED status=\(status) (\(hint))")
            globallogger.log("[apndump] api read failed status=\(status)")
            return
        }
        lines.append("[apn-api] items: \(items.count)")
        for (i, item) in items.enumerated() {
            let acct = item[kSecAttrAccount as String] as? String ?? "?"
            let svce = item[kSecAttrService as String] as? String ?? "?"
            lines.append("[apn-api #\(i)]")
            lines.append("  acct=\(acct)")
            lines.append("  svce=\(svce)")
            lines.append("  acct sha1=\(kcSHA1Hex(acct))  svce sha1=\(kcSHA1Hex(svce))")
            if let data = item[kSecValueData as String] as? Data {
                let hex = apnHex(data)
                if data.count <= 64 {
                    lines.append("  data=\(data.count)B (token-sized) \(hex)")
                    if hex == knownRedditToken {
                        lines.append("  *** MATCHES KNOWN REDDIT TOKEN (MITM'd 2026-09-20T00:35Z, RegisterMobilePushToken) ***")
                    }
                } else {
                    lines.append("  data=\(data.count)B sha256=\(apnSHA256(data))")
                }
            } else {
                lines.append("  data=MISSING")
            }
        }
        globallogger.log("[apndump] api read items=\(items.count)")
    }

    // MARK: - APN Purge (delete com.apple.apsd genp rows, keep the identity)

    // The purge experiment: delete every per-topic token row under
    // com.apple.apsd, keep the client identity (cert#3 + keys#38), kill apsd.
    // On the next app launch apsd asks APNs for fresh tokens under the SAME
    // identity — whether APNs re-mints the same token values is the question
    // this answers (MITM the app's push-register call before/after to compare
    // plaintext values; the keychain ciphertext always looks new because of
    // the fresh IV).
    private func runApnPurge() {
        apnPurgeRunning = true
        guard ownsAppActionLease else {
            mgr.prepareForAppAction { success, error in
                guard success else {
                    if mgr.appActionLeaseActive {
                        apnDumpText = "[apn-purge] Preparation failed: \(error ?? "Another privileged app action is still active.")"
                        apnPurgeRunning = false
                        showApnDump = true
                        return
                    }
                    mgr.teardownAppAction { _, teardownError in
                        let detail = [error, teardownError].compactMap { $0 }.joined(separator: " ")
                        apnDumpText = "[apn-purge] Preparation failed: \(detail.isEmpty ? "Primitive preparation failed." : detail)"
                        apnPurgeRunning = false
                        showApnDump = true
                    }
                    return
                }
                ownsAppActionLease = true
                runApnPurge()
            }
            return
        }
        DispatchQueue.global(qos: .userInitiated).async {
            var errors: [String] = []
            let purge = purgeAPNKeychainRows(errors: &errors)
            let report = purge.report
            if let teardownError = teardownAppActionSynchronously() {
                errors.append("primitive teardown: \(teardownError)")
            }
            globallogger.log("[apnpurge] \(report.split(separator: "\n").last ?? "")")
            for e in errors { globallogger.log("[apnpurge] ERR: \(e)") }
            DispatchQueue.main.async {
                ownsAppActionLease = false
                apnDumpText = errors.isEmpty ? report : report + "\n\n" + errors.map { "ERR: \($0)" }.joined(separator: "\n")
                apnPurgeRunning = false
                showApnDump = true
            }
        }
    }

    private struct APNPurgeResult {
        let report: String
        let before: Int
        let deleted: Int
        let residual: Int
        let cacheReloaded: Bool
    }

    private func purgeAPNKeychainRows(
        errors: inout [String],
        reloadApsd: Bool = true
    ) -> APNPurgeResult {
        let keychainDir = "/private/var/Keychains"
        var path: String? = nil
        var lookupFailures: [(String, Int32)] = []
        for name in ["keychain-2.db", "keychain_2.db"] {
            let p = "\(keychainDir)/\(name)"
            var st = stat()
            let statRC = stat(p, &st)
            if statRC == 0 {
                if (st.st_mode & S_IFMT) == S_IFREG { path = p; break }
                lookupFailures.append((p, EINVAL))
                continue
            }
            var code = errno
            if code != ENOENT && code != ENOTDIR {
                _ = vfs_make_accessible(p, true)
                let retryRC = stat(p, &st)
                if retryRC == 0 {
                    if (st.st_mode & S_IFMT) == S_IFREG { path = p; break }
                    lookupFailures.append((p, EINVAL))
                    continue
                }
                code = errno
                if code != ENOENT && code != ENOTDIR { lookupFailures.append((p, code)) }
            }
        }
        guard let dbPath = path else {
            let failure: String
            if lookupFailures.isEmpty {
                failure = "keychain DB not found"
            } else {
                let detail = lookupFailures.map { "\($0.0) errno=\($0.1)" }.joined(separator: ", ")
                failure = "keychain DB lookup failed (\(detail))"
            }
            errors.append(failure)
            return APNPurgeResult(
                report: "[apn-purge] \(failure)",
                before: -1,
                deleted: 0,
                residual: -1,
                cacheReloaded: false
            )
        }

        var lines: [String] = []
        lines.append("[apn-purge] === com.apple.apsd genp purge ===")
        lines.append("[apn-purge] date: \(ISO8601DateFormatter().string(from: Date()))")
        lines.append("[apn-purge] db: \(dbPath)")

        vfs_make_accessible(dbPath, true)
        // NOTE: securityd is deliberately NOT flushed here. It re-reads the
        // keychain DB on demand (SQLite/WAL discipline — months of verified
        // nukes ran with securityd kills silently EPERM-failing), and each
        // launchd session is a wedge risk. The purge's correctness comes
        // from the transaction + residual check; only apsd's in-RAM registry
        // needs the restart below.
        usleep(200_000)

        var db: OpaquePointer?
        let rc = sqlite3_open_v2(dbPath, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX, nil)
        guard rc == SQLITE_OK, db != nil else {
            errors.append("keychain open failed rc=\(rc)")
            if db != nil { sqlite3_close(db) }
            return APNPurgeResult(
                report: "[apn-purge] keychain open failed rc=\(rc)",
                before: -1,
                deleted: 0,
                residual: -1,
                cacheReloaded: false
            )
        }
        sqlite3_busy_timeout(db, 8000)
        defer { sqlite3_close(db) }

        // One transaction: count, delete, verify — atomic like the nuke sweep.
        guard sqlite3_exec(db, "BEGIN IMMEDIATE", nil, nil, nil) == SQLITE_OK else {
            errors.append("BEGIN IMMEDIATE failed rc=\(sqlite3_errcode(db))")
            lines.append("[apn-purge] transaction start FAILED")
            return APNPurgeResult(report: lines.joined(separator: "\n"), before: -1, deleted: 0, residual: -1, cacheReloaded: false)
        }

        var before: Int = -1
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM genp WHERE CAST(agrp AS TEXT) = 'com.apple.apsd'", -1, &stmt, nil) == SQLITE_OK,
              sqlite3_step(stmt) == SQLITE_ROW else {
            sqlite3_finalize(stmt)
            sqlite3_exec(db, "ROLLBACK", nil, nil, nil)
            errors.append("pre-delete count query failed rc=\(sqlite3_errcode(db))")
            lines.append("[apn-purge] pre-delete count FAILED")
            return APNPurgeResult(report: lines.joined(separator: "\n"), before: -1, deleted: 0, residual: -1, cacheReloaded: false)
        }
        before = Int(sqlite3_column_int64(stmt, 0))
        sqlite3_finalize(stmt)
        stmt = nil
        lines.append("[apn-purge] genp rows before: \(before)")

        var deleted: Int = 0
        guard sqlite3_prepare_v2(db, "DELETE FROM genp WHERE CAST(agrp AS TEXT) = 'com.apple.apsd'", -1, &stmt, nil) == SQLITE_OK,
              sqlite3_step(stmt) == SQLITE_DONE else {
            sqlite3_finalize(stmt)
            sqlite3_exec(db, "ROLLBACK", nil, nil, nil)
            errors.append("delete failed rc=\(sqlite3_errcode(db))")
            lines.append("[apn-purge] delete FAILED")
            return APNPurgeResult(report: lines.joined(separator: "\n"), before: before, deleted: 0, residual: before, cacheReloaded: false)
        }
        deleted = Int(sqlite3_changes(db))
        sqlite3_finalize(stmt)
        stmt = nil
        lines.append("[apn-purge] deleted: \(deleted)")

        var residual: Int = -1
        guard sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM genp WHERE CAST(agrp AS TEXT) = 'com.apple.apsd'", -1, &stmt, nil) == SQLITE_OK,
              sqlite3_step(stmt) == SQLITE_ROW else {
            sqlite3_finalize(stmt)
            sqlite3_exec(db, "ROLLBACK", nil, nil, nil)
            errors.append("residual query failed rc=\(sqlite3_errcode(db))")
            lines.append("[apn-purge] residual query FAILED; transaction rolled back")
            return APNPurgeResult(report: lines.joined(separator: "\n"), before: before, deleted: 0, residual: -1, cacheReloaded: false)
        }
        residual = Int(sqlite3_column_int64(stmt, 0))
        sqlite3_finalize(stmt)
        stmt = nil
        guard residual == 0 else {
            sqlite3_exec(db, "ROLLBACK", nil, nil, nil)
            errors.append("com.apple.apsd token residual verification failed (\(residual)); transaction rolled back")
            lines.append("[apn-purge] verify residual: \(residual) (FAIL; rolled back)")
            return APNPurgeResult(report: lines.joined(separator: "\n"), before: before, deleted: 0, residual: residual, cacheReloaded: false)
        }
        guard sqlite3_exec(db, "COMMIT", nil, nil, nil) == SQLITE_OK else {
            sqlite3_exec(db, "ROLLBACK", nil, nil, nil)
            errors.append("COMMIT failed rc=\(sqlite3_errcode(db))")
            lines.append("[apn-purge] commit FAILED")
            return APNPurgeResult(report: lines.joined(separator: "\n"), before: before, deleted: 0, residual: -1, cacheReloaded: false)
        }
        if sqlite3_exec(db, "PRAGMA wal_checkpoint(FULL)", nil, nil, nil) != SQLITE_OK {
            errors.append("WAL checkpoint failed rc=\(sqlite3_errcode(db))")
            lines.append("[apn-purge] WAL checkpoint FAILED")
        }
        lines.append("[apn-purge] verify residual: \(residual) \(residual == 0 ? "(PASS)" : "(FAIL)")")

        // CloudKit mirror/queue tables: intentionally skipped. These rows are
        // local-only (sync=0 — apsd never marks them for iCloud), so no
        // tombstones are needed; same reasoning as the nuke's
        // publishSyncedDeletion=false.

        // Restart apsd AFTER the commit so it re-reads from disk. This goes
        // through launchd (RemoteCall runs as root): a raw SIGKILL from this
        // app fails EPERM — apsd runs as _wireless, gecko stays uid 501
        // (sbx_elevate is broken/disabled). Best-effort either way: the dump
        // series proved re-registration is launch-driven, so the experiment
        // remains valid even when this reload is skipped.
        var cacheReloaded = !reloadApsd || deleted == 0
        if !reloadApsd {
            lines.append("[apn-purge] apsd reload deferred to the shared protected-daemon batch")
        } else if deleted == 0 {
            lines.append("[apn-purge] no rows changed; apsd/securityd invalidation not required")
        } else if RemoteCall.launchdRemoteCallRequiresReboot() {
            lines.append("[apn-purge] apsd reload skipped: launchd RemoteCall quarantined (reboot pending); app launch still re-registers")
        } else {
            let reload = mgr.reloadIdentityDaemonsForCache(
                includeMobileGestalt: false,
                additionalDaemons: ["apsd", "securityd"]
            )
            cacheReloaded = reload.launchServices
                && reload.additionalDaemons["apsd"] == true
                && reload.additionalDaemons["securityd"] == true
                && !reload.requiresReboot
            if cacheReloaded {
                lines.append("[apn-purge] apsd + securityd old processes exit-verified in one protected batch")
            } else {
                errors.append("apsd/securityd post-commit invalidation failed")
                lines.append("[apn-purge] apsd/securityd invalidation FAILED")
            }
        }

        lines.append("[apn-purge] identity kept: cert + keys rows untouched")
        lines.append("[apn-purge] next: launch the app with the MITM running, compare push token; then Dump APN")
        lines.append("[apn-purge] === done ===")
        globallogger.log("[apnpurge] before=\(before) deleted=\(deleted) residual=\(residual)")
        return APNPurgeResult(
            report: lines.joined(separator: "\n"),
            before: before,
            deleted: deleted,
            residual: residual,
            cacheReloaded: cacheReloaded
        )
    }

    private func columnBlob(_ stmt: OpaquePointer?, _ idx: Int32) -> Data? {
        guard sqlite3_column_type(stmt, idx) == SQLITE_BLOB,
              let ptr = sqlite3_column_blob(stmt, idx) else { return nil }
        return Data(bytes: ptr, count: Int(sqlite3_column_bytes(stmt, idx)))
    }

    private func columnBlobHex(_ stmt: OpaquePointer?, _ idx: Int32) -> String {
        guard let d = columnBlob(stmt, idx) else { return "-" }
        return apnHex(d)
    }

    private func columnText(_ stmt: OpaquePointer?, _ idx: Int32) -> String? {
        guard let cstr = sqlite3_column_text(stmt, idx) else { return nil }
        return String(cString: cstr)
    }

    private func apnHex(_ d: Data) -> String {
        d.map { String(format: "%02x", $0) }.joined()
    }

    private func apnSHA256(_ d: Data) -> String {
        SHA256.hash(data: d).map { String(format: "%02x", $0) }.joined()
    }

    private func apnDate(_ appleEpochSeconds: Double) -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyy-MM-dd HH:mm:ss"
        return f.string(from: Date(timeIntervalSinceReferenceDate: appleEpochSeconds))
    }

    // Parse every plist segment inside a keychain VDATA blob and describe the
    // records it holds: class name, keys, and every value (strings verbatim,
    // blobs <=64B as full hex + anything larger as size + SHA-256). This is
    // deliberately format-agnostic — it names whatever wrapper this iOS build
    // actually uses for keychain secrets (iOS 18 wraps them in
    // _SFAuthenticatedCiphertext records; other builds may differ), so the
    // token-sized value is visible no matter what the key names are.
    private func parseVdataRecords(_ vdata: Data) -> [String] {
        var lines: [String] = []
        let bytes = [UInt8](vdata)
        let magic: [UInt8] = Array("bplist00".utf8)
        var starts: [Int] = []
        var i = 0
        while i + magic.count <= bytes.count {
            if Array(bytes[i..<i + magic.count]) == magic {
                starts.append(i)
                i += magic.count
            } else {
                i += 1
            }
        }
        lines.append("  plists@\(starts.isEmpty ? "none" : starts.map(String.init).joined(separator: ","))")
        lines.append("  head64=\(apnHex(vdata.prefix(64)))")
        for s in starts {
            guard let e = apnBplistEnd(bytes, s) else {
                lines.append("  p\(s): no valid trailer found")
                continue
            }
            let seg = Data(bytes[s..<e])
            guard let pl = try? PropertyListSerialization.propertyList(from: seg, options: [], format: nil) as? [String: Any] else {
                lines.append("  p\(s): unparseable (\(e - s)B)")
                continue
            }
            if let objects = pl["$objects"] as? [Any] {
                lines.append("  p\(s): archive (\(e - s)B) objects=\(objects.count)")
                for (oi, obj) in objects.enumerated() {
                    // Raw bytes objects first — this is where UID refs point.
                    // Printed by index so the values are visible even when the
                    // ref-label resolution below fails on some iOS build.
                    if let b = obj as? Data {
                        if b.count <= 64 {
                            lines.append("    [\(oi)] \(b.count)B (token-sized) \(apnHex(b))")
                        } else {
                            lines.append("    [\(oi)] \(b.count)B sha256=\(apnSHA256(b))")
                        }
                        continue
                    }
                    if let strVal = obj as? String {
                        if strVal != "$null" {
                            lines.append("    [\(oi)] str \"\(strVal.prefix(60))\"")
                        }
                        continue
                    }
                    guard let d = obj as? [String: Any] else {
                        lines.append("    [\(oi)] <\(type(of: obj))>")
                        continue
                    }
                    // skip the class-definition objects themselves
                    let meaningfulKeys = d.keys.filter { $0 != "$class" && $0 != "$classname" && $0 != "$classes" }
                    guard !meaningfulKeys.isEmpty else { continue }
                    let cls = (d["$class"] as? [String: Any])?["$classname"] as? String ?? "?"
                    lines.append("    [\(oi)] class=\(cls) keys=\(meaningfulKeys.sorted().joined(separator: ","))")
                    for k in meaningfulKeys.sorted() {
                        let v = d[k] as Any
                        if let strVal = v as? String {
                            lines.append("      \(k)=str \"\(strVal.prefix(80))\"")
                        } else if let b = v as? Data {
                            if b.count <= 64 {
                                lines.append("      \(k)=\(b.count)B (token-sized) \(apnHex(b))")
                            } else {
                                lines.append("      \(k)=\(b.count)B sha256=\(apnSHA256(b))")
                            }
                        } else {
                            // Archive UID references: on this iOS build
                            // PropertyListSerialization surfaces them as opaque
                            // CFKeyedArchiverUID objects wrapped in
                            // Optional<Any> (NOT NSNumber) — the target
                            // index is only recoverable from the object's
                            // description "…{value = N}".
                            let desc = String(describing: v)
                            if let r = desc.range(of: "value = ") {
                                let digits = desc[r.upperBound...].prefix { $0.isNumber }
                                if let idx = Int(digits), idx >= 0, idx < objects.count {
                                    if let b = objects[idx] as? Data {
                                        if b.count <= 64 {
                                            lines.append("      \(k)→[\(idx)] \(b.count)B (token-sized) \(apnHex(b))")
                                        } else {
                                            lines.append("      \(k)→[\(idx)] \(b.count)B sha256=\(apnSHA256(b))")
                                        }
                                    } else if let strVal = objects[idx] as? String {
                                        lines.append("      \(k)→[\(idx)] str \"\(strVal.prefix(60))\"")
                                    } else {
                                        lines.append("      \(k)→[\(idx)] <\(type(of: objects[idx]))>")
                                    }
                                } else {
                                    lines.append("      \(k)=\(desc.prefix(50))")
                                }
                            } else {
                                lines.append("      \(k)=<\(type(of: v))> \(desc.prefix(50))")
                            }
                        }
                    }
                }
            } else {
                lines.append("  p\(s): dict (\(e - s)B) keys=\(pl.keys.sorted().joined(separator: ","))")
                for k in pl.keys.sorted() {
                    let v = pl[k] as Any
                    if let strVal = v as? String {
                        lines.append("      \(k)=str \"\(strVal.prefix(80))\"")
                    } else if let b = v as? Data {
                        if b.count <= 64 {
                            lines.append("      \(k)=\(b.count)B \(apnHex(b))")
                        } else {
                            lines.append("      \(k)=\(b.count)B sha256=\(apnSHA256(b))")
                        }
                    }
                }
            }
        }
        return lines
    }

    private func apnBplistEnd(_ bytes: [UInt8], _ s: Int) -> Int? {
        func be(_ from: Int, _ to: Int) -> Int {
            var v = 0
            for b in bytes[from..<to] { v = (v << 8) | Int(b) }
            return v
        }
        guard bytes.count >= s + 9 + 32 else { return nil }
        var e = s + 9 + 32
        while e <= bytes.count {
            let t = e - 32
            let ois = Int(bytes[t + 6])
            let rs = Int(bytes[t + 7])
            if [1, 2, 4, 8].contains(ois) && [1, 2, 4, 8].contains(rs) {
                let num = be(t + 8, t + 16)
                let top = be(t + 16, t + 24)
                let oto = be(t + 24, t + 32)
                if num > 0 && num < 100000 && top < num && oto > 8 && oto + num * ois == e - s - 32 {
                    return e
                }
            }
            e += 1
        }
        return nil
    }

    // MARK: - Keychain Dump (shareable)

    private func runDumpKeychain() {
        kcDumpRunning = true
        DispatchQueue.global(qos: .userInitiated).async {
            var errors: [String] = []
            let (urls, mode) = dumpKeychain(errors: &errors)
            var logLines = ["keychain dump: \(mode)"]
            for u in urls { logLines.append(u.lastPathComponent) }
            for e in errors { logLines.append("ERR: \(e)") }
            globallogger.log("[kcdump] \(logLines.joined(separator: " | "))")
            DispatchQueue.main.async {
                camResults.log = logLines
                camResults.surfaces = []
                camResults.fullDumpURLs = urls
                camResults.dumpImage = nil
                camResults.dumpImage2 = nil
                camResults.dumpImage3 = nil
                kcDumpRunning = false
                camResults.showResults = true
            }
        }
    }

    // Dump the whole keychain for off-device analysis. Preferred: VACUUM
    // INTO a single consolidated .db (main DB + committed WAL folded in).
    // Fallback: raw copy of db + -wal + -shm — all three, because fresh
    // writes (a just-created FaceTec key) may live ONLY in the WAL.
    private func dumpKeychain(errors: inout [String]) -> (urls: [URL], mode: String) {
        let keychainDir = "/private/var/Keychains"
        var path: String? = nil
        for name in ["keychain-2.db", "keychain_2.db"] {
            let p = "\(keychainDir)/\(name)"
            var st = stat()
            if stat(p, &st) == 0 && (st.st_mode & S_IFMT) == S_IFREG { path = p; break }
        }
        guard let dbPath = path else { errors.append("keychain DB not found"); return ([], "failed") }

        vfs_make_accessible(dbPath, true)
        if let pid = nukeFindPid("securityd") {
            kill(pid, SIGKILL)
            usleep(200_000)
        }

        let fm = FileManager.default
        let docs = fm.urls(for: .documentDirectory, in: .userDomainMask)[0]

        // --- preferred: single consolidated file ---
        let dumpURL = docs.appendingPathComponent("keychain_dump.db")
        try? fm.removeItem(at: dumpURL)
        var db: OpaquePointer?
        if sqlite3_open_v2(dbPath, &db, SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX, nil) == SQLITE_OK, db != nil {
            sqlite3_busy_timeout(db, 8000)
            let esc = dumpURL.path.replacingOccurrences(of: "'", with: "''")
            let rc = sqlite3_exec(db, "VACUUM INTO '\(esc)'", nil, nil, nil)
            sqlite3_close(db)
            if rc == SQLITE_OK {
                return ([dumpURL], "consolidated (VACUUM INTO, WAL folded in)")
            }
            errors.append("VACUUM INTO failed rc=\(rc) — falling back to raw copy")
        } else {
            if db != nil { sqlite3_close(db) }
            errors.append("keychain open failed — falling back to raw copy")
        }

        // --- fallback: raw db + wal + shm (same basenames so a PC sqlite
        // viewer picks up the WAL automatically next to the db) ---
        var urls: [URL] = []
        for suffix in ["", "-wal", "-shm"] {
            let src = dbPath + suffix
            var st = stat()
            guard stat(src, &st) == 0 else { continue }
            let dst = docs.appendingPathComponent(URL(fileURLWithPath: src).lastPathComponent)
            try? fm.removeItem(at: dst)
            do {
                try fm.copyItem(atPath: src, toPath: dst.path)
                urls.append(dst)
            } catch {
                errors.append("copy \(dst.lastPathComponent): \(error.localizedDescription)")
            }
        }
        return (urls, urls.isEmpty ? "failed" : "raw copy (db + wal + shm)")
    }

    private func nukeContainers(
        _ keywords: [String],
        appIdentifiers: Set<String>,
        groupIdentifiers: Set<String>,
        includeSystemGroups: Bool = false,
        errors: inout [String]
    ) -> (wiped: Int, items: Int, matched: [String], groupMatched: [String], groupsScanned: Int, verified: Bool) {
        let fm = FileManager.default

        // Scan one container root family for identifier matches. Shared App
        // Group containers use the same metadata plist shape, so
        // nukeReadBundleID works for both families. matchedInfo entries are
        // tagged so the log can tell app containers from group containers.
        func scanRoots(
            _ roots: [String],
            _ tag: String,
            exactIdentifiers: Set<String>,
            _ scanned: inout Int,
            _ scanOK: inout Bool
        ) -> [(path: String, info: String)] {
            var out: [(String, String)] = []
            let exactLower = Set(exactIdentifiers.map { $0.lowercased() })
            var enumeratedFamily = false
            for root in roots {
                // Per-nuke cache: the same families (Application, PluginKit,
                // AppGroup, SystemGroup) are scanned by phases 030/071 and
                // twice more inside the Safari passes; resolution work
                // (plist read per directory) runs once and is reused.
                if let cached = Self.nukeContainerScanCache[root] {
                    if !cached.scanOK { scanOK = false }
                    enumeratedFamily = true
                    for entry in cached.entries {
                        guard let identifier = entry.identifier else { continue }
                        scanned += 1
                        let lower = identifier.lowercased()
                        if exactLower.contains(lower) || keywords.contains(where: { lower.contains($0) }) {
                            let uuid = (entry.path as NSString).lastPathComponent
                            out.append((entry.path, "\(tag)\(identifier) -> \(uuid)"))
                        }
                    }
                    // Remaining entries are /var aliases of the same family —
                    // a cached primary root means the family is handled.
                    break
                }
                let uuids: [String]
                if let fm_uuids = try? fm.contentsOfDirectory(atPath: root) {
                    uuids = fm_uuids
                } else if let vfs_entries = mgr.vfslistdir(path: root) {
                    uuids = vfs_entries.filter { $0.isDir }.map { $0.name }
                } else {
                    // unlistable root: leave uncached so each call retries
                    // (and the family-level health check still applies)
                    continue
                }
                enumeratedFamily = true
                var cachedEntries: [(path: String, identifier: String?)] = []
                var rootScanOK = true

                // Persisted UUID memory: identifiers for containers we have
                // already resolved on a previous run skip the plist read.
                // The readdir above is still authoritative — a UUID missing
                // from the persisted map (new install) resolves normally,
                // and a persisted UUID whose directory vanished simply never
                // enters the entry list.
                let persisted = nukeLoadPersistedContainerMap(for: root)
                let scanT0 = CFAbsoluteTimeGetCurrent()
                struct ParallelScan {
                    var identifier: String?
                    var metadataTrouble = false
                }
                var parallel = [ParallelScan](repeating: ParallelScan(identifier: nil), count: uuids.count)
                var mapHits = 0
                for (i, uuid) in uuids.enumerated() {
                    if let known = persisted[uuid], !known.isEmpty {
                        parallel[i].identifier = known
                        mapHits += 1
                    }
                }
                parallel.withUnsafeMutableBufferPointer { buffer in
                    DispatchQueue.concurrentPerform(iterations: uuids.count) { i in
                        guard buffer[i].identifier == nil else { return }
                        let containerPath = "\(root)/\(uuids[i])"
                        let primary = containerPath + "/.com.apple.mobile_container_manager.metadata.plist"
                        if let dict = NSDictionary(contentsOfFile: primary),
                           let bid = dict["MCMMetadataIdentifier"] as? String {
                            buffer[i].identifier = bid
                            return
                        }
                        var absent = true
                        var trouble = false
                        for metaPath in [primary, containerPath + "/.com.apple.mobile_container_manager/metadata.plist"] {
                            var metadataStatus = stat()
                            if lstat(metaPath, &metadataStatus) == 0 {
                                absent = false
                            } else {
                                let code = errno
                                if code != ENOENT && code != ENOTDIR {
                                    trouble = true
                                }
                            }
                        }
                        buffer[i].metadataTrouble = !absent || trouble
                    }
                }

                for (i, uuid) in uuids.enumerated() {
                    let containerPath = "\(root)/\(uuid)"
                    var resolvedIdentifier = parallel[i].identifier
                    if resolvedIdentifier == nil && !parallel[i].metadataTrouble {
                        // serial fallback: full readBundleID (cached, may vfs)
                        resolvedIdentifier = ProfileEngine.shared.readBundleID(containerPath)
                    }
                    if parallel[i].metadataTrouble && resolvedIdentifier == nil {
                        rootScanOK = false
                        errors.append("container: registration metadata unreadable for \(containerPath)")
                    }
                    if resolvedIdentifier == nil {
                        // Shared/SystemGroup commonly uses the identifier as
                        // its directory name and may omit MCM metadata.
                        let lowerName = uuid.lowercased()
                        if exactLower.contains(lowerName)
                            || keywords.contains(where: { lowerName.contains($0) }) {
                            resolvedIdentifier = uuid
                        }
                    }
                    cachedEntries.append((containerPath, resolvedIdentifier))
                    guard let identifier = resolvedIdentifier else { continue }
                    scanned += 1
                    let lower = identifier.lowercased()
                    if exactLower.contains(lower) || keywords.contains(where: { lower.contains($0) }) {
                        out.append((containerPath, "\(tag)\(identifier) -> \(uuid)"))
                    }
                }
                Self.nukeContainerScanCache[root] = (entries: cachedEntries, scanOK: rootScanOK)
                if !rootScanOK { scanOK = false }
                nukePersistContainerCache()
                nukeTrace("SCAN_TIMING root=\((root as NSString).lastPathComponent) entries=\(cachedEntries.count) map_hits=\(mapHits) plist_reads=\(uuids.count - mapHits) ms=\(Int((CFAbsoluteTimeGetCurrent() - scanT0) * 1000))")
                // Remaining entries are /var aliases of the same family.
                break
            }
            if !enumeratedFamily, !roots.allSatisfy({ nukePathIsAbsent($0) }) {
                scanOK = false
                errors.append("container: root family could not be enumerated (\(roots.joined(separator: ", ")))")
            }
            return out
        }

        var appScanned = 0, groupsScanned = 0
        let scanAllT0 = CFAbsoluteTimeGetCurrent()
        var scanOK = true
        let appMatches = scanRoots([
            "/private/var/mobile/Containers/Data/Application",
            "/var/mobile/Containers/Data/Application",
            "/private/var/containers/Data/Application",
        ], "", exactIdentifiers: appIdentifiers, &appScanned, &scanOK)
        // app extensions (PluginKitPlugin) — same metadata shape, another
        // place session state hides
        let pluginMatches = scanRoots([
            "/private/var/mobile/Containers/Data/PluginKitPlugin",
            "/var/mobile/Containers/Data/PluginKitPlugin",
        ], "[plugin] ", exactIdentifiers: appIdentifiers, &appScanned, &scanOK)
        nlog("containers: \(appMatches.count) app container(s) matched (scanned \(appScanned))")
        // Shared App Group containers survive a main-container wipe — a
        // classic place for a session token to hide (the OKCupid case).
        let groupMatches = scanRoots([
            "/private/var/mobile/Containers/Shared/AppGroup",
            "/var/mobile/Containers/Shared/AppGroup",
        ], "[group] ", exactIdentifiers: groupIdentifiers, &groupsScanned, &scanOK)
        var systemGroupMatches: [(path: String, info: String)] = []
        if includeSystemGroups {
            systemGroupMatches = scanRoots([
                "/private/var/containers/Shared/SystemGroup",
                "/var/containers/Shared/SystemGroup",
            ], "[system-group] ", exactIdentifiers: groupIdentifiers, &groupsScanned, &scanOK)
        }
        nlog("containers: \(groupMatches.count) app-group container(s) matched (scanned \(groupsScanned))")

        let matched = appMatches + pluginMatches + groupMatches + systemGroupMatches
        let scanAllMS = Int((CFAbsoluteTimeGetCurrent() - scanAllT0) * 1000)

        _ = nukeFlushDaemon("containermanagerd")
        usleep(100_000)

        let wipeT0 = CFAbsoluteTimeGetCurrent()
        var totalItems = 0
        var allContainersVerified = scanOK
        let birthNow = Int64(Date().timeIntervalSince1970)
        var birthSet = 0
        var birthFailed = 0
        for app in matched {
            // Work list: skeleton-dir items + top-level non-essentials.
            // A dir that refuses to list natively gets opened ONCE (serial,
            // cheap) — the whole-tree pre-open storm is gone from this path.
            var work: [String] = []
            for dir in nukeSkeletonDirs {
                let dirPath = "\(app.path)/\(dir)"
                var items: [String]?
                if nukePathIsAbsent(dirPath) {
                    items = []
                } else {
                    items = nukeListDir(dirPath, fm)
                }
                if items == nil {
                    _ = nukeOpenTree(dirPath, fm)
                    items = nukeListDir(dirPath, fm)
                }
                if items == nil {
                    if nukePathIsAbsent(dirPath) {
                        // App Group containers commonly omit Documents,
                        // SystemData, or tmp. An absent path is already clean.
                        items = []
                    } else {
                        allContainersVerified = false
                        errors.append("container: cannot enumerate \(dirPath)")
                    }
                }
                for item in items ?? [] { work.append("\(dirPath)/\(item)") }
            }
            var top = nukeListDir(app.path, fm)
            if top == nil && !nukePathIsAbsent(app.path) {
                _ = nukeOpenTree(app.path, fm)
                top = nukeListDir(app.path, fm)
            }
            if top == nil {
                if nukePathIsAbsent(app.path) {
                    top = []
                } else {
                    allContainersVerified = false
                    errors.append("container: cannot enumerate \(app.path)")
                }
            }
            for entry in top ?? [] where !nukeEssentialNames.contains(entry) && !nukeSkeletonDirs.contains(entry) {
                work.append("\(app.path)/\(entry)")
            }

            // Tier 1: parallel native delete — plain fm.removeItem only,
            // no kernel ops, no per-item logs (mirrors the save engine).
            let run = NukeDeleteRun()
            for w in work {
                run.group.enter()
                run.queue.async {
                    self.nukeDeleteNative(w, run: run)
                    run.group.leave()
                }
            }
            run.group.wait()
            totalItems += run.removed
            nlog("containers: native pass: \(run.removed) removed, \(run.failed.count) refused, \(run.vanished) already gone")

            // Tier 2: serial escalation over ONLY the refusals. Folders
            // with many refusals get opened ONCE, then native retries;
            // small groups take the per-item ladder. Vanished = skipped.
            if !run.failed.isEmpty {
                let byReason = Dictionary(grouping: run.failed, by: { $0.reason })
                for (why, group) in byReason { nlog("containers: \(group.count)x \(why)") }
                let byParent = Dictionary(grouping: run.failed) { ($0.path as NSString).deletingLastPathComponent }
                for (parent, items) in byParent {
                    var live: [(path: String, reason: String)] = []
                    var vanished = 0
                    for f in items {
                        var st = stat()
                        if lstat(f.path, &st) == 0 {
                            live.append(f)
                        } else {
                            let code = errno
                            if code == ENOENT || code == ENOTDIR {
                                vanished += 1
                            } else {
                                // A lookup denial is still a live failure and
                                // must go through the VFS escalation ladder.
                                live.append(f)
                                nlog("containers: lookup failed errno=\(code) for \(f.path); escalating")
                            }
                        }
                    }
                    if vanished > 0 { nlog("containers: \(vanished) item(s) vanished — skipped") }
                    guard !live.isEmpty else { continue }
                    if live.count >= 4 {
                        // nukeOpenTree walks the WHOLE folder subtree — only
                        // worth it when the stubborn set is a big share of
                        // that folder; a few failures in a huge folder are
                        // cheaper per-item
                        let folderSize = (try? fm.contentsOfDirectory(atPath: parent))?.count ?? 0
                        if folderSize > 0, live.count * 3 >= folderSize {
                            nlog("containers: opening \(parent) once for \(live.count) stubborn item(s)")
                            _ = nukeOpenTree(parent, fm)
                        }
                        // double ladder attempt: namecache misses can make a
                        // whole patch pass whiff; the retry re-warms
                        for f in live {
                            if (try? fm.removeItem(atPath: f.path)) != nil {
                                totalItems += 1
                            } else if nukeRemoveItem(f.path, fm) || nukeRemoveItem(f.path, fm) {
                                totalItems += 1
                            } else {
                                errors.append("kept \(f.path)")
                                var kst = stat()
                                if lstat(f.path, &kst) == 0 {
                                    nlog("containers: KEPT \(f.path) [mode=\(String(kst.st_mode, radix: 8)) uid=\(kst.st_uid) gid=\(kst.st_gid) flags=0x\(String(kst.st_flags, radix: 16))]")
                                } else {
                                    nlog("containers: KEPT \(f.path)")
                                }
                            }
                        }
                    } else {
                        for f in live {
                            if nukeRemoveItem(f.path, fm) || nukeRemoveItem(f.path, fm) {
                                totalItems += 1
                            } else {
                                errors.append("kept \(f.path)")
                                var kst = stat()
                                if lstat(f.path, &kst) == 0 {
                                    nlog("containers: KEPT \(f.path) [mode=\(String(kst.st_mode, radix: 8)) uid=\(kst.st_uid) gid=\(kst.st_gid) flags=0x\(String(kst.st_flags, radix: 16))]")
                                } else {
                                    nlog("containers: KEPT \(f.path)")
                                }
                            }
                        }
                    }
                }
            }

            // self-verify: re-list everything except essentials; anything
            // left means the wipe under-reported itself (false positive).
            var leftover = 0
            var readable = true
            for dir in nukeSkeletonDirs {
                let dirPath = "\(app.path)/\(dir)"
                if nukePathIsAbsent(dirPath) { continue }
                if let items = nukeListDir(dirPath, fm) {
                    leftover += items.count
                } else {
                    readable = false
                }
            }
            if let top = nukeListDir(app.path, fm) {
                for entry in top where !nukeEssentialNames.contains(entry) && !nukeSkeletonDirs.contains(entry) { leftover += 1 }
            } else if !nukePathIsAbsent(app.path) {
                readable = false
            }
            let uuidName = app.path.split(separator: "/").suffix(1).first.map(String.init) ?? "?"
            if !readable {
                allContainersVerified = false
                errors.append("container: verification unreadable for \(app.info)")
                nlog("verify containers \(uuidName): FAIL (one or more paths unreadable)")
            } else {
                nlog("verify containers \(uuidName): \(leftover == 0 ? "PASS (0 leftovers)" : "WARN (\(leftover) leftover item(s))")")
                if leftover != 0 {
                    allContainersVerified = false
                    errors.append("container: \(leftover) leftover item(s) in \(app.info)")
                }
            }
            // The container root, its registration plist, and the kept
            // skeleton dirs survive every wipe — App Group roots were never
            // stamped at all before. Rotate the whole remaining tree so
            // nothing stat-able predates this nuke.
            let birth = nukeRotateBirthTree(app.path, fm: fm, now: birthNow, label: app.info)
            birthSet += birth.set
            birthFailed += birth.failed
        }
        nlog("containers: birth-time rotated \(birthSet) entr(yes), \(birthFailed) failed across \(matched.count) container(s)")
        nukeTrace("CONTAINERS_TIMING scan_ms=\(scanAllMS) wipe_ms=\(Int((CFAbsoluteTimeGetCurrent() - wipeT0) * 1000)) matched=\(matched.count) items=\(totalItems)")
        return (matched.count, totalItems,
                (appMatches + pluginMatches).map { $0.info }, (groupMatches + systemGroupMatches).map { $0.info },
                groupsScanned, allContainersVerified)
    }

    // Shared state for one parallel delete run (mirrors the save engine).
    private final class NukeDeleteRun {
        // 50 lanes per LO; GCD's worker pool is the real ceiling anyway.
        let slots = DispatchSemaphore(value: 50)
        let group = DispatchGroup()
        let queue = DispatchQueue(label: "gecko.nuke.delete", qos: .userInitiated, attributes: .concurrent)
        let lock = NSLock()
        var removed = 0
        var vanished = 0
        var failed: [(path: String, reason: String)] = []
    }

    // Parallel native delete of one path. Plain fm.removeItem ONLY — never
    // vfs_*/DarkSword/logger per item. Only ENOENT/ENOTDIR counts as
    // vanished; lookup denials and I/O failures enter the serial escalation.
    private func nukeDeleteNative(_ path: String, run: NukeDeleteRun) {
        var st = stat()
        var statOK = lstat(path, &st) == 0
        if !statOK {
            usleep(1000) // transient retry, same as the save engine
            statOK = lstat(path, &st) == 0
        }
        guard statOK else {
            let code = errno
            run.lock.lock()
            if code == ENOENT || code == ENOTDIR {
                run.vanished += 1
            } else {
                run.failed.append((path, "lstat errno \(code)"))
            }
            run.lock.unlock()
            return
        }
        run.slots.wait()
        var why = ""
        let ok: Bool
        do {
            try FileManager.default.removeItem(atPath: path)
            ok = true
        } catch {
            why = "cocoa \((error as NSError).code)"
            ok = false
        }
        run.slots.signal()
        run.lock.lock()
        if ok { run.removed += 1 } else { run.failed.append((path, why)) }
        run.lock.unlock()
    }

    // List a directory's entries: FileManager first, privileged VFS fallback.
    private func nukeListDir(_ path: String, _ fm: FileManager) -> [String]? {
        if let items = try? fm.contentsOfDirectory(atPath: path) { return items }
        if let entries = mgr.vfslistdir(path: path) { return entries.map { $0.name } }
        return nil
    }

    // A missing optional skeleton directory is a verified empty directory for
    // wipe purposes. Preserve every other lstat error as unreadable so access
    // failures cannot be mistaken for successful deletion.
    private func nukePathIsAbsent(_ path: String) -> Bool {
        var st = stat()
        if lstat(path, &st) == 0 { return false }
        let code = errno
        return code == ENOENT || code == ENOTDIR
    }

    // Remove one path with escalation: plain FileManager first (once the
    // tree is opened, nearly everything deletes this way — skipping the
    // warmpath + vnode-patch storm per file is the difference between
    // seconds and a quarter-million syscalls), then vnode perms ->
    // immutable bsdflags -> FileManager -> chown to mobile -> FileManager
    // -> manual bottom-up delete. Returns true if gone; anything still
    // standing after all that gets reported as kept.
    private func nukeRemoveItem(_ path: String, _ fm: FileManager) -> Bool {
        if (try? fm.removeItem(atPath: path)) != nil { return true }
        vfs_make_accessible(path, true)
        var flags: UInt32 = 0
        if vfs_get_bsdflags(path, &flags) == 0, flags != 0 {
            _ = vfs_set_bsdflags(path, 0)
        }
        if (try? fm.removeItem(atPath: path)) != nil { return true }
        _ = mgr.apfsown(path: path, uid: 501, gid: 501)
        if (try? fm.removeItem(atPath: path)) != nil { return true }
        return nukeDeleteDeep(path, fm)
    }

    // Pre-open a container tree for deletion: make EVERY directory
    // accessible (vnode uid/mode + sandbox grant through the vfs layer) and
    // clear immutable flags on files. Unlinking a file checks the PARENT
    // dir's write permission at every level, so touching only the top item
    // leaves nested trees undeletable — the common nuke failure. lstat is
    // used throughout so symlinks are never followed.
    @discardableResult
    private func nukeOpenTree(_ path: String, _ fm: FileManager, depth: Int = 0) -> Int {
        if depth > 12 { return 0 }
        var st = stat()
        guard lstat(path, &st) == 0, (st.st_mode & S_IFMT) == S_IFDIR else { return 0 }
        vfs_make_accessible(path, true)
        // Directories can carry immutable flags too — a flagged dir refuses
        // rmdir no matter the perms. Clear flags on dirs AND files.
        var dflags: UInt32 = 0
        if vfs_get_bsdflags(path, &dflags) == 0, dflags != 0 {
            _ = vfs_set_bsdflags(path, 0)
        }
        var opened = 1
        guard let items = nukeListDir(path, fm) else { return opened }
        for item in items {
            let p = "\(path)/\(item)"
            var cst = stat()
            guard lstat(p, &cst) == 0 else { continue }
            let type = cst.st_mode & S_IFMT
            if type == S_IFDIR {
                opened += nukeOpenTree(p, fm, depth: depth + 1)
            } else {
                var flags: UInt32 = 0
                if vfs_get_bsdflags(p, &flags) == 0, flags != 0 {
                    _ = vfs_set_bsdflags(p, 0)
                }
            }
        }
        return opened
    }

    // Bottom-up manual delete (final fallback): unlink files/symlinks,
    // rmdir directories, children before parent. An lstat failure is a real
    // failure (NOT "already gone") — masking it as success leaves children
    // behind and the parent's rmdir then dies ENOTEMPTY.
    private func nukeDeleteDeep(_ path: String, _ fm: FileManager) -> Bool {
        var st = stat()
        guard lstat(path, &st) == 0 else { return false }
        if (st.st_mode & S_IFMT) == S_IFDIR {
            if let items = nukeListDir(path, fm) {
                for item in items {
                    _ = nukeDeleteDeep("\(path)/\(item)", fm)
                }
            }
            if rmdir(path) == 0 { return true }
        } else {
            if unlink(path) == 0 { return true }
        }
        // One last chance: re-open perms + clear flags, retry once.
        vfs_make_accessible(path, true)
        var flags: UInt32 = 0
        if vfs_get_bsdflags(path, &flags) == 0, flags != 0 {
            _ = vfs_set_bsdflags(path, 0)
        }
        if (st.st_mode & S_IFMT) == S_IFDIR {
            return rmdir(path) == 0
        }
        return unlink(path) == 0
    }

    // MARK: - Nuke system wipes (phases 5-10)

    // Empty a registered system-store root but keep the root itself. This is
    // deliberately global: opaque filenames and aggregate databases cannot be
    // attributed reliably to one bundle, so selective matching can leave state.
    // leftover == -1 means an existing root could not be read after escalation.
    private func nukeWipeDirContents(
        root: String, label: String, fm: FileManager
    ) -> (matched: Int, removed: Int, leftover: Int) {
        let candidates: [String]
        if root.hasPrefix("/private/var/") {
            candidates = [root, String(root.dropFirst("/private".count))]
        } else if root.hasPrefix("/var/") {
            candidates = [root, "/private" + root]
        } else {
            candidates = [root]
        }
        var resolvedRoot: String?
        var lookupFailures: [(String, Int32)] = []
        var st = stat()
        for candidate in candidates {
            if stat(candidate, &st) == 0 {
                resolvedRoot = candidate
                break
            }
            var code = errno
            if code != ENOENT && code != ENOTDIR {
                _ = vfs_make_accessible(candidate, true)
                if stat(candidate, &st) == 0 {
                    resolvedRoot = candidate
                    break
                }
                code = errno
                if code != ENOENT && code != ENOTDIR {
                    lookupFailures.append((candidate, code))
                }
            }
        }
        guard let resolvedRoot else {
            if !lookupFailures.isEmpty {
                // A root the sandbox itself denies (the Safari/TCC trees) can
                // never be wiped from this process: that is a policy wall, not
                // a wipe failure, so it must not bind the verdict.
                if lookupFailures.allSatisfy({ $0.1 == EPERM || $0.1 == EACCES }) {
                    nlog("\(label): DENIED (sandbox errno=\(lookupFailures[0].1)) — non-binding")
                    return (0, 0, 0)
                }
                let detail = lookupFailures
                    .map { "\($0.0) errno=\($0.1)" }
                    .joined(separator: ", ")
                nlog("\(label): root lookup failed (\(detail))")
                return (0, 0, -1)
            }
            nlog("\(label): \(root) absent — nothing to do")
            return (0, 0, 0)
        }
        vfs_make_accessible(resolvedRoot, true)
        var entries = nukeListDir(resolvedRoot, fm)
        if entries == nil {
            _ = nukeOpenTree(resolvedRoot, fm)
            entries = nukeListDir(resolvedRoot, fm)
        }
        guard let entries else {
            nlog("\(label): cannot list \(resolvedRoot) — FAILED")
            return (0, 0, -1)
        }
        nlog("\(label): removing all \(entries.count) entrie(s) from \(resolvedRoot)")
        // Native pass in parallel — per-entry deletes are independent. The
        // privileged escalation ladder (recursive open / flag clearing)
        // stays serial afterwards so it runs exactly once per refusal, same
        // ladder as before, and the log order per entry is preserved.
        var nativeOK = [Bool](repeating: false, count: entries.count)
        nativeOK.withUnsafeMutableBufferPointer { buffer in
            DispatchQueue.concurrentPerform(iterations: entries.count) { i in
                buffer[i] = (try? fm.removeItem(atPath: "\(resolvedRoot)/\(entries[i])")) != nil
            }
        }
        var removed = 0
        var refusals: [Int] = []
        for (i, entry) in entries.enumerated() {
            if nativeOK[i] {
                removed += 1
                nlog("\(label): removed \(entry)")
            } else {
                refusals.append(i)
            }
        }
        for i in refusals {
            let entry = entries[i]
            let path = "\(resolvedRoot)/\(entry)"
            // Most app-owned and shared-store entries delete natively. Only a
            // refusal pays for the privileged recursive open/flag-clearing
            // pass; the final state and fallback ladder remain identical.
            _ = nukeOpenTree(path, fm)
            if nukeRemoveItem(path, fm) {
                removed += 1
                nlog("\(label): removed \(entry) after escalation")
            } else {
                nlog("\(label): KEPT \(entry)")
            }
        }
        guard let after = nukeListDir(resolvedRoot, fm) else {
            nlog("verify \(label): FAIL (root unreadable after wipe)")
            return (entries.count, removed, -1)
        }
        let leftover = after.count
        nlog("verify \(label): \(leftover == 0 ? "PASS (root empty)" : "FAIL (\(leftover) remain)")")
        if leftover == 0 {
            // The emptied root dir itself survives with its original birth
            // second — stamp it so no wiped store keeps a pre-nuke date.
            _ = nukeRotateBirthTree(
                resolvedRoot, fm: fm, now: Int64(Date().timeIntervalSince1970), label: label
            )
        }
        return (entries.count, removed, leftover)
    }

    // Recursive birth-time rotation for one surviving tree. The original
    // fingerprint phase stamped only container roots: the App Group roots, the
    // preserved registration plists, the kept skeleton subdirs, and everything
    // inside the .app bundle kept the original install second — all stat-able
    // by the app. Directories are the surface (wiped files are reborn with
    // fresh dates); registration metadata plists are the one file family that
    // outlives every wipe, so they are stamped explicitly and any date-valued
    // field inside them is logged read-only for the install_date hunt.
    // Symlinks are skipped — setattrlist would follow them and stamp the
    // target. vfs_set_creation_time owns the sandbox grant, the installd
    // ownership widening, nsec randomization, and the mtime jitter internally.
    private func nukeRotateBirthTree(
        _ root: String, fm: FileManager, now: Int64, label: String
    ) -> (set: Int, failed: Int) {
        var setCount = 0
        var failedCount = 0

        func logDateFields(_ path: String) {
            var dict = NSDictionary(contentsOfFile: path) as? [String: Any]
            if dict == nil {
                _ = vfs_make_accessible(path, false)
                dict = NSDictionary(contentsOfFile: path) as? [String: Any]
            }
            guard let dict else { return }
            for (key, value) in dict
            where key.lowercased().contains("date") || key.lowercased().contains("created") {
                nlog("birth-time: \(path) carries \(key)=\(value)")
            }
        }

        // Phase A — serial walk to collect all stampable paths. Enumeration
        // is native readdir (cheap); it's the per-path kernel work in the
        // old inline stamp() that made this walk expensive.
        var stampPaths: [String] = []
        var plistPaths: [String] = []
        func walk(_ dir: String, depth: Int) {
            guard depth <= 16 else {
                nlog("birth-time: depth cap hit at \(dir) — subtree skipped")
                return
            }
            stampPaths.append(dir)
            var entries = nukeListDir(dir, fm)
            if entries == nil && !nukePathIsAbsent(dir) {
                _ = vfs_make_accessible(dir, false)
                entries = nukeListDir(dir, fm)
            }
            guard let entries else {
                if !nukePathIsAbsent(dir) {
                    failedCount += 1
                    nlog("birth-time: cannot enumerate \(dir)")
                }
                return
            }
            for entry in entries {
                let full = "\(dir)/\(entry)"
                var st = stat()
                guard lstat(full, &st) == 0 else { continue }
                if (st.st_mode & S_IFMT) == S_IFDIR {
                    walk(full, depth: depth + 1)
                } else if (st.st_mode & S_IFMT) == S_IFREG
                    && entry.lowercased().contains("metadata.plist") {
                    stampPaths.append(full)
                    plistPaths.append(full)
                }
            }
        }
        walk(root, depth: 0)

        // Phase B — parallel native stamping: setattrlist directly, no
        // kernel R/W pre-check. Mobile-owned paths (~99%) succeed in
        // microseconds; refusals are collected for phase C.
        var nativeOK = [Bool](repeating: false, count: stampPaths.count)
        nativeOK.withUnsafeMutableBufferPointer { buffer in
            DispatchQueue.concurrentPerform(iterations: stampPaths.count) { i in
                let path = stampPaths[i]
                let rc = vfs_set_creation_time_native(path, now)
                guard rc == 0 else { return }
                var st = stat()
                if stat(path, &st) == 0
                    && abs(Int64(st.st_birthtimespec.tv_sec) - now) <= 1 {
                    buffer[i] = true
                }
            }
        }

        // Phase C — serial escalation for refusals: the full kernel path
        // (vfs_make_accessible: sandbox grant + vnode resolve + inode widen,
        // then setattrlist). Handles installd-owned paths; typically one
        // metadata plist per container (~50ms each).
        for (i, path) in stampPaths.enumerated() where !nativeOK[i] {
            let rc = vfs_set_creation_time(path, now)
            var st = stat()
            if rc == 0 && stat(path, &st) == 0
                && abs(Int64(st.st_birthtimespec.tv_sec) - now) <= 1 {
                setCount += 1
            } else {
                failedCount += 1
                nlog("birth-time: FAILED for \(path) (rc=\(rc))")
            }
        }
        setCount += nativeOK.filter { $0 }.count

        // metadata plist inspection (few files, serial)
        for path in plistPaths {
            logDateFields(path)
        }

        nlog("birth-time: \(label) — \(setCount) entr(yes) rotated to now, \(failedCount) failed (native=\(nativeOK.filter { $0 }.count) escalated=\(stampPaths.count - nativeOK.filter { $0 }.count))")
        return (setCount, failedCount)
    }

    // Phase 2b/2c — install fingerprint. Two parts:
    //   • iTunesMetadata.plist in the BUNDLE container records the purchasing
    //     Apple ID and download dates — delete it.
    //   • The directories' APFS birth times ARE the "install date" every SDK
    //     reads (AppsFlyer's install_date/UID prefix was traced to the data
    //     container's birth second). Rotation is RECURSIVE over every
    //     nuke-related tree — bundle container + .app here, data/plugin/App
    //     Group containers inside nukeContainers, emptied store roots inside
    //     nukeWipeDirContents — so no surviving directory or registration
    //     plist keeps a stat-able pre-nuke date.
    private func nukeITunesMetadata(
        _ bundleIdentifiers: Set<String>,
        errors: inout [String]
    ) -> (found: Int, deleted: Int, timesSet: Int, timesFailed: Int, ok: Bool) {
        let fm = FileManager.default
        let wanted = Set(bundleIdentifiers.map { $0.lowercased() })
        var found = 0
        var deleted = 0
        var timesSet = 0
        var timesFailed = 0
        var ok = true

        func readInfoPlist(_ path: String) -> NSDictionary? {
            if let info = NSDictionary(contentsOfFile: path) { return info }
            guard vfs_make_accessible(path, false) == 0 else { return nil }
            return NSDictionary(contentsOfFile: path)
        }

        let now = Int64(Date().timeIntervalSince1970)

        var handledBundleIDs = Set<String>()
        let roots = [
            "/private/var/containers/Bundle/Application",
            "/var/containers/Bundle/Application",
        ]
        rootLoop: for root in roots {
            guard let uuids = nukeListDir(root, fm) else { continue }
            var enumeratedAny = false
            for uuid in uuids {
                let containerDir = "\(root)/\(uuid)"
                guard let entries = nukeListDir(containerDir, fm),
                      let appName = entries.first(where: { $0.hasSuffix(".app") })
                else { continue }
                let infoPath = "\(containerDir)/\(appName)/Info.plist"
                guard let info = readInfoPlist(infoPath),
                      let bundleID = info["CFBundleIdentifier"] as? String,
                      wanted.contains(bundleID.lowercased())
                else { continue }
                enumeratedAny = true
                guard handledBundleIDs.insert(bundleID.lowercased()).inserted else { continue }

                let metaPath = "\(containerDir)/iTunesMetadata.plist"
                var st = stat()
                guard stat(metaPath, &st) == 0 else {
                    nlog("itunes-metadata: absent for \(bundleID) — nothing to do")
                    continue
                }
                found += 1
                // Unlink permission lives on the PARENT directory, and the
                // bundle container dir is installd-owned 0755 — patch its
                // inode like the data-container trees, or no amount of file
                // ownership helps. App Store files can also carry UF_IMMUTABLE
                // (observed flags 0x1); once we own both ends, the plain
                // syscall clears it without needing a name-cache vnode.
                _ = vfs_make_accessible(containerDir, true)
                _ = vfs_make_accessible(metaPath, true)
                _ = chflags(metaPath, 0)
                if nukeRemoveItem(metaPath, fm), stat(metaPath, &st) != 0 {
                    deleted += 1
                    nlog("itunes-metadata: deleted for \(bundleID)")
                } else {
                    ok = false
                    errors.append("itunes-metadata: deletion failed for \(bundleID)")
                    nlog("itunes-metadata: FAILED to delete for \(bundleID)")
                }

                // Recursive: the bundle container, the .app bundle, and every
                // subdirectory installd extracted at install time — all of
                // them carry the install second as their birth time.
                let birth = nukeRotateBirthTree(
                    containerDir, fm: fm, now: now, label: "bundle container (\(bundleID))"
                )
                timesSet += birth.set
                timesFailed += birth.failed
            }
            if enumeratedAny { break rootLoop } // remaining roots are path aliases
        }
        if found == 0 {
            nlog("itunes-metadata: no bundle containers matched \(wanted.sorted())")
        }

        // Data/plugin/App Group containers are stamped inside nukeContainers
        // right after their wipe — same matching, one source of truth, and it
        // covers the group containers this loop never touched.
        return (found, deleted, timesSet, timesFailed, ok)
    }

    // Phase 5 — app-switcher snapshot cards. These freeze real UI (chats,
    // names, photos) into PNGs that outlive the app itself.
    private func nukeSplashBoard(errors: inout [String]) -> (removed: Int, ok: Bool) {
        let root = "/private/var/mobile/Library/SplashBoard/Snapshots"
        _ = nukeFlushDaemon("splashboardd")
        usleep(100_000)
        let sweep = nukeWipeDirContents(root: root, label: "splashboard", fm: FileManager.default)
        let ok = sweep.leftover == 0
        if !ok { errors.append("splashboard: full wipe incomplete") }
        return (sweep.removed, ok)
    }

    // Phase 6 — notification grants history + delivered/scheduled text.
    private func nukeUserNotifications(errors: inout [String]) -> (removed: Int, ok: Bool) {
        let root = "/private/var/mobile/Library/UserNotifications"
        // usernoted caches the delivered/scheduled sets in RAM — kill it or it
        // rewrites the store after the wipe (same disease as cfprefsd).
        _ = nukeFlushDaemon("usernoted")
        usleep(100_000)
        let sweep = nukeWipeDirContents(root: root, label: "notifications", fm: FileManager.default)
        let ok = sweep.leftover == 0
        if !ok { errors.append("notifications: full wipe incomplete") }
        return (sweep.removed, ok)
    }

    // Phase 7 — per-app APNs state (push tokens tie the device to the account).
    private func nukePushStore(
        errors: inout [String],
        reloadApsd: Bool = false
    ) -> (removed: Int, apnDeleted: Int, ok: Bool) {
        let root = "/private/var/mobile/Library/SpringBoard/PushStore"
        let sweep = nukeWipeDirContents(root: root, label: "pushstore", fm: FileManager.default)
        // Per-topic token rows live in the keychain under com.apple.apsd —
        // purge the whole group so the next registration mints fresh tokens
        // (MITM-proven on-device). The Nuke transaction defers apsd/securityd
        // invalidation to the single shared launchd batch after every store is
        // committed. Profiles archive their own rows and restore them on switch,
        // so accounts never share a token on the app's backend.
        var apnErrors: [String] = []
        let apnPurge = purgeAPNKeychainRows(errors: &apnErrors, reloadApsd: reloadApsd)
        let apnSummary = apnPurge.report.split(separator: "\n")
            .filter { $0.hasPrefix("[apn-purge]") }
            .joined(separator: " | ")
        nlog("phase apn purge: \(apnSummary)")
        for e in apnErrors { errors.append("apn purge: \(e)") }
        let ok = sweep.leftover == 0 && apnErrors.isEmpty
        if !ok { errors.append("pushstore: full wipe incomplete") }
        return (sweep.removed, apnPurge.deleted, ok)
    }

    // Phase 8 — full shared Safari/WebKit reset. Federated login can live under
    // unrelated provider domains or WebKit local state, so clear the complete
    // shared stores instead of trying to infer domains from the target app.
    private func nukeSafariWebState(errors: inout [String]) -> (removed: Int, ok: Bool) {
        let fm = FileManager.default
        let safariT0 = CFAbsoluteTimeGetCurrent()
        _ = nukeKillTargetProcs(["mobilesafari", "safariviewservice", "webkit.networking", "webkit.webcontent", "cookied"])
        _ = nukeFlushDaemon("cookied")
        let safariKillMS = Int((CFAbsoluteTimeGetCurrent() - safariT0) * 1000)

        let roots = [
            ("/private/var/mobile/Library/Cookies", "safari-cookies"),
            ("/private/var/mobile/Library/WebKit", "safari-webkit"),
            ("/private/var/mobile/Library/Safari", "safari-library"),
            ("/private/var/mobile/Library/HTTPStorages", "safari-http-storages"),
            ("/private/var/mobile/Library/SafariSafeBrowsing", "safari-safe-browsing"),
            ("/private/var/mobile/Library/Caches/com.apple.mobilesafari", "safari-cache"),
            ("/private/var/mobile/Library/Caches/com.apple.SafariViewService", "safari-view-service-cache"),
            ("/private/var/mobile/Library/Caches/com.apple.WebKit.Networking", "webkit-networking-cache"),
        ]
        var removed = 0
        var ok = true
        let rootsT0 = CFAbsoluteTimeGetCurrent()
        for (root, label) in roots {
            let rootT0 = CFAbsoluteTimeGetCurrent()
            let result = nukeWipeDirContents(root: root, label: label, fm: fm)
            nukeTrace("SAFARI_TIMING root=\(label) ms=\(Int((CFAbsoluteTimeGetCurrent() - rootT0) * 1000)) removed=\(result.removed)")
            removed += result.removed
            if result.leftover != 0 {
                errors.append("\(label): full wipe incomplete")
                ok = false
            }
        }
        let rootsMS = Int((CFAbsoluteTimeGetCurrent() - rootsT0) * 1000)
        let safariSelectors = [
            "com.apple.mobilesafari", "mobilesafari", "safariviewservice",
            "safari", "webkit", "com.apple.webapp",
        ]
        let containersT0 = CFAbsoluteTimeGetCurrent()
        let firstContainers = nukeContainers(
            safariSelectors,
            appIdentifiers: ["com.apple.mobilesafari", "com.apple.SafariViewService"],
            groupIdentifiers: [],
            includeSystemGroups: true,
            errors: &errors
        )
        let containersMS = Int((CFAbsoluteTimeGetCurrent() - containersT0) * 1000)
        nukeTrace("SAFARI_TIMING total kills_ms=\(safariKillMS) roots_ms=\(rootsMS) containers_ms=\(containersMS)")
        removed += firstContainers.items
        if !firstContainers.verified { ok = false }

        // The pipeline invokes this function again after the shared protected
        // daemon barrier. That second call is the settled pass and is reported
        // separately as regenerated state.
        return (removed, ok)
    }

    // Phase 9 — system pasteboard. Copied tokens/messages outlive the app.
    // UIPasteboard belongs on the main thread; nukeApp runs on a background
    // queue, so a sync hop is safe (no deadlock from off-main).
    private func nukePasteboard() -> (cleared: Bool, ok: Bool) {
        DispatchQueue.main.sync {
            let pb = UIPasteboard.general
            let before = pb.numberOfItems
            pb.items = []
            let empty = pb.numberOfItems == 0 && !pb.hasStrings && !pb.hasImages && !pb.hasURLs
            nlog("pasteboard: cleared \(before) item(s) from the general board")
            nlog("verify pasteboard: \(empty ? "PASS (board empty)" : "FAIL (board still holds data)")")
            return (true, empty)
        }
    }

    // Phase 10 — TCC reset: permissions (photos, location, notifications…)
    // back to Not Determined. Killing tccd + locationd first keeps their RAM
    // caches from rewriting the rows after the DELETEs.
    private func nukeTCCReset(_ keywords: [String], errors: inout [String]) -> (deleted: Int, ok: Bool) {
        if ProfileEngine.tccHandlingDisabled {
            nlog("tcc: handling disabled for now — reset skipped (non-binding)")
            return (0, true)
        }

        // Primary path: RemoteCall into tccd's own process context, calling
        // SQLite functions that tccd has linked (dyld shared cache = same
        // addresses). This bypasses gecko's sandbox entirely and respects
        // tccd's own database locking. The launchd batch later bounces tccd
        // so it re-reads the modified database fresh.
        var patterns: [String] = []
        for kw in keywords where !kw.isEmpty {
            patterns.append("%\(kw)%")
        }
        if !patterns.isEmpty {
            // Build the scoped DELETE directly — simpler than marshaling a
            // C string array across the bridge
            let clauses = patterns
                .map { $0.replacingOccurrences(of: "'", with: "''") }
                .map { "client LIKE '\($0)'" }
                .joined(separator: " OR ")
            let sql = "DELETE FROM access WHERE \(clauses);"
            let rc = rc_tcc_exec_sql(sql)
            if rc == 0 {
                nlog("tcc: deleted via tccd RemoteCall (\(keywords.count) pattern(s))")
                return (keywords.count, true)
            }
            if rc > 0 {
                nlog("tcc: tccd RemoteCall exec failed rc=\(rc) (SQLite error)")
                errors.append("tcc: tccd RemoteCall SQLite error rc=\(rc)")
                return (0, false)
            }
            // Negative = session/transport failure — fall through to the
            // legacy direct-access path as a best-effort fallback
            nlog("tcc: tccd RemoteCall session failed rc=\(rc) — trying direct access")
        }

        // Legacy fallback: direct database access through vfs_make_accessible
        // (works when the sandbox allows it, which it currently does not —
        // this path is kept for the day the sandbox escape covers TCC paths)
        let candidates = [
            "/private/var/mobile/Library/TCC/TCC.db",
            "/var/mobile/Library/TCC/TCC.db",
        ]
        var dbPath: String?
        var lookupFailures: [(String, Int32)] = []
        var st = stat()
        for candidate in candidates {
            if stat(candidate, &st) == 0 {
                dbPath = candidate
                break
            }
            var code = errno
            if code != ENOENT && code != ENOTDIR {
                _ = vfs_make_accessible(candidate, true)
                if stat(candidate, &st) == 0 {
                    dbPath = candidate
                    break
                }
                code = errno
                if code != ENOENT && code != ENOTDIR {
                    lookupFailures.append((candidate, code))
                }
            }
        }
        guard let dbPath else {
            if !lookupFailures.isEmpty {
                let detail = lookupFailures.map { "\($0.0) errno=\($0.1)" }.joined(separator: ", ")
                errors.append("tcc: database lookup failed (\(detail))")
                nlog("tcc: TCC.db lookup FAILED (\(detail))")
                return (0, false)
            }
            nlog("tcc: TCC.db is absent — nothing to do")
            return (0, true)
        }
        vfs_make_accessible(dbPath, true)
        for daemon in ["tccd", "locationd"] {
            _ = nukeFlushDaemon(daemon)
            usleep(150_000)
        }

        var db: OpaquePointer?
        // READWRITE, NOT immutable — fresh grants can live only in the -wal
        // (same reasoning as the keychain sweep). vfs_make_accessible already
        // patched the -wal/-shm siblings.
        let rc = sqlite3_open_v2(dbPath, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX, nil)
        guard rc == SQLITE_OK, db != nil else {
            errors.append("tcc: open failed rc=\(rc)")
            if db != nil { sqlite3_close(db) }
            return (0, false)
        }
        sqlite3_busy_timeout(db, 8000)
        defer { sqlite3_close(db) }
        let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

        guard sqlite3_exec(db, "BEGIN IMMEDIATE", nil, nil, nil) == SQLITE_OK else {
            errors.append("tcc: BEGIN IMMEDIATE failed rc=\(sqlite3_errcode(db))")
            return (0, false)
        }
        var total = 0
        var mutationOK = true
        for table in ["access", "clientversions"] {
            // schema guard: only touch tables that actually carry a client
            // column on this iOS build — never guess at system schemas.
            guard nukeTableHasColumn(db, table: table, column: "client") else {
                nlog("tcc: table \(table) has no client column — skipped")
                continue
            }
            for keyword in keywords {
                let sql = "DELETE FROM \"\(table)\" WHERE \"client\" LIKE ? COLLATE NOCASE"
                var stmt: OpaquePointer?
                if sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK {
                    let pattern = "%\(keyword)%"
                    sqlite3_bind_text(stmt, 1, pattern, -1, transient)
                    if sqlite3_step(stmt) == SQLITE_DONE {
                        let n = Int(sqlite3_changes(db))
                        total += n
                        if n > 0 { nlog("tcc: \(table): deleted \(n) row(s) for '\(keyword)'") }
                    } else {
                        nlog("tcc: \(table): delete step failed for '\(keyword)' rc=\(sqlite3_errcode(db))")
                        mutationOK = false
                    }
                } else {
                    mutationOK = false
                    nlog("tcc: \(table): delete prepare failed for '\(keyword)' rc=\(sqlite3_errcode(db))")
                }
                sqlite3_finalize(stmt)
            }
        }
        if !mutationOK {
            sqlite3_exec(db, "ROLLBACK", nil, nil, nil)
            errors.append("tcc: one or more DELETE statements failed; transaction rolled back")
            return (0, false)
        }
        guard sqlite3_exec(db, "COMMIT", nil, nil, nil) == SQLITE_OK else {
            sqlite3_exec(db, "ROLLBACK", nil, nil, nil)
            errors.append("tcc: COMMIT failed rc=\(sqlite3_errcode(db))")
            return (0, false)
        }
        guard sqlite3_exec(db, "PRAGMA wal_checkpoint(TRUNCATE)", nil, nil, nil) == SQLITE_OK else {
            errors.append("tcc: WAL checkpoint failed rc=\(sqlite3_errcode(db))")
            return (total, false)
        }

        // verify: zero client rows remain for any keyword
        var residual = 0
        if nukeTableHasColumn(db, table: "access", column: "client") {
            for keyword in keywords {
                var stmt: OpaquePointer?
                let sql = "SELECT COUNT(*) FROM \"access\" WHERE \"client\" LIKE ? COLLATE NOCASE"
                if sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK {
                    let pattern = "%\(keyword)%"
                    sqlite3_bind_text(stmt, 1, pattern, -1, transient)
                    if sqlite3_step(stmt) == SQLITE_ROW { residual += Int(sqlite3_column_int(stmt, 0)) }
                }
                sqlite3_finalize(stmt)
            }
        }
        nlog("verify tcc: \(residual == 0 ? "PASS (0 client rows)" : "FAIL (\(residual) rows remain)")")
        if residual > 0 { errors.append("tcc: \(residual) access row(s) survived") }
        return (total, residual == 0)
    }

    // True if `table` exists and carries a column named `column`.
    private func nukeTableHasColumn(_ db: OpaquePointer?, table: String, column: String) -> Bool {
        var stmt: OpaquePointer?
        // table is a hardcoded constant at every call site — no injection risk
        guard sqlite3_prepare_v2(db, "PRAGMA table_info(\(table))", -1, &stmt, nil) == SQLITE_OK else { return false }
        defer { sqlite3_finalize(stmt) }
        while sqlite3_step(stmt) == SQLITE_ROW {
            if let cstr = sqlite3_column_text(stmt, 1), String(cString: cstr) == column { return true }
        }
        return false
    }

    // Reader/writer for Apple's .binarycookies v1 format: "cook" magic,
    // big-endian page table, then little-endian pages of verbatim records.
    // Kept records are copied byte-for-byte so the filtered rebuild stays
    // valid; only the page table is recomputed.
    private struct BinaryCookieJar {
        struct Record {
            let domain: String
            let raw: [UInt8]
        }
        let records: [Record]

        private static func be32(_ b: [UInt8], _ o: Int) -> UInt32 {
            (UInt32(b[o]) << 24) | (UInt32(b[o + 1]) << 16) | (UInt32(b[o + 2]) << 8) | UInt32(b[o + 3])
        }
        private static func le32(_ b: [UInt8], _ o: Int) -> UInt32 {
            UInt32(b[o]) | (UInt32(b[o + 1]) << 8) | (UInt32(b[o + 2]) << 16) | (UInt32(b[o + 3]) << 24)
        }

        init?(data: Data) {
            let b = [UInt8](data)
            guard b.count >= 8, b[0] == 0x63, b[1] == 0x6F, b[2] == 0x6F, b[3] == 0x6B else { return nil } // "cook"
            let numPages = Int(Self.be32(b, 4))
            guard numPages > 0, b.count >= 8 + 4 * numPages else { return nil }
            var pageSizes: [Int] = []
            for i in 0..<numPages { pageSizes.append(Int(Self.be32(b, 8 + 4 * i))) }
            var cursor = 8 + 4 * numPages
            var out: [Record] = []
            for ps in pageSizes {
                guard ps >= 12, cursor + ps <= b.count else { return nil }
                let page = cursor
                guard Self.le32(b, page) == 0x00000100 else { return nil }
                let n = Int(Self.le32(b, page + 4))
                guard 8 + 4 * n <= ps else { return nil }
                for i in 0..<n {
                    let off = Int(Self.le32(b, page + 8 + 4 * i))
                    guard off + 56 <= ps else { continue }
                    let rec = page + off
                    let size = Int(Self.le32(b, rec))
                    guard size >= 56, off + size <= ps else { continue }
                    // url field offset within the record: after size(4) +
                    // unknown(4) + flags(4) + unknown(4) = 16 bytes
                    let urlOff = Int(Self.le32(b, rec + 16))
                    var domain = ""
                    if urlOff > 0, urlOff < size {
                        var s = rec + urlOff
                        var chars: [UInt8] = []
                        while s < rec + size, b[s] != 0 { chars.append(b[s]); s += 1 }
                        domain = String(bytes: chars, encoding: .utf8) ?? ""
                    }
                    out.append(Record(domain: domain, raw: Array(b[rec..<rec + size])))
                }
                cursor += ps
            }
            self.records = out
        }

        // Rebuild a single-page jar from verbatim record bytes.
        static func build(records: [[UInt8]]) -> Data {
            var pageSize = 8 + 4 * records.count + 4
            for r in records { pageSize += r.count }
            var out: [UInt8] = [0x63, 0x6F, 0x6F, 0x6B] // "cook"
            out += [0, 0, 0, 1] // numPages = 1 (BE)
            out += [UInt8((pageSize >> 24) & 0xFF), UInt8((pageSize >> 16) & 0xFF),
                    UInt8((pageSize >> 8) & 0xFF), UInt8(pageSize & 0xFF)]
            out += [0x00, 0x01, 0x00, 0x00] // page header 0x100 (LE)
            let n = records.count
            out += [UInt8(n & 0xFF), UInt8((n >> 8) & 0xFF),
                    UInt8((n >> 16) & 0xFF), UInt8((n >> 24) & 0xFF)]
            var off = 8 + 4 * n
            for r in records {
                out += [UInt8(off & 0xFF), UInt8((off >> 8) & 0xFF),
                        UInt8((off >> 16) & 0xFF), UInt8((off >> 24) & 0xFF)]
                off += r.count
            }
            for r in records { out += r }
            out += [0, 0, 0, 0] // page trailer
            return Data(out)
        }
    }

    // Write only. Runtime invalidation is deliberately deferred until the IDFV
    // stores are also written so both cache owners can be stopped by one
    // checked launchd session.
    private func nukeSpoofDeviceIDs(newUUID1: String, newUUID2: String) -> (oldUUID1: String, oldUUID2: String, writeSucceeded: Bool) {
        do {
            let mg = try NSMutableDictionary(contentsOf: URL(fileURLWithPath: mgPath), error: ())
            guard let cacheExtra = mg["CacheExtra"] as? NSMutableDictionary else {
                return ("?", "?", false)
            }

            let oldUUID1 = cacheExtra["4qfpxrvLtWillIHpIsVgMA"] as? String ?? "unknown"
            let oldUUID2 = cacheExtra["qwXfFvH5jPXPxrny0XuGtQ"] as? String ?? "unknown"

            cacheExtra["4qfpxrvLtWillIHpIsVgMA"] = newUUID1
            cacheExtra["qwXfFvH5jPXPxrny0XuGtQ"] = newUUID2
            cacheExtra["xojWvSTQWT7Icy+xfVzjAQ"] = newUUID2

            let data = try PropertyListSerialization.data(fromPropertyList: mg, format: .binary, options: 0)
            let result = mgr.gecko_overwritefile(target: mgPath, data: data)

            if result.ok {
                globallogger.log("[nuke] MobileGestalt plist written: UUID1=\(newUUID1) UUID2=\(newUUID2)")
                return (oldUUID1, oldUUID2, true)
            } else {
                globallogger.log("[nuke] MobileGestalt overwrite failed: \(result.message)")
                return (oldUUID1, oldUUID2, false)
            }
        } catch {
            globallogger.log("[nuke] MobileGestalt read failed: \(error)")
            return ("?", "?", false)
        }
    }

    // MARK: - Nuke logging

    // One timestamped line per nuke action, mirrored to the debug log. Every
    // phase of a nuke narrates itself through this so a failure is always
    // traceable to an exact step, table, path, or process.
    private static var nukeT0 = Date()
    private static let nukeTraceLock = NSLock()
    private static var nukeTraceT0 = ProcessInfo.processInfo.systemUptime
    private static var nukeTraceSequence: UInt64 = 0
    private static let nukeTraceFileName = "gecko_nuke_reboot_trace.txt"

    // Per-nuke caches (reset at NUKE_WORKER start). Measured on 22H20: four
    // full container-family scans and repeated KRW proc walks dominated the
    // fixed cost of a nuke; these collapse them to one pass each.
    // name(lowercased) -> pids, from one kernel proc-list walk.
    private static var nukeProcNameCache: [String: [Int32]] = [:]
    // container root -> (path, resolved identifier or nil for skipped dirs)
    private static var nukeContainerScanCache: [String: (entries: [(path: String, identifier: String?)], scanOK: Bool)] = [:]
    // Persisted across boots AND reinstalls: root -> uuid -> identifier,
    // stored as JSON OUTSIDE the app container (rebuilds mint a fresh data
    // container and would wipe UserDefaults). Validated against a readdir
    // every scan, so new/uninstalled containers are still caught; known
    // UUIDs skip the per-directory plist read entirely. The rotation phase
    // keeps it current when we rename containers ourselves.
    private static let nukeContainerPersistPath = "/private/var/mobile/Library/gecko-container-map.json"

    private func nukePersistContainerCache() {
        var store: [String: [[String]]] = [:]
        for (root, data) in Self.nukeContainerScanCache {
            store[root] = data.entries.map { entry in
                [(entry.path as NSString).lastPathComponent, entry.identifier ?? ""]
            }
        }
        guard let payload = try? JSONSerialization.data(withJSONObject: store) else { return }
        // native first (post-escape the mobile Library is writable); kernel
        // vfs_write as fallback for installd-owned edge states
        do {
            try payload.write(to: URL(fileURLWithPath: Self.nukeContainerPersistPath))
        } catch {
            _ = payload.withUnsafeBytes { raw in
                vfs_write(Self.nukeContainerPersistPath,
                          raw.baseAddress?.assumingMemoryBound(to: Int8.self),
                          payload.count, 0)
            }
        }
    }

    private func nukeLoadPersistedContainerMap(for root: String) -> [String: String] {
        func mapFrom(_ data: Data) -> [String: String]? {
            guard let store = try? JSONSerialization.jsonObject(with: data) as? [String: [[String]]],
                  let rows = store[root] else { return nil }
            var map: [String: String] = [:]
            for row in rows where row.count == 2 {
                map[row[0]] = row[1]
            }
            return map
        }
        if let data = try? Data(contentsOf: URL(fileURLWithPath: Self.nukeContainerPersistPath)),
           let map = mapFrom(data) {
            return map
        }
        // kernel-vfs fallback read (sandbox-denied before the escape settles)
        var size = vfs_filesize(Self.nukeContainerPersistPath)
        if size <= 0 { size = vfs_read_filesize(Self.nukeContainerPersistPath) }
        if size > 0 && size < 4_000_000 {
            var buf = [UInt8](repeating: 0, count: Int(size))
            let got = vfs_read(Self.nukeContainerPersistPath, &buf, Int(size), 0)
            if got > 0, let map = mapFrom(Data(buf.prefix(Int(got)))) {
                return map
            }
        }
        return [:]
    }

    private func nukeResetCaches() {
        Self.nukeProcNameCache = [:]
        Self.nukeContainerScanCache = [:]
    }

    // One kernel walk fills the daemon-name cache used by nukeFindPid. Each
    // KRW walk costs seconds; the cache makes every lookup after the first
    // a dictionary hit plus a kill(pid,0) liveness probe.
    private func nukeRefreshProcCache() {
        var count: Int32 = 0
        guard let list = proclist("", &count), count > 0 else { return }
        var cache: [String: [Int32]] = [:]
        for i in 0..<Int(count) {
            let entry = list[i]
            let name = withUnsafePointer(to: entry.name) { ptr in
                ptr.withMemoryRebound(to: CChar.self, capacity: 32) { String(cString: $0) }
            }
            guard !name.isEmpty else { continue }
            cache[name.lowercased(), default: []].append(Int32(entry.pid))
        }
        free_proclist(list)
        Self.nukeProcNameCache = cache
    }

    private func nlog(_ msg: String) {
        let ms = Int(Date().timeIntervalSince(Self.nukeT0) * 1000)
        globallogger.log("[nuke +\(ms)ms] \(msg)")
    }

    // Separate crash breadcrumb channel. It deliberately bypasses Logger,
    // stdout, and stderr. Every record is synchronously pushed through fsync
    // and F_FULLFSYNC so a device reset leaves the last entered phase on disk.
    // UIFileSharingEnabled exposes this file under Files > On My iPhone > Gecko.
    private func nukeTrace(
        _ event: String,
        reset: Bool = false,
        pauseAfterMicros: useconds_t = 0
    ) {
        Self.nukeTraceLock.lock()
        if reset {
            Self.nukeTraceT0 = ProcessInfo.processInfo.systemUptime
            Self.nukeTraceSequence = 0
        }
        Self.nukeTraceSequence += 1
        let sequence = Self.nukeTraceSequence
        let elapsedMS = Int((ProcessInfo.processInfo.systemUptime - Self.nukeTraceT0) * 1000)
        let sequenceRaw = String(sequence)
        let elapsedRaw = String(elapsedMS)
        let sequenceText = String(repeating: "0", count: max(0, 4 - sequenceRaw.count)) + sequenceRaw
        let elapsedText = String(repeating: "0", count: max(0, 6 - elapsedRaw.count)) + elapsedRaw
        let wall = String(Date().timeIntervalSince1970)
        let line = "\(sequenceText) +\(elapsedText)ms wall=\(wall) \(event)\n"
        let documents = NSSearchPathForDirectoriesInDomains(.documentDirectory, .userDomainMask, true).first
            ?? (NSHomeDirectory() as NSString).appendingPathComponent("Documents")
        let path = (documents as NSString).appendingPathComponent(Self.nukeTraceFileName)
        let flags = O_WRONLY | O_CREAT | O_CLOEXEC | (reset ? O_TRUNC : O_APPEND)
        let fd = Darwin.open(path, flags, S_IRUSR | S_IWUSR)
        if fd >= 0 {
            let bytes = Array(line.utf8)
            bytes.withUnsafeBytes { raw in
                guard let base = raw.baseAddress else { return }
                var offset = 0
                while offset < raw.count {
                    let count = Darwin.write(fd, base.advanced(by: offset), raw.count - offset)
                    if count <= 0 { break }
                    offset += count
                }
            }
            _ = Darwin.fsync(fd)
            _ = Darwin.fcntl(fd, F_FULLFSYNC)
            Darwin.close(fd)
        }
        Self.nukeTraceLock.unlock()
        if pauseAfterMicros > 0 { usleep(pauseAfterMicros) }
    }

    // MARK: - Nuke console output / sharing

    private func nukeConsoleText(_ r: NukeResult) -> String {
        var lines: [String] = ["[nuke] === \(r.appName) ==="]
        if r.killedProcs.isEmpty {
            lines.append("[kill] none running")
        } else {
            for p in r.killedProcs { lines.append("[kill] \(p)") }
        }
        lines.append("[keychain] \(r.keychainDeleted) entries deleted")
        lines.append("[containers] \(r.containerItems) top-level entries from \(r.containersWiped) container(s)")
        if r.matchedContainers.isEmpty {
            lines.append("[containers] NONE MATCHED")
        } else {
            for c in r.matchedContainers { lines.append("[containers] \(c)") }
        }
        if r.appGroupMatches.isEmpty {
            lines.append("[appgroups] none matched (scanned \(r.appGroupsScanned))")
        } else {
            for g in r.appGroupMatches { lines.append("[appgroups] \(g)") }
        }
        lines.append("[gestalt] UUID1 \(r.oldUUID1) -> \(r.newUUID1)")
        lines.append("[gestalt] UUID2 \(r.oldUUID2) -> \(r.newUUID2)")
        lines.append("[gestalt plist] \(r.gestaltPlistVerified ? "WRITTEN+VERIFIED" : "FAILED")")
        if r.gestaltPlistVerified {
            lines.append("[gestalt runtime] \(r.gestaltRuntimeReady ? "READY" : "WARNING: CACHE NOT INVALIDATED (see separate IDFV status)")")
        }
        lines.append("[idfv] \(r.idfvOK ? "ROTATED+VERIFIED" : "FAILED")")
        lines.append("[idfa] -> \(r.newIDFA)")
        lines.append("[splashboard] initial \(r.sbRemoved - r.sbRegenerated), regenerated \(r.sbRegenerated), total operations \(r.sbRemoved)")
        lines.append("[notifications] initial \(r.unRemoved - r.unRegenerated), regenerated \(r.unRegenerated), total operations \(r.unRemoved)")
        lines.append("[pushstore] initial \(r.psRemoved - r.psRegenerated), regenerated \(r.psRegenerated), total operations \(r.psRemoved)")
        lines.append("[apn rows] initial \(r.apnRowsDeleted - r.apnRowsRegenerated), regenerated \(r.apnRowsRegenerated), total deleted \(r.apnRowsDeleted)")
        lines.append("[safari] initial \(r.ckRemoved - r.ckRegenerated), regenerated \(r.ckRegenerated), total operations \(r.ckRemoved) across shared roots and registered containers")
        lines.append("[pasteboard] \(r.pbOK ? "CLEARED+VERIFIED" : "FAILED")")
        lines.append("[tcc] initial \(r.tccDeleted - r.tccRegenerated), regenerated \(r.tccRegenerated), total deleted \(r.tccDeleted)")
        lines.append("[system] \(r.sysOK ? "ALL VERIFIED" : "SOME FAILED — see log")")
        for e in r.errors { lines.append("[err] \(e)") }
        lines.append("[nuke] done")
        return lines.joined(separator: "\n")
    }

    // Presents the system share sheet (AirDrop/Messages/Files) with text.
    private func shareText(_ text: String) {
        let av = UIActivityViewController(activityItems: [text], applicationActivities: nil)
        guard let scene = UIApplication.shared.connectedScenes.first as? UIWindowScene,
              let root = scene.windows.first?.rootViewController else { return }
        if let pop = av.popoverPresentationController {
            pop.sourceView = root.view
            pop.sourceRect = CGRect(x: root.view.bounds.midX, y: root.view.bounds.midY, width: 0, height: 0)
            pop.permittedArrowDirections = []
        }
        root.present(av, animated: true)
    }

    // MARK: - Nuke Helpers

    // Fast staging signal for daemon-backed stores. Root/_wireless jobs can
    // reject this uid-501 signal; every required protected survivor is captured
    // later and stopped in the workflow's one exit-proven launchd batch.
    @discardableResult
    private func nukeFlushDaemon(_ name: String) -> Bool {
        guard let pid = nukeFindPid(name) else {
            nlog("flush \(name): not running")
            return false
        }
        let ok = kill(pid, SIGKILL) == 0
        nlog("flush \(name)(\(pid)): \(ok ? "KILLED (direct)" : "DIRECT DENIED errno=\(errno) (shared protected-daemon batch owns exit proof)")")
        if ok {
            // the pid is gone; drop it so the next lookup walks fresh
            Self.nukeProcNameCache[name.lowercased()] = nil
            usleep(30_000)
        }
        return ok
    }

    private func nukeFindPid(_ name: String) -> pid_t? {
        // per-nuke cache first (one KRW walk fills it): a kill(pid, 0) probe
        // verifies the pid is still alive; EPERM also proves liveness.
        if let pids = Self.nukeProcNameCache[name.lowercased()], !pids.isEmpty {
            for pid in pids {
                if kill(pid, 0) == 0 || errno == EPERM {
                    return pid
                }
            }
            Self.nukeProcNameCache[name.lowercased()] = nil
            return nil
        }
        // kernel proc-list walk FIRST — KERN_PROC_ALL sysctl is filtered to
        // blindness on iOS 18.6 (every daemon read as "not running" forever)
        let kpid = name.withCString { pid_by_name($0) }
        if kpid > 0 { return kpid }
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0]
        var size = 0
        guard sysctl(&mib, 4, nil, &size, nil, 0) == 0 else { return nil }
        let count = size / MemoryLayout<kinfo_proc>.stride
        var procs = [kinfo_proc](repeating: kinfo_proc(), count: count)
        guard sysctl(&mib, 4, &procs, &size, nil, 0) == 0 else { return nil }
        for proc in procs {
            let pname = withUnsafePointer(to: proc.kp_proc.p_comm) { ptr in
                ptr.withMemoryRebound(to: CChar.self, capacity: Int(MAXCOMLEN) + 1) {
                    String(cString: $0)
                }
            }
            if pname == name { return proc.kp_proc.p_pid }
        }
        return nil
    }

    // Kill every running process that belongs to a target — by p_comm keyword
    // AND by full executable path (proc_pidpath). The path match is what
    // catches extension processes whose comm carries no app keyword
    // (NotificationServiceExtension, watch/widget/share extensions): an
    // .appex always lives inside its host .app tree, so its path contains the
    // host bundle directory. Returns "name(pid)" strings for the log.
    private func nukeKillTargetProcs(
        _ keywords: [String], bundleIdentifiers: Set<String> = []
    ) -> [String] {
        var killed: [String] = []
        let exactBundleIDs = Set(bundleIdentifiers.map { $0.lowercased() })
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0]
        var size = 0
        guard sysctl(&mib, 4, nil, &size, nil, 0) == 0 else { return killed }
        let count = size / MemoryLayout<kinfo_proc>.stride
        var procs = [kinfo_proc](repeating: kinfo_proc(), count: count)
        guard sysctl(&mib, 4, &procs, &size, nil, 0) == 0 else { return killed }
        let selfPid = getpid()
        for proc in procs {
            let pname = withUnsafePointer(to: proc.kp_proc.p_comm) { ptr in
                ptr.withMemoryRebound(to: CChar.self, capacity: Int(MAXCOMLEN) + 1) {
                    String(cString: $0)
                }
            }
            let pid = proc.kp_proc.p_pid
            if pid == selfPid { continue }
            let commMatch = keywords.contains(where: { pname.lowercased().contains($0) })
            var pathMatch = false
            var entitlementMatch = false
            var procPath = ""
            if !commMatch {
                var buf = [CChar](repeating: 0, count: Int(MAXPATHLEN))
                if proc_pidpath(pid, &buf, UInt32(buf.count)) > 0 {
                    procPath = String(cString: buf).lowercased()
                    // extension paths always sit inside the host .app bundle
                    pathMatch = keywords.contains(where: { procPath.contains($0) })
                }
            }
            if !commMatch && !pathMatch && !exactBundleIDs.isEmpty,
               let raw = gecko_entitlements_for_pid(pid),
               let entitlements = raw as? [String: Any] {
                for key in ["application-identifier", "com.apple.application-identifier"] {
                    guard let appID = entitlements[key] as? String else { continue }
                    let lower = appID.lowercased()
                    if exactBundleIDs.contains(where: { lower == $0 || lower.hasSuffix(".\($0)") }) {
                        entitlementMatch = true
                        break
                    }
                }
            }
            guard commMatch || pathMatch || entitlementMatch else { continue }
            if kill(pid, SIGKILL) == 0 {
                let how = commMatch ? "comm" : (pathMatch ? "path" : "signed-id")
                let extensionTag = (!commMatch && (pathMatch || entitlementMatch)) ? " [ext]" : ""
                nlog("kill \(pname)(\(pid)) via \(how)\(extensionTag)")
                killed.append("\(pname)(\(pid))\(extensionTag)")
            } else {
                nlog("kill \(pname)(\(pid)) FAILED errno=\(errno)")
            }
        }
        return killed
    }

    private func nukeReadBundleID(_ containerPath: String) -> String? {
        let metaPaths = [
            "\(containerPath)/.com.apple.mobile_container_manager.metadata.plist",
            "\(containerPath)/.com.apple.mobile_container_manager/metadata.plist",
        ]
        for metaPath in metaPaths {
            if let dict = NSDictionary(contentsOfFile: metaPath),
               let bid = dict["MCMMetadataIdentifier"] as? String { return bid }
            let fd = open(metaPath, O_RDONLY)
            guard fd >= 0 else { continue }
            defer { close(fd) }
            let sz = lseek(fd, 0, SEEK_END)
            guard sz > 0, sz < 256 * 1024 else { continue }
            lseek(fd, 0, SEEK_SET)
            var buf = [UInt8](repeating: 0, count: Int(sz))
            let n = read(fd, &buf, Int(sz))
            guard n > 0 else { continue }
            let data = Data(buf.prefix(n))
            if let plist = try? PropertyListSerialization.propertyList(from: data, format: nil),
               let dict = plist as? NSDictionary,
               let bid = dict["MCMMetadataIdentifier"] as? String { return bid }
        }
        if mgr.vfsready, let data = mgr.vfsread(path: metaPaths[0], maxSize: 64 * 1024) {
            if let plist = try? PropertyListSerialization.propertyList(from: data, format: nil),
               let dict = plist as? NSDictionary,
               let bid = dict["MCMMetadataIdentifier"] as? String { return bid }
        }
        return nil
    }

}

// Camera session/preview classes and the frame decoder now live in
// CameraSupport.swift (split out to cut this file's type-check time).
