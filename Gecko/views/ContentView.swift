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

// SHA-1 of a keychain account/service name — on modern iOS the acct/svce
// columns store the DIGEST of the name, not the plaintext. Plaintext LIKE
// searches silently never match on those devices; compare digests instead.
private func kcSHA1(_ s: String) -> Data {
    Data(Insecure.SHA1.hash(data: Data(s.utf8)))
}
private func kcSHA1Hex(_ s: String) -> String {
    kcSHA1(s).map { String(format: "%02x", $0) }.joined()
}

struct ContentView: View {
    @AppStorage("showfmintabs") private var showfmintabs: Bool = true
    @ObservedObject private var mgr = GeckoManager.shared
    @ObservedObject private var camResults = CameraResultsStore.shared
    @State private var hasoffsets = true
    @State private var showsettings = false
    @State private var selectedmethod: method = .hybrid

    // IDFV search state
    @State private var idfvSearchRunning = false

    // Nuke state
    @State private var showNukeAppPicker = false
    @State private var nukeRunning = false
    @State private var nukeResult: NukeResult?
    @State private var showNukeResult = false
    @State private var nukeWasAborted = false
    // Keychain search state
    @State private var kcSearchRunning = false
    @State private var kcSearchHits: [String] = []
    @State private var showKcSearchResult = false
    @State private var kcDumpRunning = false

    private struct NukeTarget {
        let label: String
        let keywords: [String]
        // Exact keychain access-group values from the target's entitlements
        // (keychain-access-groups + application-identifier). An app can ONLY
        // write rows under these — the closed set. Sweep them exactly and
        // every SDK row dies no matter how opaque its acct/svce name is.
        // Fill per target after a choma entitlement dump; exact match, so
        // case must match the entitlement string byte-for-byte.
        let groups: [String]
        // Explicit init (not the memberwise one) so the groups default is
        // guaranteed on any toolchain.
        init(label: String, keywords: [String], groups: [String] = []) {
            self.label = label
            self.keywords = keywords
            self.groups = groups
        }
    }
    private let nukeTargets = [
        NukeTarget(label: "Hinge", keywords: ["hinge", "co.hinge"]),
        NukeTarget(label: "Tinder", keywords: ["tinder", "cardify"]),
        NukeTarget(label: "Snapchat", keywords: ["snapchat", "toyopagroup", "picabo"], groups: ["group.snapchat.picaboo"]),
        NukeTarget(label: "Instagram", keywords: ["instagram", "burbn", "facebook.com", "group.com.facebook.family", "mh9gu9k5px.platformfamily", "mh9gu9k5px.shared"],
                   groups: ["group.com.facebook.family", "MH9GU9K5PX.platformFamily", "MH9GU9K5PX.shared", "group.com.burbn.family", "group.com.burbn.instagram"]),
        NukeTarget(label: "OKCupid", keywords: ["okcupid", "okc"]),
        NukeTarget(label: "Reddit", keywords: ["reddit"]),
        // Gecko target roster, grafted onto GECKO's existing profile engine.
        NukeTarget(label: "Badoo", keywords: ["badoo", "com.badoo"], groups: ["group.com.badoo.Badoo"]),
        NukeTarget(label: "Feeld", keywords: ["feeld", "3nder", "threender"]),
        NukeTarget(label: "TikTok", keywords: ["tiktok", "musically", "zhiliaoapp"], groups: ["group.com.zhiliaoapp.shared"]),
        NukeTarget(label: "Threads", keywords: ["threads", "barcelona"], groups: ["group.com.burbn.family", "group.com.metaplatforms.family"]),
        NukeTarget(label: "Vinted", keywords: ["vinted"], groups: ["4Y2CNF6C99.com.vinted.keychain-group"]),
        NukeTarget(label: "Meta", keywords: ["facebook", "messenger", "metaplatforms"], groups: ["group.com.facebook.family", "group.com.metaplatforms.family", "group.com.facebook.msysstorage"]),
    ]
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
        let unRemoved: Int
        let psRemoved: Int
        let ckRemoved: Int
        let pbOK: Bool
        let tccDeleted: Int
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

    private let mgPath = "/var/containers/Shared/SystemGroup/systemgroup.com.apple.mobilegestaltcache/Library/Caches/com.apple.MobileGestalt.plist"

    let os = ProcessInfo().operatingSystemVersion

    var body: some View {
        NavigationStack {
            List {
                if !hasoffsets {
                    Section("Setup") {
                        Text("Kernelcache offsets are missing. Download them in Settings.")
                            .foregroundColor(.secondary)
                        Button("Open Settings") {
                            showsettings = true
                        }
                    }
                } else {
                    Section {
                        Button {
                            offsets_init()
                            // GeckoManager.run now chains the sandbox escape
                            // and VFS initialization after a successful
                            // exploit, matching the dashboard's one-tap flow.
                            mgr.run()
                        } label: {
                            if mgr.dsrunning {
                                HStack {
                                    ProgressView(value: mgr.dsprogress)
                                        .progressViewStyle(.circular)
                                        .frame(width: 18, height: 18)
                                    Text("Running...")
                                    Spacer()
                                    Text("\(Int(mgr.dsprogress * 100))%")
                                }
                            } else {
                                if mgr.dsready {
                                    HStack {
                                        Text("Ran Exploit")
                                        Spacer()
                                        Image(systemName: "checkmark.circle")
                                            .foregroundColor(.green)
                                    }
                                } else if mgr.dsattempted && mgr.dsfailed {
                                    HStack {
                                        Text("Exploit Failed")
                                        Spacer()
                                        Image(systemName: "xmark.circle")
                                            .foregroundColor(.red)
                                    }
                                } else {
                                    Text("Run Exploit")
                                }
                            }
                        }
                        .disabled(mgr.dsrunning)
                        .disabled(mgr.dsready)
                        .disabled(isdebugged())

                        if mgr.dsready {
                            HStack {
                                Text("kernel_base:")
                                Spacer()
                                Text(String(format: "0x%llx", mgr.kernbase))
                                    .font(.system(.body, design: .monospaced))
                                    .foregroundColor(.secondary)
                            }

                            HStack {
                                Text("kernel_slide:")
                                Spacer()
                                Text(String(format: "0x%llx", mgr.kernslide))
                                    .font(.system(.body, design: .monospaced))
                                    .foregroundColor(.secondary)
                            }
                        }
                        
                        if isdebugged() {
                            Button {
                                exit(0)
                            } label: {
                                Text("Detach")
                            }
                            .foregroundColor(.red)
                        }
                    } header: {
                        Text("Kernel Read Write")
                    } footer: {
                        if g_isunsupported {
                            Text("Your device/installation method may not be supported.")
                        }
                        
                        if isdebugged() {
                            Text("Not available while debugger is attached.")
                        }
                    }

                    Section {
                        if selectedmethod == .vfs {
                            Button {
                                mgr.vfsinit()
                            } label: {
                                if mgr.vfsrunning {
                                    HStack {
                                        ProgressView(value: mgr.vfsprogress)
                                            .progressViewStyle(.circular)
                                            .frame(width: 18, height: 18)
                                        Text("Initialising VFS...")
                                        Spacer()
                                        Text("\(Int(mgr.vfsprogress * 100))%")
                                    }
                                } else if !mgr.vfsready {
                                    if mgr.vfsattempted && mgr.vfsfailed {
                                        HStack {
                                            Text("VFS Init Failed")
                                            Spacer()
                                            Image(systemName: "xmark.circle")
                                                .foregroundColor(.red)
                                        }
                                    } else {
                                        Text("Initialise VFS")
                                    }
                                } else {
                                    HStack {
                                        Text("Initialised VFS")
                                        Spacer()
                                        Image(systemName: "checkmark.circle")
                                            .foregroundColor(.green)
                                    }
                                }
                            }
                            .disabled(!mgr.dsready || mgr.vfsready || mgr.vfsrunning)

                            if mgr.vfsready {
                                NavigationLink("Tweaks") {
                                    List {
                                        Section {
                                            NavigationLink {
                                                FontPicker(mgr: mgr)
                                            } label: {
                                                Label("Font Overwrite", systemImage: "textformat.alt")
                                            }

                                            NavigationLink {
                                                CardView()
                                            } label: {
                                                Label("Card Overwrite", systemImage: "creditcard")
                                            }

                                            NavigationLink {
                                                ZeroView(mgr: mgr)
                                            } label: {
                                                Label("DirtyZero", systemImage: "doc")
                                            }
                                        } header: {
                                            Text("UI Tweaks")
                                        }

                                        Section {
                                            if !showfmintabs {
                                                NavigationLink {
                                                    SantanderView(startPath: "/")
                                                } label: {
                                                    Label("File Manager", systemImage: "folder")
                                                }
                                            }
                                            
                                            NavigationLink {
                                                CustomView(mgr: mgr)
                                            } label: {
                                                Label("Custom Overwrite", systemImage: "pencil")
                                            }
                                        } header: {
                                            Text("Other")
                                        }
                                    }
                                    .navigationTitle(Text("Tweaks"))
                                }
                            }
                        } else if selectedmethod == .sbx {
                            Button {
                                mgr.sbxescape()
                                // mgr.sbxelevate()
                            } label: {
                                if mgr.sbxrunning {
                                    HStack {
                                        ProgressView()
                                            .progressViewStyle(.circular)
                                            .frame(width: 18, height: 18)
                                        Text("Escaping Sandbox...")
                                    }
                                } else if !mgr.sbxready {
                                    if mgr.sbxattempted && mgr.sbxfailed {
                                        HStack {
                                            Text("Sandbox Escape Failed")
                                            Spacer()
                                            Image(systemName: "xmark.circle")
                                                .foregroundColor(.red)
                                        }
                                    } else {
                                        Text("Escape Sandbox")
                                    }
                                } else {
                                    HStack {
                                        Text("Sandbox Escaped")
                                        Spacer()
                                        Image(systemName: "checkmark.circle")
                                            .foregroundColor(.green)
                                    }
                                }
                            }
                            .disabled(!mgr.dsready || mgr.sbxready || mgr.sbxrunning)

                            if mgr.sbxready {
                                NavigationLink("Tweaks") {
                                    List {
                                        Section {
                                            NavigationLink {
                                                CardView()
                                            } label: {
                                                Label("Card Overwrite", systemImage: "creditcard")
                                            }
                                        } header: {
                                            Text("UI Tweaks")
                                        }

                                        Section {
                                            NavigationLink {
                                                AppsView(mgr: mgr)
                                            } label: {
                                                Label("3 App Bypass", systemImage: "lock.open.fill")
                                            }

                                            NavigationLink {
                                                WhitelistView()
                                            } label: {
                                                Label("Unblacklist", systemImage: "checkmark.seal")
                                            }
                                        } header: {
                                            Text("App Management")
                                        }

                                        Section {
                                            if !showfmintabs {
                                                NavigationLink {
                                                    SantanderView(startPath: "/")
                                                } label: {
                                                    Label("File Manager", systemImage: "folder")
                                                }
                                            }
                                        } header: {
                                            Text("Filesystem")
                                        }

                                        Section {
                                            NavigationLink {
                                                VarCleanView()
                                            } label: {
                                                Label("VarClean", systemImage: "sparkles")
                                            }
                                        } header: {
                                            Text("Cleanup")
                                        }

                                        if 1 == 2 {
                                            NavigationLink {
                                                EditorView()
                                            } label: {
                                                Label("MobileGestalt", systemImage: "gear")
                                            }
                                            NavigationLink {
                                                PasscodeView(mgr: mgr)
                                            } label: {
                                                Label("Passcode Theme", systemImage: "1.circle")
                                            }
                                        }
                                    }
                                    .navigationTitle(Text("Tweaks"))
                                }
                            }
                        } else {
                            if !mgr.sbxattempted {
                                Button {
                                    mgr.sbxescape()
                                } label: {
                                    if mgr.sbxrunning {
                                        HStack {
                                            ProgressView()
                                                .progressViewStyle(.circular)
                                                .frame(width: 18, height: 18)
                                            Text("Escaping Sandbox...")
                                        }
                                    } else if !mgr.sbxready {
                                        if mgr.sbxattempted && mgr.sbxfailed {
                                            HStack {
                                                Text("Sandbox Escape Failed")
                                                Spacer()
                                                Image(systemName: "xmark.circle")
                                                    .foregroundColor(.red)
                                            }
                                        } else {
                                            Text("Escape Sandbox")
                                        }
                                    } else {
                                        HStack {
                                            Text("Sandbox Escaped")
                                            Spacer()
                                            Image(systemName: "checkmark.circle")
                                                .foregroundColor(.green)
                                        }
                                    }
                                }
                                .disabled(!mgr.dsready || mgr.sbxready || mgr.sbxrunning)
                            } else {
                                Button {
                                    mgr.vfsinit()
                                } label: {
                                    if mgr.vfsrunning {
                                        HStack {
                                            ProgressView(value: mgr.vfsprogress)
                                                .progressViewStyle(.circular)
                                                .frame(width: 18, height: 18)
                                            Text("Initialising VFS...")
                                            Spacer()
                                            Text("\(Int(mgr.vfsprogress * 100))%")
                                        }
                                    } else if !mgr.vfsready {
                                        if mgr.vfsattempted && mgr.vfsfailed {
                                            HStack {
                                                Text("VFS Init Failed")
                                                Spacer()
                                                Image(systemName: "xmark.circle")
                                                    .foregroundColor(.red)
                                            }
                                        } else {
                                            Text("Initialise VFS")
                                        }
                                    } else {
                                        HStack {
                                            Text("Initialised Hybrid")
                                            Spacer()
                                            Image(systemName: "checkmark.circle")
                                                .foregroundColor(.green)
                                        }
                                    }
                                }
                                .disabled(!mgr.dsready || mgr.vfsready || mgr.vfsrunning)
                            }

                            if mgr.vfsready && mgr.sbxready {
                                Button {
                                    showNukeAppPicker = true
                                } label: {
                                    HStack {
                                        Image(systemName: "trash.circle.fill")
                                            .foregroundColor(.red)
                                        Text("Nuke App Identity")
                                            .foregroundColor(.red)
                                        Spacer()
                                        if nukeRunning {
                                            ProgressView()
                                                .progressViewStyle(.circular)
                                                .frame(width: 18, height: 18)
                                        }
                                    }
                                }
                                .disabled(nukeRunning)

                                ForEach(ProfileTargets.all, id: \.label) { appTarget in
                                    NavigationLink {
                                        ProfilesView(target: appTarget)
                                    } label: {
                                        HStack {
                                            Image(systemName: "person.2.circle")
                                                .foregroundColor(.blue)
                                            Text(appTarget.label)
                                            Spacer()
                                            let count = ProfileStore.shared.profilesFor(app: appTarget.label).count
                                            if count > 0 {
                                                Text("\(count) saved")
                                                    .font(.caption)
                                                    .foregroundColor(.secondary)
                                            }
                                            if let active = ProfileStore.shared.activeProfile(app: appTarget.label) {
                                                Text(active.label)
                                                    .font(.caption).bold()
                                                    .padding(.horizontal, 6)
                                                    .padding(.vertical, 2)
                                                    .background(Color.green.opacity(0.2))
                                                    .cornerRadius(4)
                                                    .foregroundColor(.green)
                                            }
                                        }
                                    }
                                }

                                NavigationLink("Tweaks") {
                                    List {
                                        Section {
                                            NavigationLink {
                                                FontPicker(mgr: mgr)
                                            } label: {
                                                Label("Font Overwrite", systemImage: "textformat.alt")
                                            }

                                            NavigationLink {
                                                CardView()
                                            } label: {
                                                Label("Card Overwrite", systemImage: "creditcard")
                                            }

                                            NavigationLink {
                                                ZeroView(mgr: mgr)
                                            } label: {
                                                Label("DirtyZero", systemImage: "doc")
                                            }
                                            
                                            if 1 == 2 {
                                                NavigationLink {
                                                    DarkBoardView()
                                                } label: {
                                                    Label("DarkBoard", systemImage: "app.badge")
                                                }
                                            }
                                            
                                            if os.majorVersion >= 26 {
                                                NavigationLink {
                                                    LGView()
                                                } label: {
                                                    Label("Liquid Glass", systemImage: "capsule")
                                                }
                                            }
                                        } header: {
                                            Text("SpringBoard")
                                        }
                                        Section {
                                            NavigationLink() {
                                                PasscodeView(mgr: mgr)
                                            } label: {
                                                Label("Passcode Theme", systemImage: "key")
                                            }
                                        } header: {
                                            Text("Lockscreen")
                                        }
                                        Section {
                                            NavigationLink {
                                                AppsView(mgr: mgr)
                                            } label: {
                                                Label("3 App Bypass", systemImage: "lock.open.fill")
                                            }
                                            NavigationLink {
                                                WhitelistView()
                                            } label: {
                                                Label("Unblacklist", systemImage: "checkmark.seal")
                                            }
                                        } header: {
                                            Text("App Management")
                                        }
                                        Section {
                                            if !showfmintabs {
                                                NavigationLink {
                                                    SantanderView(startPath: "/")
                                                } label: {
                                                    Label("File Manager", systemImage: "folder")
                                                }
                                            }

                                            NavigationLink {
                                                CustomView(mgr: mgr)
                                            } label: {
                                                Label("Custom Overwrite", systemImage: "pencil")
                                            }

                                            NavigationLink {
                                                EditorView()
                                            } label: {
                                                Label("MobileGestalt", systemImage: "gear")
                                            }
                                        } header: {
                                            Text("Filesystem")
                                        }

                                        Section {
                                            NavigationLink {
                                                VarCleanView()
                                            } label: {
                                                Label("VarClean", systemImage: "sparkles")
                                            }
                                        } header: {
                                            Text("Cleanup")
                                        }

                                        if 1 == 2 {
                                            NavigationLink("Control Center") {
                                                CCView()
                                            }
                                        }
                                    }
                                    .navigationTitle(Text("Tweaks"))
                                }
                            }
                        }
                    } header: {
                        Text(selectedmethod == .vfs ? "Virtual File System" : (selectedmethod == .sbx ? "Sandbox Escape" : "Hybrid (SBX + VFS)"))
                    } footer: {
                        if selectedmethod == .sbx {
                            Text("Font Overwrite is only available in VFS or Hybrid mode. (Settings -> Method -> VFS/Hybrid)")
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
                        if mgr.dsready {
                            NavigationLink("Tools") {
                                ToolsView()
                            }
                        }

                        Button("Respring") {
                            mgr.respring()
                        }
                    } header: {
                        Text("Other")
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
        .confirmationDialog("Nuke App Identity", isPresented: $showNukeAppPicker, titleVisibility: .visible) {
            ForEach(nukeTargets, id: \.label) { target in
                Button(target.label) { nukeApp(target) }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Clear local keychain state, wipe app data, and spoof device IDs. Saved profiles remain restorable.")
        }
        .alert(
            nukeWasAborted
                ? "Nuke Aborted"
                : ((nukeResult?.idfvOK == true && nukeResult?.errors.isEmpty == true)
                    ? "Nuke Complete"
                    : (nukeResult?.idfvOK == true
                        ? "IDFV Applied with Other Errors"
                        : "Nuke Completed with Errors")),
            isPresented: $showNukeResult
        ) {
            if !nukeWasAborted && nukeResult?.idfvOK == true {
                Button("Reboot") { mgr.forceReboot() }
                // nukeRotateIDFV already hard-restarted lsd and required a
                // settled post-restart readback before exposing this action.
                // Repeating that privileged restart here can wedge RemoteCall
                // and prevents the actual SpringBoard respring from starting.
                Button("Respring (apply IDFV)") { mgr.respring() }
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
        .onAppear {
            refreshselectedmethod()
        }
        .onReceive(NotificationCenter.default.publisher(for: UserDefaults.didChangeNotification)) { _ in
            refreshselectedmethod()
        }
    }

    // (camera tools moved to CameraToolsView.swift)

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

    private func nukeApp(_ target: NukeTarget) {
        let launchdQuarantineMessage = "a launchd thread is still parked from an interrupted identity reload; a full device reboot is required, and a respring is not sufficient"
        // A latched marker gets one residue-repair probe before the nuke
        // refuses: an armed-but-unfired thread left by a dead Gecko instance is
        // disarmable, only a genuinely parked thread stays reboot-fatal.
        let launchdRemoteCallQuarantined = RemoteCall.launchdRemoteCallRequiresReboot()
            && !RemoteCall.repairLaunchdResidueIfNeeded()
        let workflowReserved = !launchdRemoteCallQuarantined && mgr.reserveIDFVWorkflow()
        let activeProfile = ProfileStore.shared.activeProfile(app: target.label)
        nukeWasAborted = false
        nukeRunning = true
        DispatchQueue.global(qos: .userInitiated).async {
            var errors: [String] = []
            Self.nukeT0 = Date()
            nlog("=== nuke \(target.label) start (keywords: \(target.keywords.joined(separator: ", "))) ===")

            func abortBeforeCleanup(_ message: String) {
                nlog("=== nuke \(target.label) ABORTED before cleanup: \(message) ===")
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
                    unRemoved: 0,
                    psRemoved: 0,
                    ckRemoved: 0,
                    pbOK: false,
                    tccDeleted: 0,
                    sysOK: false,
                    errors: ["Nuke aborted before cleanup: \(message)"]
                )
                DispatchQueue.main.async {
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
                guard let profileTarget = ProfileTargets.all.first(where: { $0.label == target.label }) else {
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

            // --- 0. Kill the target app FIRST: a backgrounded app holds its
            // session in memory and can rewrite token files into the freshly
            // wiped container on resume.
            let killedProcs = nukeKillTargetProcs(target.keywords)
            nlog("phase kill: \(killedProcs.count) proc(s) terminated")
            if !killedProcs.isEmpty {
                usleep(150_000)
            }
            // verify: no target process should still be alive
            let survivors = nukeKillTargetProcs(target.keywords).count
            nlog("verify kill: \(survivors == 0 ? "PASS (no target procs alive)" : "FAIL (\(survivors) still alive)")")

            // --- 1. Clear Keychain (keyword net + exact entitlement groups) ---
            // Nuke is a local identity reset. Publishing synchronizable-item
            // tombstones makes an immutable saved profile unrestorable after
            // the next respring, because iCloud keeps rejecting its UUIDs.
            let keychainDeleted = nukeKeychain(
                target.keywords,
                groups: target.groups,
                publishSyncedDeletion: false,
                errors: &errors
            )
            nlog("phase keychain: \(keychainDeleted) entries deleted")
            // verify: no residual rows for target keywords, groups, or the zoom digest
            let residual = nukeKeychainResidual(target.keywords, groups: target.groups)
            nlog("verify keychain: \(residual == 0 ? "PASS (0 residual rows)" : "FAIL (\(residual) residual rows)")")

            // --- 2. Wipe App Data (app container AND shared App Groups) ---
            // churn sentinel: keeps cache/cloud daemons down for the whole
            // wipe window (they'd respawn mid-wipe and recreate files —
            // the ENOTEMPTY treadmill behind uid-501 dirs refusing to die)
            nlog("nuke: churn sentinel up (cloudd/bird/nsurlsessiond/deleted/duetexpertd)")
            let stopChurnSentinel = ProfileEngine.shared.startChurnSentinel()
            let (containersWiped, containerItems, matchedContainers, appGroupMatches, appGroupsScanned) = nukeContainers(target.keywords, errors: &errors)
            stopChurnSentinel()
            nlog("phase containers: \(containerItems) items from \(containersWiped) container(s), \(appGroupMatches.count)/\(appGroupsScanned) appgroups")
            for m in matchedContainers {
                nlog("container: \(m)")
            }
            for m in appGroupMatches {
                nlog("appgroup wiped: \(m)")
            }
            // verify: no non-essential items left in matched containers
            // (paths live inside nukeContainers — it self-verifies per dir)

            // cfprefsd holds Library/Preferences in RAM — if it survives the
            // wipe it rewrites cached plists back into the empty container.
            // Same kill is mandatory after any future restore pass too.
            if let pid = nukeFindPid("cfprefsd") {
                if kill(pid, SIGKILL) == 0 {
                    nlog("kill cfprefsd(\(pid)): preferences daemon flushed (no RAM resurrection)")
                    usleep(100_000)
                } else {
                    nlog("kill cfprefsd(\(pid)) FAILED errno=\(errno)")
                }
            } else {
                nlog("kill cfprefsd: not running (nothing to flush)")
            }

            // --- 3. Spoof Device IDs via MobileGestalt ---
            let newUUID1 = UUID().uuidString
            let newUUID2 = UUID().uuidString
            let (oldUUID1, oldUUID2, gestaltWriteSucceeded) = nukeSpoofDeviceIDs(
                newUUID1: newUUID1,
                newUUID2: newUUID2
            )
            nlog("phase gestalt write: UUID1 \(oldUUID1)->\(newUUID1) UUID2 \(oldUUID2)->\(newUUID2)")

            // --- 4. Rotate IDFV via the lsd identifier store (IDFA left alone:
            // ATT is denied, apps only ever see zeros — nothing to rotate).
            // Both cache owners are invalidated by one checked launchd session
            // after their plist writes have completed.
            let identityReload = nukeRotateIDFV(
                keywords: target.keywords,
                newUUID1: newUUID1,
                newUUID2: newUUID2,
                gestaltWriteSucceeded: gestaltWriteSucceeded,
                errors: &errors
            )
            let idfvOK = identityReload.idfvOK
            // nukeRotateIDFV has already waited through the shared settling
            // interval. Re-read here so the result model reports plist
            // persistence separately from runtime-cache invalidation.
            let gestaltOK = gestaltWriteSucceeded
                && nukeVerifyGestalt(newUUID1: newUUID1, newUUID2: newUUID2)
            let gestaltRuntimeReady = identityReload.gestaltRuntimeReady && gestaltOK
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

            // --- 5. SplashBoard snapshots (app-switcher cards leak UI text) ---
            let (sbRemoved, sbOK) = nukeSplashBoard(target.keywords, errors: &errors)
            nlog("phase splashboard: \(sbRemoved) snapshot item(s) removed \(sbOK ? "VERIFIED" : "FAILED")")

            // --- 6. UserNotifications store (grants history + delivered text) ---
            let (unRemoved, unOK) = nukeUserNotifications(target.keywords, errors: &errors)
            nlog("phase notifications: \(unRemoved) store item(s) removed \(unOK ? "VERIFIED" : "FAILED")")

            // --- 7. PushStore (APNs token/state per target) ---
            let (psRemoved, psOK) = nukePushStore(target.keywords, errors: &errors)
            nlog("phase pushstore: \(psRemoved) pushstore(s) removed \(psOK ? "VERIFIED" : "FAILED")")

            // --- 8. Shared Safari cookie jar (ASWebAuthenticationSession) ---
            let (ckRemoved, ckOK) = nukeSafariCookies(target.keywords, errors: &errors)
            nlog("phase cookies: \(ckRemoved) cookie record(s) dropped \(ckOK ? "VERIFIED" : "FAILED")")

            // --- 9. System pasteboard ---
            let (_, pbOK) = nukePasteboard()
            nlog("phase pasteboard: \(pbOK ? "CLEARED+VERIFIED" : "FAILED")")

            // --- 10. TCC reset (permissions back to Not Determined) ---
            let (tccDeleted, tccOK) = nukeTCCReset(target.keywords, errors: &errors)
            nlog("phase tcc: \(tccDeleted) row(s) deleted \(tccOK ? "VERIFIED" : "FAILED")")

            let sysOK = sbOK && unOK && psOK && ckOK && pbOK && tccOK

            for e in errors { nlog("err: \(e)") }
            nlog("=== nuke \(target.label) done ===")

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
                unRemoved: unRemoved,
                psRemoved: psRemoved,
                ckRemoved: ckRemoved,
                pbOK: pbOK,
                tccDeleted: tccDeleted,
                sysOK: sysOK,
                errors: errors
            )

            let gestaltSummary = !gestaltOK
                ? "failed"
                : (gestaltRuntimeReady ? "verified+runtime-ready" : "verified+runtime-cache-failed")
            DispatchQueue.main.async {
                // the device no longer matches any saved state — nothing is "active"
                ProfileStore.shared.deactivateAll(app: target.label)
                ProfileStore.shared.save()
                nukeResult = result
                nukeRunning = false
                nukeWasAborted = false
                showNukeResult = true
                globallogger.log("[nuke] \(target.label): killed=\(killedProcs.count) keychain=\(keychainDeleted) containers=\(containersWiped) items=\(containerItems) appgroups=\(appGroupMatches.count)/\(appGroupsScanned) gestalt=\(gestaltSummary) idfv=\(idfvOK ? "rotated+verified" : "failed") sys=\(sysOK ? "ok" : "partial")(\(sbRemoved)/\(unRemoved)/\(psRemoved)/\(ckRemoved)/\(tccDeleted))")
            }
        }
    }

    private func nukeKeychain(
        _ keywords: [String],
        groups: [String] = [],
        publishSyncedDeletion: Bool = false,
        errors: inout [String]
    ) -> Int {
        let keychainDir = "/private/var/Keychains"
        let dbNames = ["keychain-2.db", "keychain_2.db"]
        var path: String?
        for name in dbNames {
            let p = "\(keychainDir)/\(name)"
            var st = stat()
            if stat(p, &st) == 0 && (st.st_mode & S_IFMT) == S_IFREG {
                path = p; break
            }
        }
        guard let dbPath = path else { errors.append("keychain DB not found"); return 0 }

        vfs_make_accessible(dbPath, true)

        if let pid = nukeFindPid("securityd") {
            kill(pid, SIGKILL)
            usleep(200_000)
        }

        var db: OpaquePointer?
        // READWRITE, deliberately NOT immutable: immutable opens ignore the
        // WAL, and freshly written items (e.g. a FaceTec key from seconds
        // ago) may exist ONLY in keychain-2.db-wal — they'd be invisible to
        // the DELETEs. vfs_make_accessible patched the -wal/-shm siblings,
        // and the wal_checkpoint at the end folds everything back.
        let rc = sqlite3_open_v2(dbPath, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX, nil)
        guard rc == SQLITE_OK, db != nil else {
            errors.append("keychain open failed rc=\(rc)")
            if db != nil { sqlite3_close(db) }
            return 0
        }
        sqlite3_busy_timeout(db, 8000)
        defer { sqlite3_close(db) }

        var total: Int32 = 0
        let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

        // Everything for the target runs as ONE transaction: securityd can be
        // respawned by launchd at any point, and an interrupted nuke must not
        // leave a half-deleted account. BEGIN IMMEDIATE locks the file for the
        // whole sweep; COMMIT releases atomically.
        sqlite3_exec(db, "BEGIN IMMEDIATE", nil, nil, nil)
        nlog("kc: BEGIN IMMEDIATE")

        // Phase 1 — collect synced UUIDs before deleting item rows so their
        // local mirror/queue state can be cleared. This prevents immediate
        // local resurrection without publishing a permanent cloud deletion.
        var syncedUUIDs: [String] = []
        for table in ["genp", "inet", "cert", "keys"] {
            for keyword in keywords {
                let pattern = "%\(keyword)%"
                let sql = """
                    SELECT "UUID" FROM "\(table)" WHERE "sync" = 1 AND (\
                    CAST("agrp" AS TEXT) LIKE ? COLLATE NOCASE)
                    """
                var stmt: OpaquePointer?
                if sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK {
                    sqlite3_bind_text(stmt, 1, pattern, -1, transient)
                    while sqlite3_step(stmt) == SQLITE_ROW {
                        if let cstr = sqlite3_column_text(stmt, 0) {
                            syncedUUIDs.append(String(cString: cstr))
                        }
                    }
                    sqlite3_finalize(stmt)
                }
            }
        }
        // Phase 1b — entitlement-group collection (exact agrp match). Same
        // cleanup set: any synced row under a group the target is entitled to
        // gets its local propagation paths cut before the rows are touched.
        for table in ["genp", "inet", "cert", "keys"] {
            for group in groups {
                let sql = "SELECT \"UUID\" FROM \"\(table)\" WHERE \"sync\" = 1 AND \"agrp\" = ?"
                var stmt: OpaquePointer?
                if sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK {
                    sqlite3_bind_text(stmt, 1, group, -1, transient)
                    while sqlite3_step(stmt) == SQLITE_ROW {
                        if let cstr = sqlite3_column_text(stmt, 0) {
                            syncedUUIDs.append(String(cString: cstr))
                        }
                    }
                    sqlite3_finalize(stmt)
                }
            }
        }
        syncedUUIDs = Array(Set(syncedUUIDs))
        nlog("kc sync: collected \(syncedUUIDs.count) synced UUID(s) for local queue cleanup")

        // Phase 2 — kill every CloudKit propagation path for those UUIDs:
        // ckmirror (push-back), currentitems (current-state), synckeys (key
        // material), incomingqueue (pending inbound items — 282 pending on
        // this device), outgoingqueue (by accessgroup where present).
        for uuid in syncedUUIDs {
            for (mirror, col) in [("ckmirror", "UUID"), ("currentitems", "currentItemUUID"), ("synckeys", "UUID"), ("incomingqueue", "UUID")] {
                let sql = "DELETE FROM \"\(mirror)\" WHERE \"\(col)\" = ?"
                var stmt: OpaquePointer?
                if sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK {
                    sqlite3_bind_text(stmt, 1, uuid, -1, transient)
                    sqlite3_step(stmt)
                    let mc = sqlite3_changes(db)
                    if mc > 0 { nlog("kc mirror \(mirror): purged UUID \(uuid.prefix(8))…") }
                    sqlite3_finalize(stmt)
                }
            }
        }
        // outgoingqueue carries accessgroup directly — sweep by keyword too
        for keyword in keywords {
            let pattern = "%\(keyword)%"
            let sql = "DELETE FROM outgoingqueue WHERE CAST(\"accessgroup\" AS TEXT) LIKE ? COLLATE NOCASE"
            var stmt: OpaquePointer?
            if sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK {
                sqlite3_bind_text(stmt, 1, pattern, -1, transient)
                sqlite3_step(stmt)
                let mc = sqlite3_changes(db)
                if mc > 0 { nlog("kc queue outgoingqueue '\(keyword)': \(mc) row(s) purged") }
                sqlite3_finalize(stmt)
            }
        }
        // and by exact entitlement group
        for group in groups {
            let sql = "DELETE FROM outgoingqueue WHERE \"accessgroup\" = ?"
            var stmt: OpaquePointer?
            if sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK {
                sqlite3_bind_text(stmt, 1, group, -1, transient)
                sqlite3_step(stmt)
                let mc = sqlite3_changes(db)
                if mc > 0 { nlog("kc queue outgoingqueue group '\(group)': \(mc) row(s) purged") }
                sqlite3_finalize(stmt)
            }
        }

        // Phase 3 — optional cloud-wide deletion. The normal Nuke App
        // Identity flow deliberately suppresses this: a tombstone is queued
        // by SQLite/securityd and becomes authoritative after respring, so a
        // later exact restore of the saved row is reaped as "already deleted."
        if publishSyncedDeletion {
            for table in ["genp", "inet", "cert", "keys"] {
                for keyword in keywords {
                    let pattern = "%\(keyword)%"
                    let tombSQL = """
                        UPDATE "\(table)" SET "tomb" = 1 WHERE "sync" = 1 AND (\
                        CAST("agrp" AS TEXT) LIKE ? COLLATE NOCASE)
                        """
                    var tstmt: OpaquePointer?
                    if sqlite3_prepare_v2(db, tombSQL, -1, &tstmt, nil) == SQLITE_OK {
                        sqlite3_bind_text(tstmt, 1, pattern, -1, transient)
                        sqlite3_step(tstmt)
                        let tc = sqlite3_changes(db)
                        if tc > 0 { nlog("kc tombstone \(table) '\(keyword)': \(tc) synced row(s)") }
                        sqlite3_finalize(tstmt)
                    } else {
                        nlog("kc tombstone \(table) '\(keyword)': prepare failed")
                    }
                }
            }

            // Phase 3b — tombstone synced rows under exact entitlement groups.
            for table in ["genp", "inet", "cert", "keys"] {
                for group in groups {
                    let tombSQL = "UPDATE \"\(table)\" SET \"tomb\" = 1 WHERE \"sync\" = 1 AND \"agrp\" = ?"
                    var tstmt: OpaquePointer?
                    if sqlite3_prepare_v2(db, tombSQL, -1, &tstmt, nil) == SQLITE_OK {
                        sqlite3_bind_text(tstmt, 1, group, -1, transient)
                        sqlite3_step(tstmt)
                        let tc = sqlite3_changes(db)
                        if tc > 0 { nlog("kc tombstone \(table) group '\(group)': \(tc) synced row(s)") }
                        sqlite3_finalize(tstmt)
                    }
                }
            }
        } else {
            nlog("kc sync: cloud tombstones SUPPRESSED (profile-safe local nuke)")
        }

        // Phase 4 — the actual deletion. agrp is the reliable group-level
        // kill vector (plaintext everywhere); acct/svce only exist in
        // genp/inet — cert/keys delete by agrp alone, otherwise prepare
        // fails and the table would be skipped entirely.
        let nameTables: Set<String> = ["genp", "inet"]
        for table in ["genp", "inet", "cert", "keys"] {
            for keyword in keywords {
                let pattern = "%\(keyword)%"
                let digest = kcSHA1(keyword).withUnsafeBytes { Data($0) }
                let sql: String
                if nameTables.contains(table) {
                    sql = """
                        DELETE FROM "\(table)" WHERE \
                        CAST("agrp" AS TEXT) LIKE ? COLLATE NOCASE \
                        OR CAST("svce" AS TEXT) LIKE ? COLLATE NOCASE \
                        OR CAST("acct" AS TEXT) LIKE ? COLLATE NOCASE \
                        OR "acct" = ? OR "svce" = ?
                        """
                } else {
                    sql = """
                        DELETE FROM "\(table)" WHERE \
                        CAST("agrp" AS TEXT) LIKE ? COLLATE NOCASE
                        """
                }
                var stmt: OpaquePointer?
                guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { continue }
                sqlite3_bind_text(stmt, 1, pattern, -1, transient)
                if nameTables.contains(table) {
                    sqlite3_bind_text(stmt, 2, pattern, -1, transient)
                    sqlite3_bind_text(stmt, 3, pattern, -1, transient)
                    digest.withUnsafeBytes { ptr in
                        sqlite3_bind_blob(stmt, 4, ptr.baseAddress, Int32(digest.count), transient)
                        sqlite3_bind_blob(stmt, 5, ptr.baseAddress, Int32(digest.count), transient)
                    }
                }
                sqlite3_step(stmt)
                let dc = sqlite3_changes(db)
                if dc > 0 { nlog("kc delete \(table) '\(keyword)': \(dc) row(s)") }
                total += dc
                sqlite3_finalize(stmt)
            }
        }

        // Phase 5 — entitlement-group sweep: exact agrp equality across every
        // table. securityd only lets an app write under groups in ITS
        // entitlements, so this closed set kills every SDK row regardless of
        // how opaque the acct/svce name is (AppsFlyer's runtime-built names
        // included). The keyword sweep above stays as the fuzzy net.
        var groupDeleted: Int32 = 0
        if !groups.isEmpty { nlog("kc groups: exact-agrp sweep over \(groups.count) group(s)") }
        for table in ["genp", "inet", "cert", "keys"] {
            for group in groups {
                let sql = "DELETE FROM \"\(table)\" WHERE \"agrp\" = ?"
                var stmt: OpaquePointer?
                guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { continue }
                sqlite3_bind_text(stmt, 1, group, -1, transient)
                sqlite3_step(stmt)
                let dc = sqlite3_changes(db)
                if dc > 0 { nlog("kc groups delete \(table) '\(group)': \(dc) row(s)") }
                groupDeleted += dc
                sqlite3_finalize(stmt)
            }
        }
        total += groupDeleted

        // Phase 3 — default sweep: FaceTec Zoom device key, always removed on
        // a nuke (acct exists in genp/inet; keys/cert swept by nothing — the
        // item is a generic-password row, so genp+inet covers it).
        var zoomDeleted: Int32 = 0
        let zoomDigest = kcSHA1("ZoomAuthenticationKeychainItem").withUnsafeBytes { Data($0) }
        for table in ["genp", "inet"] {
            let sql = """
                DELETE FROM "\(table)" WHERE \
                "acct" = ? \
                OR CAST("acct" AS TEXT) LIKE '%ZoomAuthenticationKeychainItem%' COLLATE NOCASE
                """
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { continue }
            zoomDigest.withUnsafeBytes { ptr in
                sqlite3_bind_blob(stmt, 1, ptr.baseAddress, Int32(zoomDigest.count), transient)
            }
            sqlite3_step(stmt)
            zoomDeleted += sqlite3_changes(db)
            sqlite3_finalize(stmt)
        }
        if zoomDeleted > 0 {
            nlog("kc zoom sweep: \(zoomDeleted) row(s) deleted")
        }
        total += zoomDeleted

        // Default sweep 2 — Incognia device anchors (shared SDK groups:
        // com.incognia.LDA4A9WA1, in.inlocomedia.api.*). No keyword in any
        // target pack matches these, so they get their own pass.
        var incDeleted: Int32 = 0
        for table in ["genp", "inet", "cert", "keys"] {
            let sql = """
                DELETE FROM "\(table)" WHERE \
                CAST("agrp" AS TEXT) LIKE '%incognia%' COLLATE NOCASE \
                OR CAST("agrp" AS TEXT) LIKE '%inlocomedia%' COLLATE NOCASE
                """
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { continue }
            sqlite3_step(stmt)
            incDeleted += sqlite3_changes(db)
            sqlite3_finalize(stmt)
        }
        if incDeleted > 0 {
            nlog("kc incognia sweep: \(incDeleted) row(s) deleted")
        }
        total += incDeleted

        // Default sweep 3 — Firebase Installations (FID == Crashlytics
        // Installation-ID; one delete rotates both identities).
        var fidDeleted: Int32 = 0
        for table in ["genp", "inet", "cert", "keys"] {
            let sql = """
                DELETE FROM "\(table)" WHERE \
                CAST("agrp" AS TEXT) LIKE '%firebase.installations%' COLLATE NOCASE \
                OR CAST("svce" AS TEXT) LIKE '%firebase.installations%' COLLATE NOCASE \
                OR CAST("acct" AS TEXT) LIKE '%firebase.installations%' COLLATE NOCASE \
                OR CAST("svce" AS TEXT) LIKE '%firebaseinstallations%' COLLATE NOCASE \
                OR CAST("acct" AS TEXT) LIKE '%firebaseinstallations%' COLLATE NOCASE
                """
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { continue }
            sqlite3_step(stmt)
            fidDeleted += sqlite3_changes(db)
            sqlite3_finalize(stmt)
        }
        if fidDeleted > 0 {
            nlog("kc firebase-installations sweep: \(fidDeleted) row(s) deleted (FID + Crashlytics IID rotated)")
        }
        total += fidDeleted

        // Phase 6 — commit atomically, then beat the daemon's cache one last
        // time and fold the WAL back into the main file.
        sqlite3_exec(db, "COMMIT", nil, nil, nil)
        nlog("kc: COMMIT")
        if let pid2 = nukeFindPid("securityd") {
            kill(pid2, SIGKILL)
            usleep(100_000)
            nlog("kc: securityd re-killed for cache flush")
        }
        sqlite3_exec(db, "PRAGMA wal_checkpoint(FULL)", nil, nil, nil)
        nlog("kc: wal_checkpoint(FULL) done")
        return Int(total)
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

    private func shareContainer(_ target: NukeTarget) {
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
    private func identifierStorePaths() -> [String] {
        var out = Set<String>()
        let root = "/private/var/containers/Shared/SystemGroup"
        _ = vfs_make_accessible(root, false)
        let dirs = ((try? FileManager.default.contentsOfDirectory(atPath: root)) ?? []).sorted()

        func pathIsDefinitelyAbsent(_ path: String) -> Bool {
            var status = stat()
            if lstat(path, &status) == 0 { return false }
            return errno == ENOENT || errno == ENOTDIR
        }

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
            guard NSDictionary(contentsOfFile: path) != nil else { return false }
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

    private func nukeRotateIDFV(
        keywords: [String],
        newUUID1: String,
        newUUID2: String,
        gestaltWriteSucceeded: Bool,
        errors: inout [String]
    ) -> (idfvOK: Bool, gestaltRuntimeReady: Bool) {
        guard mgr.beginIDFVTransaction() else {
            errors.append("idfv: another identity transaction or respring is already committed")
            return (false, false)
        }
        defer { mgr.endIDFVTransaction() }
        return nukeRotateIDFVTransaction(
            keywords: keywords,
            newUUID1: newUUID1,
            newUUID2: newUUID2,
            gestaltWriteSucceeded: gestaltWriteSucceeded,
            errors: &errors
        )
    }

    private func nukeRotateIDFVTransaction(
        keywords: [String],
        newUUID1: String,
        newUUID2: String,
        gestaltWriteSucceeded: Bool,
        errors: inout [String]
    ) -> (idfvOK: Bool, gestaltRuntimeReady: Bool) {
        let stores = identifierStorePaths()
        guard !stores.isEmpty else {
            nlog("idfv: no identifier store found (Shared/SystemGroup + legacy)")
            errors.append("idfv: identifier store not found")
            return (false, false)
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
                return (false, false)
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
            return (false, false)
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
            return (false, false)
        }

        // Confirm the MobileGestalt payload still exists immediately before the
        // shared daemon reload. Only include its cache owner when its write is
        // proven; a failed secondary write must not endanger the primary IDFV
        // reload.
        let gestaltBeforeReload = gestaltWriteSucceeded
            && nukeVerifyGestalt(newUUID1: newUUID1, newUUID2: newUUID2)
        nlog("verify gestalt before daemon reload: \(gestaltBeforeReload ? "PASS" : "FAIL/SKIPPED")")

        // lsd and MobileGestaltHelper both reject our direct signal on this
        // device. The manager first tries the direct path, then signals every
        // surviving cache owner through one checked launchd RemoteCall and
        // proves each exact old proc exited before returning.
        let reload = mgr.reloadIdentityDaemonsForCache(
            includeMobileGestalt: gestaltBeforeReload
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
        return (allOK, gestaltRuntimeReady)
    }

    // MARK: - MobileGestalt spoof verification

    // Re-opens keychain-2.db READONLY and counts rows that still match the
    // target (agrp keyword, digest) or the Zoom digest. The only honest end
    // to a keychain nuke: re-ask the database.
    private func nukeKeychainResidual(_ keywords: [String], groups: [String] = []) -> Int {
        let keychainDir = "/private/var/Keychains"
        var path: String? = nil
        for name in ["keychain-2.db", "keychain_2.db"] {
            let p = "\(keychainDir)/\(name)"
            var st = stat()
            if stat(p, &st) == 0 && (st.st_mode & S_IFMT) == S_IFREG { path = p; break }
        }
        guard let dbPath = path else { return -1 }
        var db: OpaquePointer?
        guard sqlite3_open_v2(dbPath, &db, SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX, nil) == SQLITE_OK, db != nil else { return -1 }
        defer { sqlite3_close(db) }
        let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
        var residual: Int32 = 0
        let nameTables: Set<String> = ["genp", "inet"]
        for table in ["genp", "inet", "cert", "keys"] {
            for keyword in keywords {
                let pattern = "%\(keyword)%"
                let digest = kcSHA1(keyword).withUnsafeBytes { Data($0) }
                var sql = "SELECT COUNT(*) FROM \"\(table)\" WHERE CAST(\"agrp\" AS TEXT) LIKE ? COLLATE NOCASE"
                if nameTables.contains(table) {
                    sql += " OR CAST(\"svce\" AS TEXT) LIKE ? COLLATE NOCASE OR CAST(\"acct\" AS TEXT) LIKE ? COLLATE NOCASE OR \"acct\" = ? OR \"svce\" = ?"
                }
                var stmt: OpaquePointer?
                guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { continue }
                sqlite3_bind_text(stmt, 1, pattern, -1, transient)
                if nameTables.contains(table) {
                    sqlite3_bind_text(stmt, 2, pattern, -1, transient)
                    sqlite3_bind_text(stmt, 3, pattern, -1, transient)
                    digest.withUnsafeBytes { ptr in
                        sqlite3_bind_blob(stmt, 4, ptr.baseAddress, Int32(digest.count), transient)
                        sqlite3_bind_blob(stmt, 5, ptr.baseAddress, Int32(digest.count), transient)
                    }
                }
                if sqlite3_step(stmt) == SQLITE_ROW { residual += sqlite3_column_int(stmt, 0) }
                sqlite3_finalize(stmt)
            }
        }
        // zoom digest residual
        let zoomDigest = kcSHA1("ZoomAuthenticationKeychainItem").withUnsafeBytes { Data($0) }
        for table in ["genp", "inet"] {
            var stmt: OpaquePointer?
            let sql = "SELECT COUNT(*) FROM \"\(table)\" WHERE \"acct\" = ? OR CAST(\"acct\" AS TEXT) LIKE '%ZoomAuthenticationKeychainItem%' COLLATE NOCASE"
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { continue }
            zoomDigest.withUnsafeBytes { ptr in
                sqlite3_bind_blob(stmt, 1, ptr.baseAddress, Int32(zoomDigest.count), transient)
            }
            if sqlite3_step(stmt) == SQLITE_ROW { residual += sqlite3_column_int(stmt, 0) }
            sqlite3_finalize(stmt)
        }
        // entitlement-group residual (exact agrp). May double-count a row
        // that matches both keyword and group — conservative on failure,
        // which is the direction a verifier should err in.
        for table in ["genp", "inet", "cert", "keys"] {
            for group in groups {
                var stmt: OpaquePointer?
                let sql = "SELECT COUNT(*) FROM \"\(table)\" WHERE \"agrp\" = ?"
                guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { continue }
                sqlite3_bind_text(stmt, 1, group, -1, transient)
                if sqlite3_step(stmt) == SQLITE_ROW { residual += sqlite3_column_int(stmt, 0) }
                sqlite3_finalize(stmt)
            }
        }
        if residual > 0 { nlog("verify keychain: \(residual) residual row(s) still present") }
        return Int(residual)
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

    private func nukeContainers(_ keywords: [String], errors: inout [String]) -> (wiped: Int, items: Int, matched: [String], groupMatched: [String], groupsScanned: Int) {
        let fm = FileManager.default

        // Scan one container root family for identifier matches. Shared App
        // Group containers use the same metadata plist shape, so
        // nukeReadBundleID works for both families. matchedInfo entries are
        // tagged so the log can tell app containers from group containers.
        func scanRoots(_ roots: [String], _ tag: String, _ scanned: inout Int) -> [(path: String, info: String)] {
            var out: [(String, String)] = []
            for root in roots {
                let uuids: [String]
                if let fm_uuids = try? fm.contentsOfDirectory(atPath: root) {
                    uuids = fm_uuids
                } else if let vfs_entries = mgr.vfslistdir(path: root) {
                    uuids = vfs_entries.filter { $0.isDir }.map { $0.name }
                } else { continue }

                for uuid in uuids {
                    let containerPath = "\(root)/\(uuid)"
                    guard let identifier = nukeReadBundleID(containerPath) else { continue }
                    scanned += 1
                    let lower = identifier.lowercased()
                    if keywords.contains(where: { lower.contains($0) }) {
                        out.append((containerPath, "\(tag)\(identifier) -> \(uuid)"))
                    }
                }
                if !out.isEmpty { break }
            }
            return out
        }

        var appScanned = 0, groupsScanned = 0
        let appMatches = scanRoots([
            "/private/var/mobile/Containers/Data/Application",
            "/var/mobile/Containers/Data/Application",
            "/private/var/containers/Data/Application",
        ], "", &appScanned)
        // app extensions (PluginKitPlugin) — same metadata shape, another
        // place session state hides
        let pluginMatches = scanRoots([
            "/private/var/mobile/Containers/Data/PluginKitPlugin",
            "/var/mobile/Containers/Data/PluginKitPlugin",
        ], "", &appScanned)
        nlog("containers: \(appMatches.count) app container(s) matched (scanned \(appScanned))")
        // Shared App Group containers survive a main-container wipe — a
        // classic place for a session token to hide (the OKCupid case).
        let groupMatches = scanRoots([
            "/private/var/mobile/Containers/Shared/AppGroup",
            "/var/mobile/Containers/Shared/AppGroup",
        ], "[group] ", &groupsScanned)
        nlog("containers: \(groupMatches.count) app-group container(s) matched (scanned \(groupsScanned))")

        let matched = appMatches + pluginMatches + groupMatches

        if let pid = nukeFindPid("containermanagerd") {
            kill(pid, SIGKILL)
            usleep(100_000)
        }

        var totalItems = 0
        for app in matched {
            // Work list: skeleton-dir items + top-level non-essentials.
            // A dir that refuses to list natively gets opened ONCE (serial,
            // cheap) — the whole-tree pre-open storm is gone from this path.
            var work: [String] = []
            for dir in nukeSkeletonDirs {
                let dirPath = "\(app.path)/\(dir)"
                var items = nukeListDir(dirPath, fm)
                if items == nil {
                    _ = nukeOpenTree(dirPath, fm)
                    items = nukeListDir(dirPath, fm)
                }
                for item in items ?? [] { work.append("\(dirPath)/\(item)") }
            }
            var top = nukeListDir(app.path, fm)
            if top == nil {
                _ = nukeOpenTree(app.path, fm)
                top = nukeListDir(app.path, fm)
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
                    for f in items {
                        var st = stat()
                        if lstat(f.path, &st) == 0 { live.append(f) }
                    }
                    if live.count < items.count { nlog("containers: \(items.count - live.count) item(s) vanished — skipped") }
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
                                totalItems += nukeWeight(f.path)
                            } else if nukeRemoveItem(f.path, fm) || nukeRemoveItem(f.path, fm) {
                                totalItems += nukeWeight(f.path)
                            } else {
                                errors.append("kept \(f.path)")
                                var kst = stat()
                                if lstat(f.path, &kst) == 0 {
                                    let w = nukeWeight(f.path)
                                    nlog("containers: KEPT \(f.path) [mode=\(String(kst.st_mode, radix: 8)) uid=\(kst.st_uid) gid=\(kst.st_gid) flags=0x\(String(kst.st_flags, radix: 16))]\(w > 1 ? " (\(w) files inside)" : "")")
                                } else {
                                    nlog("containers: KEPT \(f.path)")
                                }
                            }
                        }
                    } else {
                        for f in live {
                            if nukeRemoveItem(f.path, fm) || nukeRemoveItem(f.path, fm) {
                                totalItems += nukeWeight(f.path)
                            } else {
                                errors.append("kept \(f.path)")
                                var kst = stat()
                                if lstat(f.path, &kst) == 0 {
                                    let w = nukeWeight(f.path)
                                    nlog("containers: KEPT \(f.path) [mode=\(String(kst.st_mode, radix: 8)) uid=\(kst.st_uid) gid=\(kst.st_gid) flags=0x\(String(kst.st_flags, radix: 16))]\(w > 1 ? " (\(w) files inside)" : "")")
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
            for dir in nukeSkeletonDirs {
                if let items = nukeListDir("\(app.path)/\(dir)", fm) { leftover += items.count }
            }
            if let top = nukeListDir(app.path, fm) {
                for entry in top where !nukeEssentialNames.contains(entry) && !nukeSkeletonDirs.contains(entry) { leftover += 1 }
            }
            let uuidName = app.path.split(separator: "/").suffix(1).first.map(String.init) ?? "?"
            nlog("verify containers \(uuidName): \(leftover == 0 ? "PASS (0 leftovers)" : "WARN (\(leftover) leftover item(s))")")
        }
        return (matched.count, totalItems,
                appMatches.map { $0.info }, groupMatches.map { $0.info },
                groupsScanned)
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

    // Non-directory item count under path (same semantics as the save
    // engine's countFiles) — so a removed dir reports its file count and
    // the nuke's numbers reconcile with the restore's.
    private func nukeCountFiles(_ path: String) -> Int {
        guard let en = FileManager.default.enumerator(atPath: path) else { return 0 }
        var n = 0
        while let rel = en.nextObject() as? String {
            var st = stat()
            if lstat("\(path)/\(rel)", &st) == 0, (st.st_mode & S_IFMT) != S_IFDIR { n += 1 }
        }
        return n
    }

    // Delete-reporting weight: dirs count their files, plain items count 1.
    private func nukeWeight(_ path: String) -> Int {
        var st = stat()
        if lstat(path, &st) == 0, (st.st_mode & S_IFMT) == S_IFDIR {
            return max(1, nukeCountFiles(path))
        }
        return 1
    }

    // Parallel native delete of one path. Plain fm.removeItem ONLY — never
    // vfs_*/DarkSword/logger per item. A path that can't even be lstat'd
    // counts as VANISHED (gone is the goal in a nuke — churn deleting it
    // first is a win); refusals are collected for the serial pass.
    private func nukeDeleteNative(_ path: String, run: NukeDeleteRun) {
        var st = stat()
        var statOK = lstat(path, &st) == 0
        if !statOK {
            usleep(1000) // transient retry, same as the save engine
            statOK = lstat(path, &st) == 0
        }
        guard statOK else {
            run.lock.lock(); run.vanished += 1; run.lock.unlock()
            return
        }
        run.slots.wait()
        let weight = nukeWeight(path)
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
        if ok { run.removed += weight } else { run.failed.append((path, why)) }
        run.lock.unlock()
    }

    // List a directory's entries: FileManager first, privileged VFS fallback.
    private func nukeListDir(_ path: String, _ fm: FileManager) -> [String]? {
        if let items = try? fm.contentsOfDirectory(atPath: path) { return items }
        if let entries = mgr.vfslistdir(path: path) { return entries.map { $0.name } }
        return nil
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

    // Shared list → match → delete → verify for system dirs that name entries
    // by bundle ID (SplashBoard snapshots, UserNotifications, PushStore).
    // leftover == -1 means the root exists but could not be listed even after
    // escalation — reported as failure, never as "nothing to do".
    private func nukeWipeDirMatches(root: String, keywords: [String], label: String, fm: FileManager) -> (matched: Int, removed: Int, leftover: Int) {
        var st = stat()
        guard stat(root, &st) == 0 else {
            nlog("\(label): \(root) absent — nothing to do")
            return (0, 0, 0)
        }
        vfs_make_accessible(root, true)
        guard let entries = nukeListDir(root, fm) else {
            nlog("\(label): cannot list \(root) — FAILED")
            return (0, 0, -1)
        }
        let matches = entries.filter { e in
            let lower = e.lowercased()
            return keywords.contains(where: { lower.contains($0) })
        }
        nlog("\(label): \(matches.count)/\(entries.count) entrie(s) matched in \(root)")
        var removed = 0
        for m in matches {
            _ = nukeOpenTree("\(root)/\(m)", fm)
            if nukeRemoveItem("\(root)/\(m)", fm) {
                removed += 1
                nlog("\(label): removed \(m)")
            } else {
                nlog("\(label): KEPT \(m)")
            }
        }
        // verify: re-list; nothing matching may remain
        var leftover = 0
        if let after = nukeListDir(root, fm) {
            leftover = after.filter { e in
                let lower = e.lowercased()
                return keywords.contains(where: { lower.contains($0) })
            }.count
        }
        nlog("verify \(label): \(leftover == 0 ? "PASS (0 matches remain)" : "FAIL (\(leftover) remain)")")
        return (matches.count, removed, leftover)
    }

    // Phase 5 — app-switcher snapshot cards. These freeze real UI (chats,
    // names, photos) into PNGs that outlive the app itself.
    private func nukeSplashBoard(_ keywords: [String], errors: inout [String]) -> (removed: Int, ok: Bool) {
        let r = nukeWipeDirMatches(root: "/private/var/mobile/Library/SplashBoard/Snapshots", keywords: keywords, label: "splashboard", fm: FileManager.default)
        if r.leftover != 0 { errors.append("splashboard: wipe incomplete") }
        return (r.removed, r.leftover == 0)
    }

    // Phase 6 — notification grants history + delivered/scheduled text.
    private func nukeUserNotifications(_ keywords: [String], errors: inout [String]) -> (removed: Int, ok: Bool) {
        let r = nukeWipeDirMatches(root: "/private/var/mobile/Library/UserNotifications", keywords: keywords, label: "notifications", fm: FileManager.default)
        // usernoted caches the delivered/scheduled sets in RAM — kill it or it
        // rewrites the store after the wipe (same disease as cfprefsd).
        if let pid = nukeFindPid("usernoted") {
            if kill(pid, SIGKILL) == 0 {
                nlog("notifications: killed usernoted(\(pid)) — RAM store dropped")
                usleep(100_000)
            } else {
                nlog("notifications: kill usernoted(\(pid)) FAILED errno=\(errno)")
            }
        } else {
            nlog("notifications: usernoted not running (nothing to flush)")
        }
        if r.leftover != 0 { errors.append("notifications: wipe incomplete") }
        return (r.removed, r.leftover == 0)
    }

    // Phase 7 — per-app APNs state (push tokens tie the device to the account).
    private func nukePushStore(_ keywords: [String], errors: inout [String]) -> (removed: Int, ok: Bool) {
        let r = nukeWipeDirMatches(root: "/private/var/mobile/Library/SpringBoard/PushStore", keywords: keywords, label: "pushstore", fm: FileManager.default)
        // apsd holds push topics/tokens in RAM — flush before they rewrite.
        if let pid = nukeFindPid("apsd") {
            if kill(pid, SIGKILL) == 0 {
                nlog("pushstore: killed apsd(\(pid)) — push state dropped")
                usleep(100_000)
            } else {
                nlog("pushstore: kill apsd(\(pid)) FAILED errno=\(errno)")
            }
        } else {
            nlog("pushstore: apsd not running (nothing to flush)")
        }
        if r.leftover != 0 { errors.append("pushstore: wipe incomplete") }
        return (r.removed, r.leftover == 0)
    }

    // Phase 8 — shared Safari cookie jar. ASWebAuthenticationSession signs in
    // through Safari's jar, so session cookies survive every container wipe.
    // Parse the binary .binarycookies v1 format, drop records whose domain
    // matches a target keyword, rewrite the jar, re-parse to prove it's clean.
    private func nukeSafariCookies(_ keywords: [String], errors: inout [String]) -> (removed: Int, ok: Bool) {
        let dir = "/private/var/mobile/Library/Cookies"
        let path = "\(dir)/Cookies.binarycookies"
        let fm = FileManager.default
        var st = stat()
        guard stat(path, &st) == 0 else {
            nlog("cookies: no shared jar at \(path) — 0 residue possible")
            return (0, true)
        }
        vfs_make_accessible(dir, true)
        vfs_make_accessible(path, true)
        guard let data = fm.contents(atPath: path) else {
            errors.append("cookies: jar unreadable")
            nlog("cookies: FAIL — jar unreadable at \(path)")
            return (0, false)
        }
        guard let jar = BinaryCookieJar(data: data) else {
            // Never blind-delete the whole jar: a format change would cost
            // every Safari login on the device. Bail loudly instead.
            errors.append("cookies: jar parse failed (format changed?) — left untouched")
            nlog("cookies: FAIL — parse failed, jar left untouched")
            return (0, false)
        }
        let matches = jar.records.indices.filter { i in
            let domain = jar.records[i].domain.lowercased()
            return keywords.contains(where: { domain.contains($0) })
        }
        if matches.isEmpty {
            nlog("cookies: 0 target-domain record(s) across \(jar.records.count) — jar already clean")
            nlog("verify cookies: PASS (0 residue)")
            return (0, true)
        }
        for i in matches { nlog("cookies: dropping \(jar.records[i].domain)") }
        let matchSet = Set(matches)
        let kept = jar.records.indices.filter { !matchSet.contains($0) }.map { jar.records[$0].raw }
        let rebuilt = BinaryCookieJar.build(records: kept)
        guard nukeRemoveItem(path, fm) else {
            errors.append("cookies: could not replace jar")
            nlog("cookies: FAIL — original jar undeletable")
            return (0, false)
        }
        guard fm.createFile(atPath: path, contents: rebuilt) else {
            errors.append("cookies: rewrite failed")
            nlog("cookies: FAIL — createFile failed after delete")
            return (0, false)
        }
        nlog("cookies: jar rewritten (\(data.count) -> \(rebuilt.count) bytes, \(matches.count) record(s) dropped)")
        // verify: re-parse the rewritten jar — no target domain may remain
        guard let check = fm.contents(atPath: path), let jar2 = BinaryCookieJar(data: check) else {
            errors.append("cookies: post-write re-parse failed")
            nlog("cookies: verify FAIL — rewritten jar unreadable/unparseable")
            return (matches.count, false)
        }
        let residual = jar2.records.filter { rec in
            let domain = rec.domain.lowercased()
            return keywords.contains(where: { domain.contains($0) })
        }.count
        nlog("verify cookies: \(residual == 0 ? "PASS (0 target records, \(jar2.records.count) kept)" : "FAIL (\(residual) remain)")")
        if residual > 0 { errors.append("cookies: \(residual) record(s) survived rewrite") }
        return (matches.count, residual == 0)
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
        let dbPath = "/private/var/mobile/Library/TCC/TCC.db"
        var st = stat()
        guard stat(dbPath, &st) == 0 else {
            nlog("tcc: TCC.db not found at \(dbPath) — nothing to do")
            return (0, true)
        }
        vfs_make_accessible(dbPath, true)
        for daemon in ["tccd", "locationd"] {
            if let pid = nukeFindPid(daemon) {
                if kill(pid, SIGKILL) == 0 {
                    nlog("tcc: killed \(daemon)(\(pid)) — RAM cache dropped")
                    usleep(150_000)
                } else {
                    nlog("tcc: kill \(daemon)(\(pid)) FAILED errno=\(errno)")
                }
            } else {
                nlog("tcc: \(daemon) not running (nothing to flush)")
            }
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

        sqlite3_exec(db, "BEGIN IMMEDIATE", nil, nil, nil)
        var total = 0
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
                    }
                }
                sqlite3_finalize(stmt)
            }
        }
        sqlite3_exec(db, "COMMIT", nil, nil, nil)
        sqlite3_exec(db, "PRAGMA wal_checkpoint(TRUNCATE)", nil, nil, nil)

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
    private func nlog(_ msg: String) {
        let ms = Int(Date().timeIntervalSince(Self.nukeT0) * 1000)
        globallogger.log("[nuke +\(ms)ms] \(msg)")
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
        lines.append("[containers] \(r.containerItems) items from \(r.containersWiped) container(s)")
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
        lines.append("[splashboard] \(r.sbRemoved) snapshot item(s) removed")
        lines.append("[notifications] \(r.unRemoved) store item(s) removed")
        lines.append("[pushstore] \(r.psRemoved) pushstore(s) removed")
        lines.append("[cookies] \(r.ckRemoved) cookie record(s) dropped")
        lines.append("[pasteboard] \(r.pbOK ? "CLEARED+VERIFIED" : "FAILED")")
        lines.append("[tcc] \(r.tccDeleted) row(s) deleted")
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

    private func nukeFindPid(_ name: String) -> pid_t? {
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
    private func nukeKillTargetProcs(_ keywords: [String]) -> [String] {
        var killed: [String] = []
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
            var procPath = ""
            if !commMatch {
                var buf = [CChar](repeating: 0, count: Int(MAXPATHLEN))
                if proc_pidpath(pid, &buf, UInt32(buf.count)) > 0 {
                    procPath = String(cString: buf).lowercased()
                    // extension paths always sit inside the host .app bundle
                    pathMatch = keywords.contains(where: { procPath.contains($0) })
                }
            }
            guard commMatch || pathMatch else { continue }
            if kill(pid, SIGKILL) == 0 {
                let how = commMatch ? "comm" : "path"
                nlog("kill \(pname)(\(pid)) via \(how)\(pathMatch && !commMatch ? " [ext]" : "")")
                killed.append("\(pname)(\(pid))\(pathMatch && !commMatch ? " [ext]" : "")")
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
            if let dict = try? PropertyListSerialization.propertyList(from: data, format: nil) as? NSDictionary,
               let bid = dict["MCMMetadataIdentifier"] as? String { return bid }
        }
        if mgr.vfsready, let data = mgr.vfsread(path: metaPaths[0], maxSize: 64 * 1024) {
            if let dict = try? PropertyListSerialization.propertyList(from: data, format: nil) as? NSDictionary,
               let bid = dict["MCMMetadataIdentifier"] as? String { return bid }
        }
        return nil
    }

    private func refreshselectedmethod() {
        if let raw = UserDefaults.standard.string(forKey: "selectedmethod"),
           let m = method(rawValue: raw) {
            selectedmethod = m
        }
    }
}

// Camera session/preview classes and the frame decoder now live in
// CameraSupport.swift (split out to cut this file's type-check time).
