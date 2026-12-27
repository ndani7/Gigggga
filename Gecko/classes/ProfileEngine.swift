//
//  ProfileEngine.swift
//  gecko
//
//  Profile capture / nuke / restore engine. "Save" archives everything the
//  nuke would remove, then removes it (device leaves clean, identity stored).
//  "Switch" restores a selected profile after its caller has checked in any
//  active live profile that is being left.
//  Mirrors the ContentView nuke's discipline: escalation ladder, daemon
//  flushes, transactions, and a verify line for every phase.
//

import Foundation
import SQLite3
import UIKit
import CryptoKit
import Security

// MARK: - Target definitions

struct ProfileTargetDef: Codable {
    let label: String
    let keywords: [String]
    let groups: [String]

    init(label: String, keywords: [String], groups: [String] = []) {
        self.label = label
        self.keywords = keywords
        self.groups = groups
    }
}

struct NukeAuthScope {
    let bundleIdentifiers: [String]
    let keychainGroups: [String]
    let appGroupIdentifiers: [String]
    let entitlementSources: Int
    let discoveryComplete: Bool
}

enum ProfileTargets {
    static let all: [ProfileTargetDef] = [
        ProfileTargetDef(label: "Hinge", keywords: ["hinge", "co.hinge"], groups: []),
        ProfileTargetDef(label: "Tinder", keywords: ["tinder", "cardify"], groups: []),
        ProfileTargetDef(label: "Snapchat", keywords: ["snapchat", "toyopagroup", "picabo"], groups: ["group.snapchat.picaboo"]),
        ProfileTargetDef(label: "Instagram", keywords: ["instagram", "burbn", "facebook.com", "group.com.facebook.family", "mh9gu9k5px.platformfamily", "mh9gu9k5px.shared"],
                         groups: ["group.com.facebook.family", "MH9GU9K5PX.platformFamily", "MH9GU9K5PX.shared", "group.com.burbn.family", "group.com.burbn.instagram"]),
        ProfileTargetDef(label: "OKCupid", keywords: ["okcupid", "okc"], groups: []),
        ProfileTargetDef(label: "Reddit", keywords: ["reddit"], groups: []),
        // Gecko target roster, grafted onto GECKO's existing profile engine.
        ProfileTargetDef(label: "Badoo", keywords: ["badoo", "com.badoo"], groups: ["group.com.badoo.Badoo"]),
        ProfileTargetDef(label: "Feeld", keywords: ["feeld", "3nder", "threender"], groups: []),
        ProfileTargetDef(label: "TikTok", keywords: ["tiktok", "musically", "zhiliaoapp"], groups: ["group.com.zhiliaoapp.shared"]),
        ProfileTargetDef(label: "Threads", keywords: ["threads", "barcelona"], groups: ["group.com.burbn.family", "group.com.metaplatforms.family"]),
        ProfileTargetDef(label: "Vinted", keywords: ["vinted"], groups: ["4Y2CNF6C99.com.vinted.keychain-group"]),
        ProfileTargetDef(label: "Meta", keywords: ["facebook", "messenger", "metaplatforms"], groups: ["group.com.facebook.family", "group.com.metaplatforms.family", "group.com.facebook.msysstorage"]),
        // Clapper: Video, Live, Chat (App Store id1522122685). Match the full
        // reverse-DNS bundle ID and vendor token rather than the generic word
        // "video"; "clapper" also covers the localized display name, process
        // name and any vendor-scoped containers/cookie domains. App Groups
        // and keychain groups are read from Clapper's signed entitlements at
        // action time; no guessed group IDs are seeded here.
        ProfileTargetDef(label: "Clapper", keywords: ["clapper", "newsclapper", "com.newsclapper.video"], groups: []),
    ]

    // The built-in list plus every target added from "Your Installed Apps".
    static func effective() -> [ProfileTargetDef] {
        let custom = CustomTargetStore.load()
        guard !custom.isEmpty else { return all }
        return all + custom.filter { entry in
            !all.contains { $0.label.caseInsensitiveCompare(entry.label) == .orderedSame }
        }
    }
}

// MARK: - Installed-app targets ("Your Installed Apps")

enum CustomTargetStore {
    static var fileURL: URL {
        FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("custom_targets.json")
    }

    // Over-broad tokens would make contains()-based keyword matching hit
    // unrelated apps, so generic company-word components never become
    // keywords.
    private static let stopList: Set<String> = [
        "app", "apps", "inc", "llc", "ltd", "co", "com", "ios", "mobile",
        "software", "tech", "digital", "studio", "group", "the", "and",
        "solution", "solutions", "dev", "devs", "lab", "labs",
    ]

    static func load() -> [ProfileTargetDef] {
        guard let data = try? Data(contentsOf: fileURL),
              let targets = try? JSONDecoder().decode([ProfileTargetDef].self, from: data)
        else { return [] }
        return targets
    }

    static func save(_ targets: [ProfileTargetDef]) {
        guard let data = try? JSONEncoder().encode(targets) else { return }
        try? data.write(to: fileURL, options: .atomic)
    }

    static func add(_ target: ProfileTargetDef) {
        var targets = load()
        guard !targets.contains(where: { $0.label.caseInsensitiveCompare(target.label) == .orderedSame }) else { return }
        targets.append(target)
        save(targets)
    }

    static func remove(label: String) {
        var targets = load()
        targets.removeAll { $0.label.caseInsensitiveCompare(label) == .orderedSame }
        save(targets)
    }

    // Derives a working target from an installed app. The display name and the
    // distinctive bundle-id components drive keyword matching; the exact
    // keychain groups and app groups are parsed from the app's real
    // entitlements at action time by discoverAuthScope.
    static func target(forInstalledApp bundleID: String, name: String) -> ProfileTargetDef {
        let normalizedBundleID = bundleID.lowercased()
        let components = normalizedBundleID.split(separator: ".").map(String.init)
        var keywords = Set<String>([normalizedBundleID])
        for component in components.dropFirst() where component.count >= 3 && !stopList.contains(component) {
            keywords.insert(component)
        }
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let label = trimmedName.isEmpty ? (components.last ?? bundleID) : trimmedName
        if label.count >= 3 && !stopList.contains(label.lowercased()) {
            keywords.insert(label.lowercased())
        }
        return ProfileTargetDef(label: label, keywords: keywords.sorted(), groups: [])
    }
}

// MARK: - Outcomes

struct ProfileSaveOutcome {
    var keychainCaptured = 0
    var keychainAuxCaptured = 0
    var keychainDeleted = 0
    var apnCaptured = 0
    var containersCaptured = 0
    var containerItems = 0
    var systemCaptured = 0
    var tccCaptured = 0
    var cookiesCaptured = 0
    var resolvedKeychainGroups = 0
    var resolvedAppGroups = 0
    var mgUUID1 = "?"
    var mgUUID2 = "?"
    var bundleID = "unknown"
    var archiveVerified = false
    var liveStateModified = false
    var rollbackAttempted = false
    var rollbackSucceeded = false
    var rollbackErrors: [String] = []
    var requiresReboot = false
    var verified = false
    var errors: [String] = []
}

struct ProfileSwitchOutcome {
    var keychainRestored = 0
    var keychainAuxRestored = 0
    var apnRestored = 0
    var apnRegistryReloaded = true
    var containerItems = 0
    var systemRestored = 0
    var tccRestored = 0
    var cookiesRestored = 0
    var resolvedKeychainGroups = 0
    var resolvedAppGroups = 0
    var mgOK = false
    var liveStateModified = false
    var rollbackAttempted = false
    var rollbackSucceeded = false
    var recoveryArchivePath: String?
    var rollbackErrors: [String] = []
    var requiresReboot = false
    var targetRelaunches = 0
    var checkedInProfile: ProfileSaveOutcome?
    var verified = false
    var errors: [String] = []
}

private struct ArchivedProfileIdentity: Decodable {
    let mgUUID1: String
    let mgUUID2: String
    let identifiers: [String: String]
}

// MARK: - Engine

final class ProfileEngine {
    static let shared = ProfileEngine()
    private init() {}

    var log: (String) -> Void = { msg in globallogger.log("[profile] \(msg)") }

    private let fm = FileManager.default
    private var mgr: GeckoManager { GeckoManager.shared }

    private let keychainDir = "/private/var/Keychains"
    private let keychainTables = ["genp", "inet", "cert", "keys"]
    private let nameTables: Set<String> = ["genp", "inet"]
    private let skeletonDirs: Set<String> = ["Documents", "Library", "tmp", "SystemData"]
    private let essentialNames: Set<String> = [
        ".com.apple.mobile_container_manager.metadata.plist",
        ".com.apple.mobile_container_manager",
    ]
    private let mgPath = "/var/containers/Shared/SystemGroup/systemgroup.com.apple.mobilegestaltcache/Library/Caches/com.apple.MobileGestalt.plist"

    // Items still missing at dst after copyTree's tiers (see copyTree) —
    // the restore path uses this for a dst-side open+retry pass.
    private(set) var lastCopyFailed: [(path: String, reason: String)] = []
    private(set) var lastKeychainCaptureSucceeded = false
    private(set) var lastKeychainAuxCaptureSucceeded = false
    private(set) var lastKeychainAuxRestoreSucceeded = false
    private(set) var lastKeychainSweepSucceeded = false
    private(set) var lastKeychainSweepFailure: String?
    private(set) var lastSystemOperationSucceeded = true
    private(set) var lastCookieOperationSucceeded = true
    private(set) var lastTCCOperationSucceeded = true
    // Proof that the destructive TCC DELETE completed. It is recorded before
    // the protected-daemon batch restarts tccd, because RemoteCall into a
    // freshly respawned tccd can fail while its exception threads are settling.
    private var lastTCCResetPassed = false
    private var lastTCCResetPostDeleteRows: Int?
    private var preparedKeychainPath: String?
    private var preparedKeychainWritable = false
    private var lastKeychainAccessFailure: String?
    private(set) var lastAPNCaptureSucceeded = true
    private(set) var lastAPNSweepSucceeded = true
    private(set) var lastAPNRestoreSucceeded = true
    private(set) var lastAPNRegistryReloaded = true
    // Container registration identifiers are immutable for the lifetime of an
    // MCM allocation. Cache parsed plist results behind an inode/size/time
    // fingerprint so the settled verification pass performs cheap lstat calls
    // instead of reparsing ~1,000 metadata plists. Reinstall/re-registration
    // changes the fingerprint and forces a fresh read.
    private let containerMetadataCacheLock = NSLock()
    private var containerMetadataCache: [String: (fingerprint: String, identifier: String)] = [:]
    private(set) var lastContainerScanSucceeded = true
    // Updated by currentSystemRoots(). Callers fail closed when a container
    // family exists but cannot be enumerated, or when duplicate registrations
    // would otherwise collide in one archive label.
    private var lastSystemRootDiscoverySucceeded = true

    // Daemons that recreate files mid-wipe — the ENOTEMPTY treadmill that
    // makes uid-501 0777 dirs refuse to delete. NOTE: cacheDelete's
    // process is literally named "deleted"; the time_in_app dbs are churned
    // by duetexpertd. They respawn fast, so container wipes run under a
    // sentinel that keeps them down for the whole window.
    private let churnDaemons = ["cloudd", "bird", "nsurlsessiond", "deleted", "duetexpertd"]
    // Protected cache owners that reject Gecko's uid-501 SIGKILL. Profile
    // mutation stages all on-disk changes first, then invalidates these exact
    // old processes in the same short launchd RemoteCall session as lsd.
    private let protectedCacheDaemons = [
        "securityd", "apsd", "containermanagerd", "cfprefsd",
        "usernoted", "cookied", "tccd", "locationd",
        "splashboardd", "pasted",
    ]

    // TCC handling is now enabled through the tccd RemoteCall path: SQL
    // executes in tccd's own process context (same dyld shared cache
    // addresses), bypassing gecko's sandbox entirely. The legacy direct-access
    // path remains as a fallback. Flip to true to disable all TCC handling.
    static let tccHandlingDisabled = false

    private func killChurnDaemons() {
        for name in churnDaemons { killDaemon(name) }
    }

    private func silentlyKillIfRunning(_ name: String) {
        if let pid = findPid(name) { kill(pid, SIGKILL) }
    }

    private final class SentinelStopBox {
        private let lock = NSLock()
        private let wake = DispatchSemaphore(value: 0)
        private var stopped = false

        func shouldStop() -> Bool {
            lock.lock()
            defer { lock.unlock() }
            return stopped
        }

        func requestStop() {
            lock.lock()
            stopped = true
            lock.unlock()
            wake.signal()
        }

        func waitForStop(timeout: DispatchTimeInterval) -> Bool {
            if shouldStop() { return true }
            return wake.wait(timeout: .now() + timeout) == .success
        }
    }

    private final class TargetSentinelBox {
        private let lock = NSLock()
        private var stopped = false
        private var kills = 0

        func shouldStop() -> Bool {
            lock.lock()
            defer { lock.unlock() }
            return stopped
        }

        func addKills(_ count: Int) {
            guard count > 0 else { return }
            lock.lock()
            kills += count
            lock.unlock()
        }

        func requestStop() {
            lock.lock()
            stopped = true
            lock.unlock()
        }

        func killCount() -> Int {
            lock.lock()
            defer { lock.unlock() }
            return kills
        }
    }

    private final class TargetSentinelHandle {
        private let box: TargetSentinelBox
        private let finished: DispatchGroup
        private let lock = NSLock()
        private var stoppedResult: Int?

        init(box: TargetSentinelBox, finished: DispatchGroup) {
            self.box = box
            self.finished = finished
        }

        func killCount() -> Int { box.killCount() }

        func stop() -> Int {
            lock.lock()
            if let result = stoppedResult {
                lock.unlock()
                return result
            }
            box.requestStop()
            lock.unlock()
            finished.wait()
            let result = box.killCount()
            lock.lock()
            stoppedResult = result
            lock.unlock()
            return result
        }
    }

    // Re-kills the churn set every 500 ms until the returned closure runs —
    // a respawned daemon can't resurrect files if it never lives long
    // enough to write them. Silent (no per-kill logging).
    func startChurnSentinel() -> () -> Void {
        let box = SentinelStopBox()
        let finished = DispatchGroup()
        finished.enter()
        DispatchQueue.global(qos: .utility).async {
            defer { finished.leave() }
            while !box.shouldStop() {
                for name in self.churnDaemons { self.silentlyKillIfRunning(name) }
                if box.waitForStop(timeout: .milliseconds(500)) { break }
            }
        }
        return {
            box.requestStop()
            finished.wait()
        }
    }

    // Keep the target and every bundled extension dead throughout a restore.
    // A notification/share extension that opens a half-restored database can
    // rewrite logged-out state even though the final file counts look valid.
    private func startTargetSentinel(_ keywords: [String]) -> () -> Int {
        let handle = startTargetSentinelMonitor(keywords)
        return { handle.stop() }
    }

    private func startTargetSentinelMonitor(_ keywords: [String]) -> TargetSentinelHandle {
        let box = TargetSentinelBox()
        let finished = DispatchGroup()
        finished.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            defer { finished.leave() }
            while !box.shouldStop() {
                var killed = 0
                for pid in self.matchingTargetPids(keywords) {
                    if kill(pid, SIGKILL) == 0 { killed += 1 }
                }
                box.addKills(killed)
                usleep(50_000)
            }
        }
        return TargetSentinelHandle(box: box, finished: finished)
    }

    // MARK: Process helpers

    @discardableResult
    func findPid(_ name: String) -> pid_t? {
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
                ptr.withMemoryRebound(to: CChar.self, capacity: Int(MAXCOMLEN) + 1) { String(cString: $0) }
            }
            if pname == name { return proc.kp_proc.p_pid }
        }
        return nil
    }

    @discardableResult
    func killDaemon(_ name: String) -> Bool {
        guard let pid = findPid(name) else {
            log("kill \(name): not running")
            return false
        }
        // Fast staging signal. Root/_wireless jobs can reject this uid-501
        // signal; profile mutation later includes every required survivor in
        // its single exit-proven protected-daemon launchd batch.
        let ok = kill(pid, SIGKILL) == 0
        log("kill \(name)(\(pid)): \(ok ? "flushed" : "direct denied errno=\(errno) (shared protected-daemon batch owns exit proof)")")
        // SIGKILL delivery is immediate; the short settle just keeps a
        // respawned daemon from rewriting state inside our window.
        if ok { usleep(30_000) }
        return ok
    }

    @discardableResult
    func killTargetProcs(_ keywords: [String]) -> Int {
        var killed = 0
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0]
        var size = 0
        guard sysctl(&mib, 4, nil, &size, nil, 0) == 0 else { return 0 }
        let count = size / MemoryLayout<kinfo_proc>.stride
        var procs = [kinfo_proc](repeating: kinfo_proc(), count: count)
        guard sysctl(&mib, 4, &procs, &size, nil, 0) == 0 else { return 0 }
        let selfPid = getpid()
        for proc in procs {
            let pname = withUnsafePointer(to: proc.kp_proc.p_comm) { ptr in
                ptr.withMemoryRebound(to: CChar.self, capacity: Int(MAXCOMLEN) + 1) { String(cString: $0) }
            }
            let pid = proc.kp_proc.p_pid
            if pid == selfPid { continue }
            let commMatch = keywords.contains(where: { pname.lowercased().contains($0) })
            var pathMatch = false
            if !commMatch {
                var buf = [CChar](repeating: 0, count: Int(MAXPATHLEN))
                if proc_pidpath(pid, &buf, UInt32(buf.count)) > 0 {
                    let procPath = String(cString: buf).lowercased()
                    pathMatch = keywords.contains(where: { procPath.contains($0) })
                }
            }
            guard commMatch || pathMatch else { continue }
            if kill(pid, SIGKILL) == 0 {
                killed += 1
                log("kill \(pname)(\(pid))")
            }
        }
        if killed > 0 { usleep(30_000) }
        return killed
    }

    func matchingTargetPids(_ keywords: [String]) -> [pid_t] {
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0]
        var size = 0
        guard sysctl(&mib, 4, nil, &size, nil, 0) == 0 else { return [] }
        let count = size / MemoryLayout<kinfo_proc>.stride
        var procs = [kinfo_proc](repeating: kinfo_proc(), count: count)
        guard sysctl(&mib, 4, &procs, &size, nil, 0) == 0 else { return [] }
        let selfPid = getpid()
        var result: [pid_t] = []
        for proc in procs {
            let pid = proc.kp_proc.p_pid
            if pid == selfPid { continue }
            let pname = withUnsafePointer(to: proc.kp_proc.p_comm) { ptr in
                ptr.withMemoryRebound(to: CChar.self, capacity: Int(MAXCOMLEN) + 1) {
                    String(cString: $0).lowercased()
                }
            }
            var matches = keywords.contains(where: { pname.contains($0) })
            if !matches {
                var buf = [CChar](repeating: 0, count: Int(MAXPATHLEN))
                if proc_pidpath(pid, &buf, UInt32(buf.count)) > 0 {
                    let path = String(cString: buf).lowercased()
                    matches = keywords.contains(where: { path.contains($0) })
                }
            }
            if matches { result.append(pid) }
        }
        return result
    }

    // SIGKILL is asynchronous. Require two quiet observations so a snapshot
    // never races an exiting or immediately relaunched app extension.  The
    // kill-reporting form lets transactional callers distinguish an already
    // quiet target from a post-capture relaunch that this helper had to kill.
    private func quiesceTargetObservingKills(
        _ keywords: [String]
    ) -> (quiet: Bool, killed: Int) {
        var killed = 0
        for _ in 0..<10 {
            killed += killTargetProcs(keywords)
            usleep(100_000)
            let firstQuietCheck = killTargetProcs(keywords)
            killed += firstQuietCheck
            if firstQuietCheck == 0 {
                usleep(100_000)
                let secondQuietCheck = killTargetProcs(keywords)
                killed += secondQuietCheck
                if secondQuietCheck == 0 { return (true, killed) }
            }
        }
        log("kill target: FAILED to reach a quiet process set")
        return (false, killed)
    }

    func quiesceTarget(_ keywords: [String]) -> Bool {
        quiesceTargetObservingKills(keywords).quiet
    }

    // MARK: Filesystem helpers (same escalation ladder as the nuke)

    func listDir(_ path: String) -> [String]? {
        if let items = try? fm.contentsOfDirectory(atPath: path) { return items }
        if let entries = mgr.vfslistdir(path: path) { return entries.map { $0.name } }
        return nil
    }

    // Fallback for "Your Installed Apps" when LSApplicationWorkspace refuses
    // the query from this sandbox: walks the bundle-container root with kernel
    // access and reads each .app's Info.plist directly. Apple applications
    // (stock apps and their App Store updates, which also land in this root)
    // and this process are excluded. The caller must have prepared the
    // primitive; nothing here mutates any state.
    func discoverInstalledAppsPrivileged() -> [(bundleID: String, name: String)] {
        let selfBundleID = Bundle.main.bundleIdentifier ?? ""
        var results: [(bundleID: String, name: String)] = []
        var seen = Set<String>()

        func readInfoPlist(_ path: String) -> NSDictionary? {
            if let info = NSDictionary(contentsOfFile: path) { return info }
            guard vfs_make_accessible(path, false) == 0 else { return nil }
            return NSDictionary(contentsOfFile: path)
        }

        for root in ["/private/var/containers/Bundle/Application"] {
            guard let uuids = listDir(root) else {
                log("installed-apps: bundle container root is unreadable: \(root)")
                continue
            }
            for uuid in uuids {
                let parent = "\(root)/\(uuid)"
                guard let entries = listDir(parent) else { continue }
                for entry in entries where entry.hasSuffix(".app") {
                    let infoPath = "\(parent)/\(entry)/Info.plist"
                    guard let info = readInfoPlist(infoPath),
                          let bundleID = info["CFBundleIdentifier"] as? String,
                          !bundleID.isEmpty else {
                        log("installed-apps: unreadable or invalid bundle at \(parent)/\(entry)")
                        continue
                    }
                    if bundleID.hasPrefix("com.apple.") { continue }
                    if !selfBundleID.isEmpty,
                       selfBundleID.caseInsensitiveCompare(bundleID) == .orderedSame { continue }
                    guard seen.insert(bundleID).inserted else { continue }
                    let display = (info["CFBundleDisplayName"] as? String)
                        ?? (info["CFBundleName"] as? String) ?? ""
                    results.append((bundleID: bundleID, name: display.isEmpty ? bundleID : display))
                }
            }
        }
        log("installed-apps: privileged scan found \(results.count) user-installed app(s)")
        return results.sorted { $0.name.caseInsensitiveCompare($1.name) == .orderedAscending }
    }

    @discardableResult
    func openTree(_ path: String, depth: Int = 0) -> Int {
        if depth > 12 { return 0 }
        let resolvedPath = pathVariants(for: path).first { candidate in
            var candidateStatus = stat()
            return lstat(candidate, &candidateStatus) == 0
                && (candidateStatus.st_mode & S_IFMT) == S_IFDIR
        } ?? path
        var st = stat()
        guard lstat(resolvedPath, &st) == 0, (st.st_mode & S_IFMT) == S_IFDIR else { return 0 }
        vfs_make_accessible(resolvedPath, true)
        var dflags: UInt32 = 0
        if vfs_get_bsdflags(resolvedPath, &dflags) == 0, dflags != 0 {
            _ = vfs_set_bsdflags(resolvedPath, 0)
        }
        var opened = 1
        guard let items = listDir(resolvedPath) else { return opened }
        for item in items {
            let p = "\(resolvedPath)/\(item)"
            var cst = stat()
            guard lstat(p, &cst) == 0 else { continue }
            if (cst.st_mode & S_IFMT) == S_IFDIR {
                opened += openTree(p, depth: depth + 1)
            } else {
                var flags: UInt32 = 0
                if vfs_get_bsdflags(p, &flags) == 0, flags != 0 { _ = vfs_set_bsdflags(p, 0) }
            }
        }
        return opened
    }

    @discardableResult
    func removeItem(_ path: String) -> Bool {
        // Already-gone is success, not escalation. Restores pre-clean every
        // archived destination right after the switch-nuke emptied those
        // roots; paying the full privileged ladder per non-existent entry
        // (grants + vnode walks + sleeps, twice per path alias) turned the
        // apply phase into minutes of no-op kernel work.
        if pathIsAbsent(path) { return true }
        // Fast path first: once the tree is opened, most items delete via
        // plain FileManager. Escalation (warmpath + vnode patch per file —
        // an opendir + sibling-stat storm) only fires on failure. This is
        // the difference between 15 seconds and 2 on big containers.
        for candidate in pathVariants(for: path) {
            if (try? fm.removeItem(atPath: candidate)) != nil { return true }
            if unlinkViaParent(candidate) { return true }
            vfs_make_accessible(candidate, true)
            var flags: UInt32 = 0
            if vfs_get_bsdflags(candidate, &flags) == 0, flags != 0 {
                _ = vfs_set_bsdflags(candidate, 0)
            }
            if (try? fm.removeItem(atPath: candidate)) != nil { return true }
            _ = mgr.apfsown(path: candidate, uid: 501, gid: 501)
            if (try? fm.removeItem(atPath: candidate)) != nil { return true }
        // namecache misses can make the patch whiff — re-warm, patch again, retry
            vfs_make_accessible(candidate, true)
            if (try? fm.removeItem(atPath: candidate)) != nil { return true }
        // DataVault paths can reject full-path resolution even after a valid
        // sandbox grant. Resolve the already-granted parent once and unlink
        // the basename relative to that directory descriptor instead.
            if unlinkViaParent(candidate) { return true }
            if deleteDeep(candidate) { return true }
        }
        return pathVariants(for: path).allSatisfy { candidate in
            var status = stat()
            guard lstat(candidate, &status) != 0 else { return false }
            let code = errno
            return code == ENOENT || code == ENOTDIR
        }
    }

    // Only a real missing-path result is clean. EACCES/EPERM/EIO and other
    // lookup failures must remain visible to the caller as an incomplete wipe.
    private func pathIsAbsent(_ path: String) -> Bool {
        pathVariants(for: path).allSatisfy { candidate in
            var status = stat()
            if lstat(candidate, &status) == 0 { return false }
            let code = errno
            return code == ENOENT || code == ENOTDIR
        }
    }

    private func unlinkViaParent(_ path: String) -> Bool {
        let parent = (path as NSString).deletingLastPathComponent
        let name = (path as NSString).lastPathComponent
        let parentFD = open(parent, O_RDONLY | O_DIRECTORY)
        guard parentFD >= 0 else {
            let e = errno
            if vfs_remove_item_at(path) == 0 { return true }
            log("unlinkat: parent open failed errno=\(e) \(String(cString: strerror(e))); fd escalation failed for \(path)")
            return false
        }
        defer { close(parentFD) }

        var firstErrno: Int32 = 0
        let fileRC = name.withCString { unlinkat(parentFD, $0, 0) }
        if fileRC == 0 { return true }
        firstErrno = errno

        // If lstat itself is denied we do not know whether this is a file or
        // an empty directory. Trying AT_REMOVEDIR is safe: it cannot remove a
        // non-empty directory and returns ENOTDIR for regular files.
        let dirRC = name.withCString { unlinkat(parentFD, $0, AT_REMOVEDIR) }
        if dirRC == 0 { return true }
        let dirErrno = errno
        if vfs_remove_item_at(path) == 0 { return true }
        log("unlinkat: failed file errno=\(firstErrno) \(String(cString: strerror(firstErrno))); dir errno=\(dirErrno) \(String(cString: strerror(dirErrno))); fd escalation failed for \(path)")
        return false
    }

    private func deleteDeep(_ path: String) -> Bool {
        var st = stat()
        guard lstat(path, &st) == 0 else { return false }
        if (st.st_mode & S_IFMT) == S_IFDIR {
            if let items = listDir(path) {
                for item in items { _ = deleteDeep("\(path)/\(item)") }
            }
            if rmdir(path) == 0 { return true }
        } else {
            if unlink(path) == 0 { return true }
        }
        vfs_make_accessible(path, true)
        var flags: UInt32 = 0
        if vfs_get_bsdflags(path, &flags) == 0, flags != 0 { _ = vfs_set_bsdflags(path, 0) }
        if (st.st_mode & S_IFMT) == S_IFDIR, rmdir(path) == 0 { return true }
        if (st.st_mode & S_IFMT) != S_IFDIR, unlink(path) == 0 { return true }
        return unlinkViaParent(path)
    }

    private func copyRegularFileBytes(src: String, dst: String) -> Bool {
        var sourceStatus = stat()
        guard lstat(src, &sourceStatus) == 0,
              (sourceStatus.st_mode & S_IFMT) == S_IFREG else { return false }

        var sourceFD = open(src, O_RDONLY | O_CLOEXEC)
        if sourceFD < 0 {
            _ = vfs_make_accessible(src, false)
            sourceFD = open(src, O_RDONLY | O_CLOEXEC)
        }
        guard sourceFD >= 0 else { return false }
        defer { close(sourceFD) }

        let parent = (dst as NSString).deletingLastPathComponent
        let name = (dst as NSString).lastPathComponent
        try? fm.createDirectory(atPath: parent, withIntermediateDirectories: true)
        _ = vfs_make_accessible(parent, true)
        var parentFD = open(parent, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        if parentFD < 0 {
            _ = openTree(parent)
            parentFD = open(parent, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        }
        guard parentFD >= 0 else { return false }
        defer { close(parentFD) }

        var existing = stat()
        if lstat(dst, &existing) == 0, !removeItem(dst) { return false }
        let permissions = mode_t(sourceStatus.st_mode & 0o777)
        let destinationFD = name.withCString {
            openat(
                parentFD,
                $0,
                O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW,
                permissions
            )
        }
        guard destinationFD >= 0 else { return false }

        var copied = true
        var buffer = [UInt8](repeating: 0, count: 1024 * 1024)
        while copied {
            let readCount = buffer.withUnsafeMutableBytes {
                read(sourceFD, $0.baseAddress, $0.count)
            }
            if readCount == 0 { break }
            if readCount < 0 {
                if errno == EINTR { continue }
                copied = false
                break
            }
            var offset = 0
            while offset < readCount {
                let writeCount = buffer.withUnsafeBytes {
                    write(
                        destinationFD,
                        $0.baseAddress?.advanced(by: offset),
                        readCount - offset
                    )
                }
                if writeCount < 0, errno == EINTR { continue }
                if writeCount <= 0 {
                    copied = false
                    break
                }
                offset += writeCount
            }
        }
        if copied, fsync(destinationFD) != 0 { copied = false }
        if copied { _ = fchmod(destinationFD, permissions) }
        close(destinationFD)

        guard copied else {
            _ = removeItem(dst)
            return false
        }
        var destinationStatus = stat()
        let valid = lstat(dst, &destinationStatus) == 0
            && (destinationStatus.st_mode & S_IFMT) == S_IFREG
            && destinationStatus.st_size == sourceStatus.st_size
        if !valid { _ = removeItem(dst) }
        return valid
    }

    // Recursive copy with source escalation; handles dirs, files, symlinks.
    // dst is the exact target path (not a parent). Returns copy work units;
    // exact payload counts come from the cryptographic manifest.
    // Tiers, cheapest first: (1) one native recursive copy of the whole
    // subtree; (2) a PARALLEL native walk — dirs fan out, files copy with
    // bounded I/O concurrency, failures are collected (no kernel ops, no
    // logging: DarkSword and vfs.m globals are not concurrency-safe);
    // (3) a serial escalation pass over just the failed paths.
    // lastCopyFailed = items still missing at dst after all tiers (the
    // restore path uses it for a dst-side open+retry pass).
    @discardableResult
    func copyTree(src: String, dst: String) -> Int {
        lastCopyFailed = []
        var st = stat()
        guard lstat(src, &st) == 0 else { return 0 }
        if (st.st_mode & S_IFMT) != S_IFDIR {
            if (st.st_mode & S_IFMT) == S_IFLNK {
                // links are recreated, never followed (see copyTreeNative)
                var buf = [CChar](repeating: 0, count: Int(MAXPATHLEN))
                let n = readlink(src, &buf, buf.count)
                if n > 0, n < buf.count {
                    _ = removeItem(dst)
                    if symlink(String(cString: buf), dst) == 0 { return 1 }
                }
                log("copyTree: FAILED (link) \(src)")
                return 0
            }
            // fast path first, escalation only on failure (see removeItem)
            do {
                try fm.copyItem(atPath: src, toPath: dst)
                return 1
            } catch { /* fall through to escalation */ }
            var existing = stat()
            if lstat(dst, &existing) == 0 { _ = removeItem(dst) }
            vfs_make_accessible(src, false)
            var flags: UInt32 = 0
            if vfs_get_bsdflags(src, &flags) == 0, flags != 0 { _ = vfs_set_bsdflags(src, 0) }
            do {
                try fm.copyItem(atPath: src, toPath: dst)
                return 1
            } catch {
                if copyRegularFileBytes(src: src, dst: dst) { return 1 }
                // post-mortem: mode/flags/size names the beast (dataless
                // stub, zero-byte, immutable) instead of another theory
                log("copyTree: FAILED \(src) [mode=\(String(st.st_mode, radix: 8)) flags=0x\(String(st.st_flags, radix: 16)) size=\(st.st_size)]: \(error.localizedDescription)")
                return 0
            }
        }
        // fm.copyItem won't create intermediate parents — make dst's parent
        try? fm.createDirectory(atPath: (dst as NSString).deletingLastPathComponent, withIntermediateDirectories: true)
        var dstSt = stat()
        let dstPreExisted = lstat(dst, &dstSt) == 0
        do {
            try fm.copyItem(atPath: src, toPath: dst)
            // The manifest supplies the exact file count later. Avoid walking
            // an APFS-cloned tree merely to produce progress statistics.
            return 1
        } catch {
            // partial copy possible — clear it, but ONLY if we created dst:
            // when dst pre-existed (container restore) copyItem threw up
            // front and dst must NOT be touched
            if !dstPreExisted { try? fm.removeItem(atPath: dst) }
        }
        // Tier 2: parallel native walk, failures collected
        let run = NativeCopyRun()
        copyTreeNative(src: src, dst: dst, run: run)
        run.group.wait()
        var count = run.copied
        log("copyTree: native pass: \(run.copied) copied, \(run.failed.count) refused, \(run.skipped) already present")
        // Tier 3: serial escalation over ONLY the paths that refused
        if !run.failed.isEmpty {
            log("copyTree: escalating \(run.failed.count) item(s) under \(src)")
            // why natives refused — grouped by reason with an example path;
            // this is the line that names the culprit (xattr, special file…)
            let byReason = Dictionary(grouping: run.failed, by: { $0.reason })
            for (why, group) in byReason {
                log("copyTree: \(group.count)x \(why)")
                if let first = group.first { log("copyTree:   e.g. \(first.path)") }
            }
            count += escalateFailures(run.failed, root: src, dst: dst)
            // Exact profiles cannot silently omit a file that vanished during
            // capture. Keep that condition as an unresolved failure; daemon
            // quiescence should make it exceptional and the caller will reject
            // the snapshot instead of creating a partial profile.
            lastCopyFailed = run.failed.compactMap { f in
                var srcSt = stat()
                guard lstat(f.path, &srcSt) == 0 else {
                    return (path: f.path, reason: "source vanished during exact copy")
                }
                let rel = String(f.path.dropFirst(src.count))
                var fst = stat()
                return lstat(dst + rel, &fst) != 0 ? f : nil
            }
        }
        return count
    }

    // Registration metadata belongs to the current container allocation, not
    // to the saved app payload. In particular, its UUID changes after an app
    // reinstall. Restore every other top-level entry while retaining the live
    // metadata files that MobileContainerManager created for this container.
    private func copyContainerPayload(src: String, dst: String) -> Int {
        guard let entries = listDir(src) else {
            lastCopyFailed = [(path: src, reason: "profile container root is unreadable")]
            return 0
        }
        var copied = 0
        var unresolved: [(path: String, reason: String)] = []
        for entry in entries.sorted() where !essentialNames.contains(entry) {
            let destination = "\(dst)/\(entry)"
            if !skeletonDirs.contains(entry) {
                var existing = stat()
                if lstat(destination, &existing) == 0 { _ = removeItem(destination) }
            }
            copied += copyTree(src: "\(src)/\(entry)", dst: destination)
            unresolved.append(contentsOf: lastCopyFailed)
        }
        lastCopyFailed = unresolved
        return copied
    }

    // Exact reporting comes from the already-built manifest instead of an
    // extra recursive filesystem walk after every copy. Registration metadata
    // is excluded to preserve the outcome's existing payload-item semantics.
    private func manifestedContainerItemCount(_ manifest: ProfileArchiveManifest) -> Int {
        manifest.entries.reduce(into: 0) { count, entry in
            guard entry.kind != .directory,
                  entry.relativePath.hasPrefix("containers/") else { return }
            let components = entry.relativePath.split(separator: "/", omittingEmptySubsequences: true)
            if components.count == 4,
               essentialNames.contains(String(components[3])) {
                return
            }
            count += 1
        }
    }

    // Serial escalation for the collected failures. Vanished items are
    // skipped. When the stubborn set is a big SHARE of one folder, that
    // folder is opened ONCE (openTree patches every dir and disarms file
    // flags in its subtree) and the items retry natively; otherwise — few
    // failures, or a huge folder — per-item escalation is cheaper.
    private func escalateFailures(_ failed: [(path: String, reason: String)], root: String, dst: String) -> Int {
        let folderThreshold = 4
        let byParent = Dictionary(grouping: failed) { ($0.path as NSString).deletingLastPathComponent }
        var count = 0
        for (parent, items) in byParent {
            // items that vanished mid-run (cache purge / WAL checkpoint)
            // can't be escalated and don't need to be — skip with a count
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
                        // Keep permission/I/O failures in the escalation set.
                        live.append(f)
                        log("copyTree: lookup failed errno=\(code) for \(f.path); escalating")
                    }
                }
            }
            if vanished > 0 { log("copyTree: \(vanished) item(s) vanished mid-run — skipped") }
            guard !live.isEmpty else { continue }
            if live.count >= folderThreshold {
                // openTree walks the WHOLE folder subtree — only worth it
                // when the stubborn set is a big share of that folder;
                // a few failures in a huge folder are cheaper per-item
                let folderSize = (try? fm.contentsOfDirectory(atPath: parent))?.count ?? 0
                if folderSize > 0, live.count * 3 >= folderSize {
                    log("copyTree: opening \(parent) once for \(live.count) stubborn item(s)")
                    _ = openTree(parent)
                    for f in live {
                        let rel = String(f.path.dropFirst(root.count))
                        let d = dst + rel
                        if (try? fm.copyItem(atPath: f.path, toPath: d)) != nil {
                            count += 1
                        } else {
                            _ = removeItem(d)
                            count += copyTreeEscalated(src: f.path, dst: d)
                        }
                    }
                } else {
                    for f in live {
                        let rel = String(f.path.dropFirst(root.count))
                        let destination = dst + rel
                        var existing = stat()
                        if lstat(destination, &existing) == 0 { _ = removeItem(destination) }
                        count += copyTreeEscalated(src: f.path, dst: destination)
                    }
                }
            } else {
                for f in live {
                    let rel = String(f.path.dropFirst(root.count))
                    let destination = dst + rel
                    var existing = stat()
                    if lstat(destination, &existing) == 0 { _ = removeItem(destination) }
                    count += copyTreeEscalated(src: f.path, dst: destination)
                }
            }
        }
        return count
    }

    // Shared state for one parallel copy run.
    private final class NativeCopyRun {
        // Bounded I/O concurrency — 50 lanes per LO's request. Honest
        // caveat: GCD's worker pool (~64 threads per QoS) is the real
        // ceiling and flash I/O saturates well below that. Tune here.
        let slots = DispatchSemaphore(value: 50)
        let group = DispatchGroup()
        let queue = DispatchQueue(label: "gecko.profile.copy", qos: .userInitiated, attributes: .concurrent)
        let lock = NSLock()
        var copied = 0
        var skipped = 0
        var failed: [(path: String, reason: String)] = []
    }

    // Parallel native-only walk. Pure FileManager — NEVER touches vfs_* /
    // DarkSword / the logger. Anything that refuses is collected (WITH the
    // error) in run.failed for the serial escalation pass; an item whose
    // dst already exists counts as SKIPPED (restore into a kept-skeleton
    // container — registration metadata etc.), not refused. Deliberately
    // does NOT use listDir(): its mgr.vfslistdir fallback is a kernel op.
    private func copyTreeNative(src: String, dst: String, run: NativeCopyRun) {
        var st = stat()
        var statOK = lstat(src, &st) == 0
        if !statOK {
            // one immediate retry — mid-run transients (fd pressure, cache
            // purge churn) usually clear on the second touch
            usleep(1000)
            statOK = lstat(src, &st) == 0
        }
        guard statOK else {
            let e = errno
            run.lock.lock()
            run.failed.append((src, "lstat errno=\(e) \(String(cString: strerror(e)))"))
            run.lock.unlock()
            return
        }
        if (st.st_mode & S_IFMT) != S_IFDIR {
            run.slots.wait()
            var why = ""
            var ok = false
            if (st.st_mode & S_IFMT) == S_IFLNK {
                // recreate the link itself: copyItem FOLLOWS top-level
                // symlinks and dies on broken ones — the link is the payload
                var buf = [CChar](repeating: 0, count: Int(MAXPATHLEN))
                let n = readlink(src, &buf, buf.count)
                if n > 0, n < buf.count {
                    try? fm.removeItem(atPath: dst)
                    ok = symlink(String(cString: buf), dst) == 0
                    if !ok { why = "symlink() errno=\(errno)" }
                } else {
                    why = "readlink errno=\(errno)"
                }
            } else {
                do {
                    try fm.copyItem(atPath: src, toPath: dst)
                    ok = true
                } catch {
                    why = "cocoa \((error as NSError).code)"
                }
            }
            var present = false
            if !ok {
                var est = stat()
                if lstat(dst, &est) == 0 {
                    let base = (src as NSString).lastPathComponent
                    if essentialNames.contains(base) {
                        // registration metadata — keep the CURRENT one, skip
                        present = true
                    } else {
                        // restore semantics: the profile's version wins over
                        // whatever survived the wipe — remove and retry once
                        try? fm.removeItem(atPath: dst)
                        do {
                            try fm.copyItem(atPath: src, toPath: dst)
                            ok = true
                        } catch {
                            why = "cocoa \((error as NSError).code)"
                        }
                    }
                }
            }
            run.slots.signal()
            run.lock.lock()
            if ok { run.copied += 1 }
            else if present { run.skipped += 1 }
            else { run.failed.append((src, why)) }
            run.lock.unlock()
            return
        }
        try? fm.createDirectory(atPath: dst, withIntermediateDirectories: true)
        let items: [String]
        do {
            items = try fm.contentsOfDirectory(atPath: src)
        } catch {
            run.lock.lock(); run.failed.append((src, "listdir: " + error.localizedDescription)); run.lock.unlock()
            return
        }
        for item in items {
            run.group.enter()
            run.queue.async {
                self.copyTreeNative(src: "\(src)/\(item)", dst: "\(dst)/\(item)", run: run)
                run.group.leave()
            }
        }
    }

    // Serial escalated copy for paths the native pass couldn't read. Patches
    // the dir/file itself (never the whole tree), then still prefers native
    // copies for its children — kernel ops only at actual failure points.
    private func copyTreeEscalated(src: String, dst: String) -> Int {
        var st = stat()
        guard lstat(src, &st) == 0 else { return 0 }
        if (st.st_mode & S_IFMT) != S_IFDIR {
            if (st.st_mode & S_IFMT) == S_IFLNK {
                // links need no escalation: recreate, never follow
                var buf = [CChar](repeating: 0, count: Int(MAXPATHLEN))
                let n = readlink(src, &buf, buf.count)
                if n > 0, n < buf.count {
                    _ = removeItem(dst)
                    if symlink(String(cString: buf), dst) == 0 { return 1 }
                }
                log("copyTree: FAILED (link) \(src)")
                return 0
            }
            vfs_make_accessible(src, false)
            var flags: UInt32 = 0
            if vfs_get_bsdflags(src, &flags) == 0, flags != 0 { _ = vfs_set_bsdflags(src, 0) }
            var existing = stat()
            if lstat(dst, &existing) == 0 { _ = removeItem(dst) }
            do {
                try fm.copyItem(atPath: src, toPath: dst)
                return 1
            } catch {
                if copyRegularFileBytes(src: src, dst: dst) { return 1 }
                // post-mortem: mode/flags/size names the beast (dataless
                // stub, zero-byte, immutable) instead of another theory
                log("copyTree: FAILED \(src) [mode=\(String(st.st_mode, radix: 8)) flags=0x\(String(st.st_flags, radix: 16)) size=\(st.st_size)]: \(error.localizedDescription)")
                return 0
            }
        }
        vfs_make_accessible(src, true)
        var dflags: UInt32 = 0
        if vfs_get_bsdflags(src, &dflags) == 0, dflags != 0 { _ = vfs_set_bsdflags(src, 0) }
        try? fm.createDirectory(atPath: dst, withIntermediateDirectories: true)
        guard let items = listDir(src) else {
            log("copyTree: FAILED to list \(src)")
            return 0
        }
        var count = 0
        for item in items {
            let c = "\(src)/\(item)", d = "\(dst)/\(item)"
            if (try? fm.copyItem(atPath: c, toPath: d)) != nil {
                count += 1
            } else {
                _ = removeItem(d)
                count += copyTreeEscalated(src: c, dst: d)
            }
        }
        return count
    }

    // Everything inside the kept skeleton directories plus every
    // non-registration top-level entry is app payload. Used after a wipe so
    // an old account's extra file cannot silently survive into a restore.
    private func payloadEntryCount(_ path: String) -> Int {
        guard let top = listDir(path) else { return Int.max }
        var total = 0
        for entry in top where !essentialNames.contains(entry) {
            let p = "\(path)/\(entry)"
            if skeletonDirs.contains(entry) {
                if let en = fm.enumerator(atPath: p) {
                    while en.nextObject() != nil { total += 1 }
                } else {
                    total += 1
                }
            } else {
                total += 1
                var st = stat()
                if lstat(p, &st) == 0, (st.st_mode & S_IFMT) == S_IFDIR,
                   let en = fm.enumerator(atPath: p) {
                    while en.nextObject() != nil { total += 1 }
                }
            }
        }
        return total
    }

    func readBundleID(_ containerPath: String) -> String? {
        let metaPaths = [
            "\(containerPath)/.com.apple.mobile_container_manager.metadata.plist",
            "\(containerPath)/.com.apple.mobile_container_manager/metadata.plist",
        ]
        for metaPath in metaPaths {
            var metadataStatus = stat()
            let hasStatus = lstat(metaPath, &metadataStatus) == 0
            let fingerprint = hasStatus
                ? "\(metadataStatus.st_ino):\(metadataStatus.st_size):\(metadataStatus.st_mtimespec.tv_sec):\(metadataStatus.st_mtimespec.tv_nsec):\(metadataStatus.st_ctimespec.tv_sec):\(metadataStatus.st_ctimespec.tv_nsec)"
                : nil
            if let fingerprint {
                containerMetadataCacheLock.lock()
                let cached = containerMetadataCache[metaPath]
                containerMetadataCacheLock.unlock()
                if cached?.fingerprint == fingerprint { return cached?.identifier }
            }
            func remember(_ identifier: String) -> String {
                if let fingerprint {
                    containerMetadataCacheLock.lock()
                    containerMetadataCache[metaPath] = (fingerprint, identifier)
                    containerMetadataCacheLock.unlock()
                }
                return identifier
            }
            if let dict = NSDictionary(contentsOfFile: metaPath),
               let bid = dict["MCMMetadataIdentifier"] as? String { return remember(bid) }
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
               let bid = dict["MCMMetadataIdentifier"] as? String { return remember(bid) }
        }
        if mgr.vfsready, let data = mgr.vfsread(path: metaPaths[0], maxSize: 64 * 1024),
           let dict = try? PropertyListSerialization.propertyList(from: data, format: nil) as? NSDictionary,
           let bid = dict["MCMMetadataIdentifier"] as? String { return bid }
        return nil
    }

    // nil means at least one metadata lookup failed for a reason other than a
    // missing path. false means metadata exists (and may be malformed).
    private func containerMetadataIsAbsent(_ containerPath: String) -> Bool? {
        var allAbsent = true
        for metaPath in [
            "\(containerPath)/.com.apple.mobile_container_manager.metadata.plist",
            "\(containerPath)/.com.apple.mobile_container_manager/metadata.plist",
        ] {
            var status = stat()
            if lstat(metaPath, &status) == 0 {
                allAbsent = false
                continue
            }
            let code = errno
            if code != ENOENT && code != ENOTDIR { return nil }
        }
        return allAbsent
    }

    // Registration metadata can die in a botched run; when both the live
    // container AND the profile lack it, synthesize one from a donor app
    // container's plist (same iOS = same schema), overriding identifier +
    // container UUID. Returns true when the plist was (re)created.
    private func writeRegistrationMetadata(
        from sourcePath: String,
        to containerPath: String,
        identifier: String
    ) -> Bool {
        let dst = "\(containerPath)/.com.apple.mobile_container_manager.metadata.plist"
        var originalMetadata: stat?
        var destinationStatus = stat()
        if lstat(dst, &destinationStatus) == 0 {
            originalMetadata = destinationStatus
        }
        _ = vfs_make_accessible(containerPath, true)
        if originalMetadata != nil {
            _ = vfs_make_accessible(dst, true)
            var flags: UInt32 = 0
            if vfs_get_bsdflags(dst, &flags) == 0, flags != 0 {
                _ = vfs_set_bsdflags(dst, 0)
            }
        }
        guard let dict = NSMutableDictionary(contentsOfFile: sourcePath) else { return false }
        dict["MCMMetadataIdentifier"] = identifier
        dict["MCMMetadataUUID"] = (containerPath as NSString).lastPathComponent
        guard let data = try? PropertyListSerialization.data(
            fromPropertyList: dict,
            format: .binary,
            options: 0
        ) else { return false }
        return atomicallyReplaceFile(
            at: dst,
            contents: data,
            preserving: originalMetadata
        )
    }

    // Public bridge for Nuke's container-UUID rotation (phase 085): after the
    // directory rename, re-stamp the registration plist so MCMMetadataUUID
    // equals the NEW directory UUID while the bundle-id binding and the rest
    // of the recorded metadata stay intact (live-proven on the Reddit
    // migration).
    func rotateRegistrationMetadata(identifier: String, containerPath: String) -> Bool {
        let donor = "\(containerPath)/.com.apple.mobile_container_manager.metadata.plist"
        // Native stat FIRST: it populates the kernel name cache for the
        // freshly-renamed path components, so the VFS resolver underneath
        // vfs_make_accessible can actually resolve them — otherwise the
        // tracked permission record can never be re-resolved at restore
        // time (the "slot could not be re-resolved" failure that cascades
        // into skipping the identity batch).
        var st = stat()
        guard lstat(donor, &st) == 0 else { return false }
        _ = vfs_make_accessible(donor, true)
        return writeRegistrationMetadata(from: donor, to: containerPath, identifier: identifier)
    }

    private func registrationMetadataIsValid(
        _ containerPath: String,
        identifier: String
    ) -> Bool {
        readBundleID(containerPath) == identifier    }

    private func repairRegistrationMetadata(_ containerPath: String, identifier: String) -> Bool {
        let root = "/var/mobile/Containers/Data/Application"
        guard let uuids = listDir(root) else { return false }
        for uuid in uuids {
            let donor = "\(root)/\(uuid)/.com.apple.mobile_container_manager.metadata.plist"
            if writeRegistrationMetadata(from: donor, to: containerPath, identifier: identifier) {
                return true
            }
        }
        return false
    }

    // Force securityd to start from the on-disk keychain and give its sync
    // subsystem time to adopt the restored rows. A raw SQLite read while the
    // daemon is dead proves only that bytes exist, not that SecItem clients
    // will be allowed to use them.
    private func settleSecurityd() -> Bool {
        var result: CFTypeRef?
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "gecko.profile.adoption.probe",
            kSecMatchLimit as String: kSecMatchLimitOne,
            kSecReturnAttributes as String: true,
        ]
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        usleep(750_000)
        // securityd is not visible to our sysctl process enumeration on this
        // iOS build (known-successful restores also log "not running"). The
        // synchronous SecItem reply is the service-readiness signal; PID
        // visibility is diagnostic only.
        let processVisible = findPid("securityd") != nil
        let responsive = status != errSecNotAvailable && status != errSecInteractionNotAllowed
        log("securityd adoption barrier: status=\(status) service=\(responsive ? "responsive" : "unavailable") pid=\(processVisible ? "visible" : "hidden")")
        return responsive
    }

    // MARK: Container scan (app + shared App Group roots)

    struct MatchedContainer {
        let path: String
        let identifier: String
        let isGroup: Bool
    }

    func scanContainers(
        _ keywords: [String],
        appIdentifiers: Set<String> = [],
        groupIdentifiers: Set<String> = []
    ) -> [MatchedContainer] {
        var scanSucceeded = true
        func scanRoots(_ roots: [String], isGroup: Bool, exact: Set<String>) -> [MatchedContainer] {
            var out: [MatchedContainer] = []
            let exactLower = Set(exact.map { $0.lowercased() })
            var enumeratedFamily = false
            for root in roots {
                guard let uuids = listDir(root) else { continue }
                enumeratedFamily = true
                for uuid in uuids {
                    let cp = "\(root)/\(uuid)"
                    guard let identifier = readBundleID(cp) else {
                        // Unregistered stale directories may legitimately have
                        // no metadata. Existing, malformed, or unreadable MCM
                        // metadata makes coverage unknowable and fails closed.
                        if containerMetadataIsAbsent(cp) != true {
                            scanSucceeded = false
                            log("container scan: registration metadata unreadable for \(cp)")
                        }
                        continue
                    }
                    let lower = identifier.lowercased()
                    if exactLower.contains(lower) || keywords.contains(where: { lower.contains($0) }) {
                        out.append(MatchedContainer(path: cp, identifier: identifier, isGroup: isGroup))
                    }
                }
                // Remaining roots are /var aliases of the family already
                // enumerated. Avoid reparsing every metadata plist.
                break
            }
            if !enumeratedFamily, !roots.allSatisfy({ pathIsAbsent($0) }) {
                scanSucceeded = false
                log("container scan: family could not be enumerated at \(roots.joined(separator: ", "))")
            }
            return out
        }
        let apps = scanRoots([
            "/var/mobile/Containers/Data/Application",
            "/private/var/mobile/Containers/Data/Application",
            "/private/var/containers/Data/Application",
        ], isGroup: false, exact: appIdentifiers)
        let groups = scanRoots([
            "/var/mobile/Containers/Shared/AppGroup",
            "/private/var/mobile/Containers/Shared/AppGroup",
        ], isGroup: true, exact: groupIdentifiers)
        // app extensions (share/widget appex) — separate container family,
        // same metadata shape, and a classic spot for session state to hide
        let plugins = scanRoots([
            "/var/mobile/Containers/Data/PluginKitPlugin",
            "/private/var/mobile/Containers/Data/PluginKitPlugin",
        ], isGroup: false, exact: appIdentifiers)
        let combined = apps + plugins + groups
        var seenKeys = Set<String>()
        for container in combined {
            let key = "\(container.isGroup ? "group" : "app"):\(container.identifier.lowercased())"
            if !seenKeys.insert(key).inserted {
                scanSucceeded = false
                log("container scan: duplicate registration for \(container.identifier)")
            }
        }
        lastContainerScanSucceeded = scanSucceeded
        return combined
    }

    // Empties a container but keeps registration metadata + skeleton dirs
    // (identical semantics to the nuke). Returns removed item count.
    // Lazy escalation: pass 1 uses plain deletes only (the sandbox escape
    // makes them succeed almost always). If anything refuses — or a dir
    // can't even be listed — openTree's per-dir vnode patch runs ONCE and a
    // second pass finishes the job. Identical end state to opening the tree
    // up front, without the per-run kernel-op storm.
    // Shared state for one parallel wipe run — mirrors NativeCopyRun.
    private final class ParallelWipeRun {
        let slots = DispatchSemaphore(value: 50)
        let group = DispatchGroup()
        let queue = DispatchQueue(label: "gecko.profile.wipe", qos: .userInitiated, attributes: .concurrent)
        let lock = NSLock()
        var removed = 0
        var failed: [(path: String, errno: Int32)] = []
    }

    // Parallel native-only deletion. Pure FileManager.removeItem — no VFS,
    // no escalation (those stay serial on the survivor list). A path whose
    // removal throws is collected for the escalation ladder below.
    private func parallelWipeSweep(_ paths: [String], run: ParallelWipeRun) {
        for path in paths {
            run.group.enter()
            run.queue.async {
                run.slots.wait()
                if (try? self.fm.removeItem(atPath: path)) != nil {
                    run.lock.lock()
                    run.removed += 1
                    run.lock.unlock()
                } else {
                    let e = errno
                    run.lock.lock()
                    run.failed.append((path, e))
                    run.lock.unlock()
                }
                run.slots.signal()
                run.group.leave()
            }
        }
        run.group.wait()
    }

    @discardableResult
    func wipeContainer(_ path: String) -> Int {
        // Discovery stays serial and identical to the original sweepPass:
        // unlistable dirs go straight to escalation; everything else becomes
        // the work list for the parallel native sweep.
        var work: [String] = []
        var unlistable: [String] = []
        for dir in skeletonDirs {
            let dirPath = "\(path)/\(dir)"
            if pathIsAbsent(dirPath) { continue }
            guard let items = listDir(dirPath) else {
                unlistable.append(dirPath) // unlistable — needs escalation
                continue
            }
            for item in items { work.append("\(dirPath)/\(item)") }
        }
        if let top = listDir(path) {
            for entry in top where !essentialNames.contains(entry) && !skeletonDirs.contains(entry) {
                work.append("\(path)/\(entry)")
            }
        } else {
            unlistable.append(path)
        }

        // Tier 1: parallel native removal over the whole work list at once.
        let run = ParallelWipeRun()
        parallelWipeSweep(work, run: run)
        var removed = run.removed
        var survivors = unlistable + run.failed.map { $0.path }

        if !survivors.isEmpty {
            log("wipe: \(survivors.count) item(s) refused — opening tree, retrying")
            _ = openTree(path)
            // openTree(root) cannot descend into an entry it cannot list.
            // Escalate each refused path explicitly so empty skeleton dirs
            // and DataVault leaves receive their own parent/path grants.
            for survivor in survivors {
                let parent = (survivor as NSString).deletingLastPathComponent
                _ = vfs_make_accessible(parent, true)
                var st = stat()
                if lstat(survivor, &st) == 0, (st.st_mode & S_IFMT) == S_IFDIR {
                    _ = openTree(survivor)
                } else {
                    _ = vfs_make_accessible(survivor, true)
                }
            }
            // Tier 2: re-discover (files may have churned) + parallel native
            // retry, then Tier 3: the full serial escalation ladder on the
            // remainder — identical semantics to the original retry loop.
            work = []
            unlistable = []
            for dir in skeletonDirs {
                let dirPath = "\(path)/\(dir)"
                if pathIsAbsent(dirPath) { continue }
                guard let items = listDir(dirPath) else {
                    unlistable.append(dirPath)
                    continue
                }
                for item in items { work.append("\(dirPath)/\(item)") }
            }
            if let top = listDir(path) {
                for entry in top where !essentialNames.contains(entry) && !skeletonDirs.contains(entry) {
                    work.append("\(path)/\(entry)")
                }
            } else {
                unlistable.append(path)
            }
            let retryRun = ParallelWipeRun()
            parallelWipeSweep(work, run: retryRun)
            removed += retryRun.removed
            survivors = unlistable + retryRun.failed.map { $0.path }
            // Full ladder on whatever native retries could not remove.
            for survivor in survivors {
                if removeItem(survivor) { removed += 1 }
            }
            // Post-ladder residue check for the KEPT log below.
            var residue: [String] = []
            for dir in skeletonDirs {
                let dirPath = "\(path)/\(dir)"
                if pathIsAbsent(dirPath) { continue }
                guard let items = listDir(dirPath) else {
                    residue.append(dirPath)
                    continue
                }
                for item in items { residue.append("\(dirPath)/\(item)") }
            }
            if let top = listDir(path) {
                for entry in top where !essentialNames.contains(entry) && !skeletonDirs.contains(entry) {
                    residue.append("\(path)/\(entry)")
                }
            }
            survivors = residue
        }
        for p in survivors {
            // post-mortem: mode/uid/flags names what resists deletion
            // (root-owned? immutable? datavault?) instead of a mystery
            var st = stat()
            if lstat(p, &st) == 0 {
                log("wipe: KEPT \(p) [mode=\(String(st.st_mode, radix: 8)) uid=\(st.st_uid) gid=\(st.st_gid) flags=0x\(String(st.st_flags, radix: 16))]")
            } else {
                log("wipe: KEPT \(p)")
            }
        }
        return removed
    }

    // MARK: Keychain — capture / sweep / restore

    private func resolvedKeychainPath() -> String? {
        for name in ["keychain-2.db", "keychain_2.db"] {
            let p = "\(keychainDir)/\(name)"
            var st = stat()
            if stat(p, &st) == 0 && (st.st_mode & S_IFMT) == S_IFREG { return p }
        }
        return nil
    }

    private func clearPreparedKeychainAccess() {
        preparedKeychainPath = nil
        preparedKeychainWritable = false
        lastKeychainAccessFailure = nil
    }

    // Reserve VFS permission slots for the keychain database and its live
    // WAL/SHM before bundle entitlement discovery opens other protected
    // files. Fresh login rows frequently exist only in the WAL. Previously
    // all 32 slots could be consumed by unrelated app Info.plists first;
    // SQLite would then open the older main DB and return a convincing but
    // incomplete zero-row snapshot.
    private func prepareKeychainAccess(writable: Bool) -> String? {
        if let cachedPath = preparedKeychainPath {
            var cachedStatus = stat()
            if stat(cachedPath, &cachedStatus) == 0,
               (cachedStatus.st_mode & S_IFMT) == S_IFREG {
                if !writable || preparedKeychainWritable {
                    lastKeychainAccessFailure = nil
                    return cachedPath
                }
                let upgradeRC = vfs_make_accessible(cachedPath, true)
                guard upgradeRC == 0 else {
                    lastKeychainAccessFailure = "VFS write upgrade failed for \(cachedPath) (rc=\(upgradeRC))"
                    log("kc: VFS write upgrade failed for database or WAL/SHM (rc=\(upgradeRC))")
                    return nil
                }
                preparedKeychainWritable = true
                lastKeychainAccessFailure = nil
                log("kc: retained database/WAL reservation upgraded for writing")
                return cachedPath
            }
            clearPreparedKeychainAccess()
        }
        guard let dbPath = resolvedKeychainPath() else {
            lastKeychainAccessFailure = "keychain database path could not be resolved"
            log("kc: keychain database not found")
            return nil
        }
        let rc = vfs_make_accessible(dbPath, writable)
        guard rc == 0 else {
            lastKeychainAccessFailure = "VFS \(writable ? "read/write" : "read") access failed for \(dbPath) (rc=\(rc))"
            log("kc: VFS access failed for database or WAL/SHM (rc=\(rc))")
            return nil
        }
        preparedKeychainPath = dbPath
        preparedKeychainWritable = writable
        lastKeychainAccessFailure = nil
        log("kc: reserved \(writable ? "read/write" : "read-only") database/WAL access")
        return dbPath
    }

    private func sha1(_ s: String) -> Data {
        Data(Insecure.SHA1.hash(data: Data(s.utf8)))
    }

    private func sqliteQuickCheck(_ db: OpaquePointer?, label: String) -> Bool {
        guard let db else { return false }
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, "PRAGMA quick_check", -1, &stmt, nil) == SQLITE_OK else {
            log("\(label): quick_check prepare failed: \(String(cString: sqlite3_errmsg(db)))")
            return false
        }
        defer { sqlite3_finalize(stmt) }
        var rows = 0
        while true {
            let rc = sqlite3_step(stmt)
            if rc == SQLITE_DONE { break }
            guard rc == SQLITE_ROW else {
                log("\(label): quick_check failed while reading: \(String(cString: sqlite3_errmsg(db)))")
                return false
            }
            rows += 1
            guard let text = sqlite3_column_text(stmt, 0), String(cString: text).lowercased() == "ok" else {
                let detail = sqlite3_column_text(stmt, 0).map { String(cString: $0) } ?? "unknown corruption"
                log("\(label): quick_check reported \(detail)")
                return false
            }
        }
        return rows == 1
    }

    private func sqliteTableExists(_ db: OpaquePointer?, name: String) -> Bool {
        guard let db else { return false }
        let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(
            db,
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=? LIMIT 1",
            -1,
            &stmt,
            nil
        ) == SQLITE_OK else { return false }
        defer { sqlite3_finalize(stmt) }
        sqlite3_bind_text(stmt, 1, name, -1, transient)
        return sqlite3_step(stmt) == SQLITE_ROW
    }

    private func sqliteColumns(_ db: OpaquePointer?, table: String) -> Set<String>? {
        guard let db else { return nil }
        let escaped = table.replacingOccurrences(of: "\"", with: "\"\"")
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, "PRAGMA table_xinfo(\"\(escaped)\")", -1, &stmt, nil) == SQLITE_OK,
              let stmt else { return nil }
        defer { sqlite3_finalize(stmt) }
        var result = Set<String>()
        while true {
            let rc = sqlite3_step(stmt)
            if rc == SQLITE_DONE { return result }
            guard rc == SQLITE_ROW, let name = sqlite3_column_text(stmt, 1) else { return nil }
            result.insert(String(cString: name))
        }
    }

    private let archivedSQLiteTypeKey = "$geckoSQLiteType"
    private let archivedSQLiteValueKey = "value"

    private func archiveSQLiteValue(_ stmt: OpaquePointer, column: Int32) -> Any? {
        switch sqlite3_column_type(stmt, column) {
        case SQLITE_INTEGER:
            return [
                archivedSQLiteTypeKey: "integer",
                archivedSQLiteValueKey: String(sqlite3_column_int64(stmt, column)),
            ]
        case SQLITE_FLOAT:
            return [
                archivedSQLiteTypeKey: "float",
                archivedSQLiteValueKey: String(sqlite3_column_double(stmt, column).bitPattern),
            ]
        case SQLITE_TEXT:
            let count = Int(sqlite3_column_bytes(stmt, column))
            guard count == 0 || sqlite3_column_text(stmt, column) != nil else { return nil }
            let value: String
            if count == 0 {
                value = ""
            } else if let bytes = sqlite3_column_text(stmt, column) {
                value = String(decoding: Data(bytes: bytes, count: count), as: UTF8.self)
            } else {
                return nil
            }
            return [archivedSQLiteTypeKey: "text", archivedSQLiteValueKey: value]
        case SQLITE_BLOB:
            let count = Int(sqlite3_column_bytes(stmt, column))
            let value: String
            if count == 0 {
                value = ""
            } else if let bytes = sqlite3_column_blob(stmt, column) {
                value = Data(bytes: bytes, count: count).base64EncodedString()
            } else {
                return nil
            }
            return [archivedSQLiteTypeKey: "blob", archivedSQLiteValueKey: value]
        case SQLITE_NULL:
            return [archivedSQLiteTypeKey: "null"]
        default:
            return nil
        }
    }

    private func normalizedArchivedSQLiteValue(_ value: Any?) -> [String: Any]? {
        guard let value, !(value is NSNull) else {
            return [archivedSQLiteTypeKey: "null"]
        }
        if let encoded = value as? [String: Any],
           let type = encoded[archivedSQLiteTypeKey] as? String {
            switch type {
            case "null":
                return [archivedSQLiteTypeKey: "null"]
            case "integer":
                guard let raw = encoded[archivedSQLiteValueKey] as? String,
                      Int64(raw) != nil else { return nil }
                return [archivedSQLiteTypeKey: type, archivedSQLiteValueKey: raw]
            case "float":
                guard let raw = encoded[archivedSQLiteValueKey] as? String,
                      UInt64(raw) != nil else { return nil }
                return [archivedSQLiteTypeKey: type, archivedSQLiteValueKey: raw]
            case "text":
                guard let raw = encoded[archivedSQLiteValueKey] as? String else { return nil }
                return [archivedSQLiteTypeKey: type, archivedSQLiteValueKey: raw]
            case "blob":
                guard let raw = encoded[archivedSQLiteValueKey] as? String,
                      Data(base64Encoded: raw) != nil else { return nil }
                return [archivedSQLiteTypeKey: type, archivedSQLiteValueKey: raw]
            default:
                return nil
            }
        }
        if let string = value as? String {
            if string.hasPrefix("blob:") {
                let raw = String(string.dropFirst(5))
                guard Data(base64Encoded: raw) != nil else { return nil }
                return [archivedSQLiteTypeKey: "blob", archivedSQLiteValueKey: raw]
            }
            return [archivedSQLiteTypeKey: "text", archivedSQLiteValueKey: string]
        }
        if let number = value as? NSNumber {
            let type = String(cString: number.objCType)
            if type == "f" || type == "d" {
                return [
                    archivedSQLiteTypeKey: "float",
                    archivedSQLiteValueKey: String(number.doubleValue.bitPattern),
                ]
            }
            return [
                archivedSQLiteTypeKey: "integer",
                archivedSQLiteValueKey: String(number.int64Value),
            ]
        }
        return nil
    }

    private func archivedSQLiteValueIdentity(_ value: Any?) -> String? {
        guard let normalized = normalizedArchivedSQLiteValue(value),
              let data = try? JSONSerialization.data(withJSONObject: normalized, options: [.sortedKeys]) else {
            return nil
        }
        return data.base64EncodedString()
    }

    private func archivedSQLiteColumn(_ name: String, in row: [String: Any]) -> Any? {
        if let value = row[name] { return value }
        guard let key = row.keys.first(where: {
            $0.caseInsensitiveCompare(name) == .orderedSame
        }) else { return nil }
        return row[key]
    }

    // Capture every row the sweep would delete (keyword LIKE + digest
    // equality + signed access groups), deduped by table + rowid. Exact signed
    // groups also capture opaque SDK rows (Firebase/Incognia/etc.) whose
    // account and service columns contain no recognizable app name.
    func captureKeychainRows(
        _ keywords: [String],
        groups: [String],
        quiesceSecurityd: Bool = true
    ) -> [[String: Any]] {
        lastKeychainCaptureSucceeded = false
        guard let dbPath = prepareKeychainAccess(writable: false) else {
            log("kc: capture failed - database and sidecars are not accessible")
            return []
        }
        // securityd can checkpoint or mutate the WAL while rows are being
        // enumerated during archive capture. Adoption verification deliberately
        // leaves it running so we inspect the state SecItem clients will see.
        if quiesceSecurityd { killDaemon("securityd") }
        var db: OpaquePointer?
        let openRC = sqlite3_open_v2(dbPath, &db, SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX, nil)
        guard openRC == SQLITE_OK, db != nil else {
            let detail = db.map { String(cString: sqlite3_errmsg($0)) } ?? "no database handle"
            log("kc: capture failed - sqlite open rc=\(openRC): \(detail)")
            if db != nil { sqlite3_close(db) }
            return []
        }
        sqlite3_busy_timeout(db, 8000)
        defer {
            if db != nil { sqlite3_close(db) }
        }
        guard sqliteQuickCheck(db, label: "kc capture") else {
            log("kc: capture failed - database integrity check failed")
            return []
        }
        guard sqlite3_exec(db, "BEGIN DEFERRED", nil, nil, nil) == SQLITE_OK else {
            log("kc: capture snapshot transaction could not start")
            return []
        }
        let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

        // rowid is unique only inside one table. Using rowid alone silently
        // dropped e.g. an inet row when genp happened to use the same number.
        var seen = Set<String>()
        var rows: [[String: Any]] = []
        var queryFailed = false
        var preparedQueries = 0
        var failedQueries = 0
        var rowsByTable: [String: Int] = [:]

        func ingest(_ stmt: OpaquePointer?, table: String) {
            guard let stmt else { return }
            while true {
                let rc = sqlite3_step(stmt)
                if rc == SQLITE_DONE { break }
                guard rc == SQLITE_ROW else {
                    queryFailed = true
                    failedQueries += 1
                    break
                }
                let rid = sqlite3_column_int64(stmt, 0)
                let rowKey = "\(table):\(rid)"
                if seen.contains(rowKey) { continue }
                seen.insert(rowKey)
                // The database rowid is part of a keychain item's persistent
                // identity. Apps can keep SecItem persistent references in
                // their container; recreating the same columns under a new
                // rowid leaves those references dangling.
                var row: [String: Any] = ["_table": table, "_rowid": rid]
                let colCount = sqlite3_column_count(stmt)
                for i in 1..<colCount {
                    guard let cn = sqlite3_column_name(stmt, i) else { continue }
                    let colName = String(cString: cn)
                    guard let value = archiveSQLiteValue(stmt, column: i) else {
                        queryFailed = true
                        failedQueries += 1
                        return
                    }
                    row[colName] = value
                }
                rows.append(row)
                rowsByTable[table, default: 0] += 1
            }
        }

        for table in keychainTables {
            for keyword in keywords {
                let pattern = "%\(keyword)%"
                let digest = sha1(keyword)
                let sql: String
                if nameTables.contains(table) {
                    sql = """
                        SELECT rowid, * FROM "\(table)" WHERE \
                        CAST("agrp" AS TEXT) LIKE ? COLLATE NOCASE \
                        OR CAST("svce" AS TEXT) LIKE ? COLLATE NOCASE \
                        OR CAST("acct" AS TEXT) LIKE ? COLLATE NOCASE \
                        OR "acct" = ? OR "svce" = ?
                        """
                } else {
                    sql = "SELECT rowid, * FROM \"\(table)\" WHERE CAST(\"agrp\" AS TEXT) LIKE ? COLLATE NOCASE"
                }
                var stmt: OpaquePointer?
                guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
                    queryFailed = true
                    failedQueries += 1
                    continue
                }
                preparedQueries += 1
                sqlite3_bind_text(stmt, 1, pattern, -1, transient)
                if nameTables.contains(table) {
                    sqlite3_bind_text(stmt, 2, pattern, -1, transient)
                    sqlite3_bind_text(stmt, 3, pattern, -1, transient)
                    digest.withUnsafeBytes { ptr in
                        sqlite3_bind_blob(stmt, 4, ptr.baseAddress, Int32(digest.count), transient)
                        sqlite3_bind_blob(stmt, 5, ptr.baseAddress, Int32(digest.count), transient)
                    }
                }
                ingest(stmt, table: table)
                sqlite3_finalize(stmt)
            }
            for group in groups {
                let sql = "SELECT rowid, * FROM \"\(table)\" WHERE \"agrp\" = ?"
                var stmt: OpaquePointer?
                guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
                    queryFailed = true
                    failedQueries += 1
                    continue
                }
                preparedQueries += 1
                sqlite3_bind_text(stmt, 1, group, -1, transient)
                ingest(stmt, table: table)
                sqlite3_finalize(stmt)
            }
        }
        let commitOK = sqlite3_exec(db, "COMMIT", nil, nil, nil) == SQLITE_OK
        lastKeychainCaptureSucceeded = !queryFailed && commitOK
        if !commitOK { log("kc: capture snapshot transaction could not finish") }
        let distribution = keychainTables
            .map { "\($0)=\(rowsByTable[$0, default: 0])" }
            .joined(separator: " ")
        log("kc: captured \(rows.count) row(s) [\(distribution)] queries=\(preparedQueries) failed=\(failedQueries)")
        return rows
    }

    func captureKeychainAuxiliaryRows(
        mainRows: [[String: Any]],
        keywords: [String],
        groups: [String],
        quiesceSecurityd: Bool = true
    ) -> [[String: Any]] {
        lastKeychainAuxCaptureSucceeded = false
        guard let dbPath = prepareKeychainAccess(writable: false) else {
            log("kc auxiliary: database or sidecars unavailable")
            return []
        }
        if quiesceSecurityd { killDaemon("securityd") }
        var db: OpaquePointer?
        let openRC = sqlite3_open_v2(dbPath, &db, SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX, nil)
        guard openRC == SQLITE_OK, db != nil else {
            let detail = db.map { String(cString: sqlite3_errmsg($0)) } ?? "no database handle"
            log("kc auxiliary: sqlite open failed rc=\(openRC): \(detail)")
            if db != nil { sqlite3_close(db) }
            return []
        }
        sqlite3_busy_timeout(db, 8000)
        defer { sqlite3_close(db) }
        guard sqliteQuickCheck(db, label: "kc auxiliary capture") else { return [] }
        guard sqlite3_exec(db, "BEGIN DEFERRED", nil, nil, nil) == SQLITE_OK else {
            log("kc auxiliary: snapshot transaction could not start")
            return []
        }

        let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
        var syncedUUIDs: [String: Any] = [:]
        for row in mainRows where archivedInt64(archivedSQLiteColumn("sync", in: row)) == 1 {
            guard let value = archivedSQLiteColumn("UUID", in: row),
                  let identity = archivedSQLiteValueIdentity(value) else { continue }
            syncedUUIDs[identity] = value
        }
        var result: [[String: Any]] = []
        var seen = Set<String>()
        var failed = false

        func ingest(_ stmt: OpaquePointer, table: String) -> Bool {
            while true {
                let rc = sqlite3_step(stmt)
                if rc == SQLITE_DONE { return true }
                guard rc == SQLITE_ROW else { return false }
                let rowid = sqlite3_column_int64(stmt, 0)
                let identity = "\(table):\(rowid)"
                if !seen.insert(identity).inserted { continue }
                var row: [String: Any] = ["_table": table, "_rowid": rowid]
                for index in 1..<sqlite3_column_count(stmt) {
                    guard let rawName = sqlite3_column_name(stmt, index) else { continue }
                    let name = String(cString: rawName)
                    guard let value = archiveSQLiteValue(stmt, column: index) else { return false }
                    row[name] = value
                }
                result.append(row)
            }
        }

        func select(_ table: String, column: String, value: Any, exact: Bool) -> Bool {
            guard sqliteTableExists(db, name: table) else { return true }
            guard let columns = sqliteColumns(db, table: table) else {
                log("kc auxiliary: could not inspect schema for \(table)")
                return false
            }
            guard let resolvedColumn = columns.first(where: {
                $0.caseInsensitiveCompare(column) == .orderedSame
            }) else {
                log("kc auxiliary: \(table).\(column) is absent; skipped")
                return true
            }
            let escapedColumn = resolvedColumn.replacingOccurrences(of: "\"", with: "\"\"")
            let predicate = exact
                ? "\"\(escapedColumn)\" = ?"
                : "CAST(\"\(escapedColumn)\" AS TEXT) LIKE ? COLLATE NOCASE"
            let sql = "SELECT rowid, * FROM \"\(table)\" WHERE \(predicate)"
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else { return false }
            defer { sqlite3_finalize(stmt) }
            let bound: Bool
            if exact {
                bound = bindArchivedSQLiteValue(value, to: stmt, index: 1, transient: transient)
            } else if let string = value as? String {
                bound = sqlite3_bind_text(stmt, 1, "%\(string)%", -1, transient) == SQLITE_OK
            } else {
                bound = false
            }
            guard bound else { return false }
            return ingest(stmt, table: table)
        }

        for (table, column) in [
            ("ckmirror", "UUID"),
            ("currentitems", "currentItemUUID"),
            ("synckeys", "UUID"),
            ("incomingqueue", "UUID"),
        ] {
            for identity in syncedUUIDs.keys.sorted() {
                guard let uuid = syncedUUIDs[identity] else { continue }
                if !select(table, column: column, value: uuid, exact: true) {
                    failed = true
                }
            }
        }
        if sqliteTableExists(db, name: "outgoingqueue") {
            for keyword in keywords where !select("outgoingqueue", column: "accessgroup", value: keyword, exact: false) {
                failed = true
            }
            for group in groups where !select("outgoingqueue", column: "accessgroup", value: group, exact: true) {
                failed = true
            }
        }

        let committed = !failed && sqlite3_exec(db, "COMMIT", nil, nil, nil) == SQLITE_OK
        if !committed { sqlite3_exec(db, "ROLLBACK", nil, nil, nil) }
        lastKeychainAuxCaptureSucceeded = committed
        if !committed { log("kc auxiliary: capture transaction failed") }
        log("kc auxiliary: captured \(result.count) row(s), verified=\(committed)")
        return committed ? result : []
    }

    private func captureKeychainSnapshot(
        _ keywords: [String],
        groups: [String],
        quiesceSecurityd: Bool = true
    ) -> (main: [[String: Any]], auxiliary: [[String: Any]]) {
        lastKeychainCaptureSucceeded = false
        lastKeychainAuxCaptureSucceeded = false
        guard let dbPath = prepareKeychainAccess(writable: false) else {
            log("kc snapshot: database or sidecars unavailable")
            return ([], [])
        }
        if quiesceSecurityd { killDaemon("securityd") }

        var db: OpaquePointer?
        let openRC = sqlite3_open_v2(
            dbPath,
            &db,
            SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX,
            nil
        )
        guard openRC == SQLITE_OK, db != nil else {
            let detail = db.map { String(cString: sqlite3_errmsg($0)) } ?? "no database handle"
            log("kc snapshot: sqlite open failed rc=\(openRC): \(detail)")
            if db != nil { sqlite3_close(db) }
            return ([], [])
        }
        sqlite3_busy_timeout(db, 8000)
        defer { sqlite3_close(db) }
        guard sqliteQuickCheck(db, label: "kc snapshot capture"),
              sqlite3_exec(db, "BEGIN DEFERRED", nil, nil, nil) == SQLITE_OK else {
            log("kc snapshot: read transaction could not start")
            return ([], [])
        }

        let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
        var mainRows: [[String: Any]] = []
        var auxiliaryRows: [[String: Any]] = []
        var mainSeen = Set<String>()
        var auxiliarySeen = Set<String>()
        var rowsByTable: [String: Int] = [:]
        var failed = false

        func ingest(
            _ stmt: OpaquePointer,
            table: String,
            seen: inout Set<String>,
            rows: inout [[String: Any]]
        ) -> Bool {
            while true {
                let rc = sqlite3_step(stmt)
                if rc == SQLITE_DONE { return true }
                guard rc == SQLITE_ROW else { return false }
                let rowid = sqlite3_column_int64(stmt, 0)
                let identity = "\(table):\(rowid)"
                if !seen.insert(identity).inserted { continue }
                var row: [String: Any] = ["_table": table, "_rowid": rowid]
                for column in 1..<sqlite3_column_count(stmt) {
                    guard let rawName = sqlite3_column_name(stmt, column),
                          let value = archiveSQLiteValue(stmt, column: column) else { return false }
                    row[String(cString: rawName)] = value
                }
                rows.append(row)
            }
        }

        func runMain(
            table: String,
            sql: String,
            bind: (OpaquePointer) -> Bool
        ) -> Bool {
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK,
                  let stmt else { return false }
            defer { sqlite3_finalize(stmt) }
            let before = mainRows.count
            guard bind(stmt),
                  ingest(stmt, table: table, seen: &mainSeen, rows: &mainRows) else {
                return false
            }
            rowsByTable[table, default: 0] += mainRows.count - before
            return true
        }

        for table in keychainTables {
            for keyword in keywords {
                let pattern = "%\(keyword)%"
                let digest = sha1(keyword)
                let sql: String
                if nameTables.contains(table) {
                    sql = """
                        SELECT rowid, * FROM "\(table)" WHERE \
                        CAST("agrp" AS TEXT) LIKE ? COLLATE NOCASE \
                        OR CAST("svce" AS TEXT) LIKE ? COLLATE NOCASE \
                        OR CAST("acct" AS TEXT) LIKE ? COLLATE NOCASE \
                        OR "acct" = ? OR "svce" = ?
                        """
                } else {
                    sql = "SELECT rowid, * FROM \"\(table)\" WHERE CAST(\"agrp\" AS TEXT) LIKE ? COLLATE NOCASE"
                }
                let ok = runMain(table: table, sql: sql) { stmt in
                    guard sqlite3_bind_text(stmt, 1, pattern, -1, transient) == SQLITE_OK else {
                        return false
                    }
                    guard nameTables.contains(table) else { return true }
                    guard sqlite3_bind_text(stmt, 2, pattern, -1, transient) == SQLITE_OK,
                          sqlite3_bind_text(stmt, 3, pattern, -1, transient) == SQLITE_OK else {
                        return false
                    }
                    return digest.withUnsafeBytes { bytes in
                        sqlite3_bind_blob(
                            stmt,
                            4,
                            bytes.baseAddress,
                            Int32(digest.count),
                            transient
                        ) == SQLITE_OK
                            && sqlite3_bind_blob(
                                stmt,
                                5,
                                bytes.baseAddress,
                                Int32(digest.count),
                                transient
                            ) == SQLITE_OK
                    }
                }
                if !ok { failed = true }
            }
            for group in groups {
                let sql = "SELECT rowid, * FROM \"\(table)\" WHERE \"agrp\" = ?"
                if !runMain(table: table, sql: sql, bind: {
                    sqlite3_bind_text($0, 1, group, -1, transient) == SQLITE_OK
                }) {
                    failed = true
                }
            }
        }

        var syncedUUIDs: [String: Any] = [:]
        for row in mainRows where archivedInt64(archivedSQLiteColumn("sync", in: row)) == 1 {
            guard let value = archivedSQLiteColumn("UUID", in: row),
                  let identity = archivedSQLiteValueIdentity(value) else { continue }
            syncedUUIDs[identity] = value
        }

        func resolvedColumn(_ table: String, named column: String) -> String? {
            guard sqliteTableExists(db, name: table),
                  let columns = sqliteColumns(db, table: table) else { return nil }
            return columns.first { $0.caseInsensitiveCompare(column) == .orderedSame }
        }

        func runAuxiliary(
            table: String,
            column: String,
            value: Any,
            exact: Bool
        ) -> Bool {
            guard sqliteTableExists(db, name: table) else { return true }
            guard let resolved = resolvedColumn(table, named: column) else {
                log("kc snapshot: \(table).\(column) is absent; skipped")
                return true
            }
            let escaped = resolved.replacingOccurrences(of: "\"", with: "\"\"")
            let predicate = exact
                ? "\"\(escaped)\" = ?"
                : "CAST(\"\(escaped)\" AS TEXT) LIKE ? COLLATE NOCASE"
            let sql = "SELECT rowid, * FROM \"\(table)\" WHERE \(predicate)"
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK,
                  let stmt else { return false }
            defer { sqlite3_finalize(stmt) }
            let bound: Bool
            if exact {
                bound = bindArchivedSQLiteValue(value, to: stmt, index: 1, transient: transient)
            } else if let string = value as? String {
                bound = sqlite3_bind_text(stmt, 1, "%\(string)%", -1, transient) == SQLITE_OK
            } else {
                bound = false
            }
            return bound && ingest(
                stmt,
                table: table,
                seen: &auxiliarySeen,
                rows: &auxiliaryRows
            )
        }

        for (table, column) in [
            ("ckmirror", "UUID"),
            ("currentitems", "currentItemUUID"),
            ("synckeys", "UUID"),
            ("incomingqueue", "UUID"),
        ] {
            for identity in syncedUUIDs.keys.sorted() {
                guard let uuid = syncedUUIDs[identity] else { continue }
                if !runAuxiliary(
                    table: table,
                    column: column,
                    value: uuid,
                    exact: true
                ) {
                    failed = true
                }
            }
        }
        for keyword in keywords where !runAuxiliary(
            table: "outgoingqueue",
            column: "accessgroup",
            value: keyword,
            exact: false
        ) {
            failed = true
        }
        for group in groups where !runAuxiliary(
            table: "outgoingqueue",
            column: "accessgroup",
            value: group,
            exact: true
        ) {
            failed = true
        }

        let committed = !failed && sqlite3_exec(db, "COMMIT", nil, nil, nil) == SQLITE_OK
        if !committed { sqlite3_exec(db, "ROLLBACK", nil, nil, nil) }
        lastKeychainCaptureSucceeded = committed
        lastKeychainAuxCaptureSucceeded = committed
        let distribution = keychainTables
            .map { "\($0)=\(rowsByTable[$0, default: 0])" }
            .joined(separator: " ")
        log("kc snapshot: main=\(mainRows.count) [\(distribution)] auxiliary=\(auxiliaryRows.count) verified=\(committed)")
        return committed ? (mainRows, auxiliaryRows) : ([], [])
    }

    // The full nuke sweep (no capture): sync mirror/queue purge, optional
    // tombstones, keyword + exact signed-group deletes, atomic commit, daemon
    // flush, and checkpoint.
    // tombstones=false (all profile-compatible flows): delete WITHOUT the
    // server-side death notice — a tombstoned session row gets reaped from
    // the restored profile after the next respring/sync. ContentView's normal
    // Nuke App Identity is also local-only for this reason.
    @discardableResult
    func sweepKeychain(_ keywords: [String], groups: [String], tombstones: Bool) -> Int {
        lastKeychainSweepSucceeded = false
        lastKeychainSweepFailure = nil
        guard let dbPath = prepareKeychainAccess(writable: true) else {
            lastKeychainSweepFailure = lastKeychainAccessFailure ?? "database or sidecars are inaccessible"
            log("kc: DB not found or inaccessible")
            return -1
        }
        killDaemon("securityd")

        var db: OpaquePointer?
        let openRC = sqlite3_open_v2(dbPath, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX, nil)
        guard openRC == SQLITE_OK, db != nil else {
            let detail = db.map { String(cString: sqlite3_errmsg($0)) } ?? "no database handle"
            lastKeychainSweepFailure = "sqlite open failed (rc=\(openRC)): \(detail)"
            log("kc: open failed")
            if db != nil { sqlite3_close(db) }
            return -1
        }
        sqlite3_busy_timeout(db, 8000)
        defer {
            if db != nil { sqlite3_close(db) }
        }
        guard sqliteQuickCheck(db, label: "kc") else {
            lastKeychainSweepFailure = "database integrity check failed"
            return -1
        }
        let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
        var total: Int32 = 0
        var failureDetail: String?

        func keywordPredicate(for table: String) -> String {
            if nameTables.contains(table) {
                return "CAST(\"agrp\" AS TEXT) LIKE ? COLLATE NOCASE OR CAST(\"svce\" AS TEXT) LIKE ? COLLATE NOCASE OR CAST(\"acct\" AS TEXT) LIKE ? COLLATE NOCASE OR \"acct\" = ? OR \"svce\" = ?"
            }
            return "CAST(\"agrp\" AS TEXT) LIKE ? COLLATE NOCASE"
        }

        func bindKeyword(_ stmt: OpaquePointer, table: String, keyword: String, start: Int32 = 1) -> Bool {
            let pattern = "%\(keyword)%"
            guard sqlite3_bind_text(stmt, start, pattern, -1, transient) == SQLITE_OK else { return false }
            guard nameTables.contains(table) else { return true }
            guard sqlite3_bind_text(stmt, start + 1, pattern, -1, transient) == SQLITE_OK,
                  sqlite3_bind_text(stmt, start + 2, pattern, -1, transient) == SQLITE_OK else { return false }
            let digest = sha1(keyword)
            return digest.withUnsafeBytes { ptr in
                sqlite3_bind_blob(stmt, start + 3, ptr.baseAddress, Int32(digest.count), transient) == SQLITE_OK
                    && sqlite3_bind_blob(stmt, start + 4, ptr.baseAddress, Int32(digest.count), transient) == SQLITE_OK
            }
        }

        func run(
            _ sql: String,
            bind: (OpaquePointer) -> Bool = { _ in true },
            row: ((OpaquePointer) -> Void)? = nil
        ) -> Bool {
            guard let db else { return false }
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else {
                let detail = String(cString: sqlite3_errmsg(db))
                failureDetail = "SQL prepare failed: \(detail)"
                log("kc: SQL prepare failed: \(detail)")
                return false
            }
            defer { sqlite3_finalize(stmt) }
            guard bind(stmt) else {
                let detail = String(cString: sqlite3_errmsg(db))
                failureDetail = "SQL bind failed: \(detail)"
                log("kc: SQL bind failed: \(detail)")
                return false
            }
            while true {
                let rc = sqlite3_step(stmt)
                if rc == SQLITE_DONE { return true }
                if rc == SQLITE_ROW {
                    row?(stmt)
                    continue
                }
                let detail = String(cString: sqlite3_errmsg(db))
                failureDetail = "SQL step failed (rc=\(rc)): \(detail)"
                log("kc: SQL step failed rc=\(rc): \(detail)")
                return false
            }
        }

        func optionalColumn(_ table: String, named column: String) -> String? {
            guard sqliteTableExists(db, name: table) else { return nil }
            guard let columns = sqliteColumns(db, table: table) else {
                log("kc: could not inspect schema for \(table); skipped")
                return nil
            }
            guard let resolved = columns.first(where: {
                $0.caseInsensitiveCompare(column) == .orderedSame
            }) else {
                log("kc: \(table).\(column) is absent; skipped")
                return nil
            }
            return resolved
        }

        func quoted(_ identifier: String) -> String {
            "\"\(identifier.replacingOccurrences(of: "\"", with: "\"\""))\""
        }

        let beginRC = sqlite3_exec(db, "BEGIN IMMEDIATE", nil, nil, nil)
        guard beginRC == SQLITE_OK else {
            let detail = db.map { String(cString: sqlite3_errmsg($0)) } ?? "no database handle"
            lastKeychainSweepFailure = "BEGIN IMMEDIATE failed (rc=\(beginRC)): \(detail)"
            log("kc: sweep transaction could not start rc=\(beginRC): \(detail)")
            return -1
        }
        var failed = false

        // Synced UUIDs can be either TEXT or BLOB depending on the iOS
        // keychain schema. Preserve the SQLite storage class end-to-end so
        // mirror/queue rows are deleted with the exact same typed key.
        var syncedUUIDs: [String: Any] = [:]
        func collectSyncedUUID(_ stmt: OpaquePointer) {
            guard let value = archiveSQLiteValue(stmt, column: 0),
                  let identity = archivedSQLiteValueIdentity(value) else { return }
            syncedUUIDs[identity] = value
        }
        for table in keychainTables {
            guard let syncColumn = optionalColumn(table, named: "sync"),
                  let uuidColumn = optionalColumn(table, named: "UUID") else { continue }
            for keyword in keywords {
                let sql = "SELECT \(quoted(uuidColumn)) FROM \(quoted(table)) WHERE \(quoted(syncColumn)) = 1 AND (\(keywordPredicate(for: table)))"
                if !run(
                    sql,
                    bind: { bindKeyword($0, table: table, keyword: keyword) },
                    row: collectSyncedUUID
                ) { failed = true }
            }
            for group in groups {
                let sql = "SELECT \(quoted(uuidColumn)) FROM \(quoted(table)) WHERE \(quoted(syncColumn)) = 1 AND \"agrp\" = ?"
                if !run(
                    sql,
                    bind: { sqlite3_bind_text($0, 1, group, -1, transient) == SQLITE_OK },
                    row: collectSyncedUUID
                ) { failed = true }
            }
        }

        // mirror purge
        for identity in syncedUUIDs.keys.sorted() {
            guard let uuid = syncedUUIDs[identity] else { continue }
            for (mirror, col) in [("ckmirror", "UUID"), ("currentitems", "currentItemUUID"), ("synckeys", "UUID"), ("incomingqueue", "UUID")] {
                guard let resolvedColumn = optionalColumn(mirror, named: col) else { continue }
                let sql = "DELETE FROM \(quoted(mirror)) WHERE \(quoted(resolvedColumn)) = ?"
                if !run(sql, bind: {
                    bindArchivedSQLiteValue(uuid, to: $0, index: 1, transient: transient)
                }) { failed = true }
            }
        }
        if let accessGroupColumn = optionalColumn("outgoingqueue", named: "accessgroup") {
            for keyword in keywords {
                let sql = "DELETE FROM \(quoted("outgoingqueue")) WHERE CAST(\(quoted(accessGroupColumn)) AS TEXT) LIKE ? COLLATE NOCASE"
                if !run(sql, bind: { sqlite3_bind_text($0, 1, "%\(keyword)%", -1, transient) == SQLITE_OK }) { failed = true }
            }
            for group in groups {
                let sql = "DELETE FROM \(quoted("outgoingqueue")) WHERE \(quoted(accessGroupColumn)) = ?"
                if !run(sql, bind: { sqlite3_bind_text($0, 1, group, -1, transient) == SQLITE_OK }) { failed = true }
            }
        }

        // A profile switch is a temporary local removal followed by restore.
        // Never publish a synced-row death notice in that flow: iCloud can
        // otherwise reap the restored credential seconds or minutes later.
        if tombstones {
            for table in keychainTables {
                for keyword in keywords {
                    let sql = "UPDATE \"\(table)\" SET \"tomb\" = 1 WHERE \"sync\" = 1 AND (\(keywordPredicate(for: table)))"
                    if !run(sql, bind: { bindKeyword($0, table: table, keyword: keyword) }) { failed = true }
                }
                for group in groups {
                    let sql = "UPDATE \"\(table)\" SET \"tomb\" = 1 WHERE \"sync\" = 1 AND \"agrp\" = ?"
                    if !run(sql, bind: { sqlite3_bind_text($0, 1, group, -1, transient) == SQLITE_OK }) { failed = true }
                }
            }
        }

        // keyword delete (+ digest equality on name tables)
        for table in keychainTables {
            for keyword in keywords {
                let sql = "DELETE FROM \"\(table)\" WHERE \(keywordPredicate(for: table))"
                if run(sql, bind: { bindKeyword($0, table: table, keyword: keyword) }) {
                    total += sqlite3_changes(db)
                } else {
                    failed = true
                }
            }
        }

        // exact-group delete
        for table in keychainTables {
            for group in groups {
                let sql = "DELETE FROM \"\(table)\" WHERE \"agrp\" = ?"
                if run(sql, bind: { sqlite3_bind_text($0, 1, group, -1, transient) == SQLITE_OK }) {
                    let dc = sqlite3_changes(db)
                    if dc > 0 { log("kc groups delete \(table) '\(group)': \(dc) row(s)") }
                    total += dc
                } else {
                    failed = true
                }
            }
        }

        if failed {
            sqlite3_exec(db, "ROLLBACK", nil, nil, nil)
            lastKeychainSweepFailure = failureDetail ?? "one or more cleanup statements failed"
            log("kc: sweep rolled back after a SQLite failure")
            return -1
        }
        let commitRC = sqlite3_exec(db, "COMMIT", nil, nil, nil)
        guard commitRC == SQLITE_OK else {
            let detail = db.map { String(cString: sqlite3_errmsg($0)) } ?? "no database handle"
            sqlite3_exec(db, "ROLLBACK", nil, nil, nil)
            lastKeychainSweepFailure = "COMMIT failed (rc=\(commitRC)): \(detail)"
            log("kc: sweep commit failed rc=\(commitRC): \(detail)")
            return -1
        }
        lastKeychainSweepSucceeded = true
        if sqlite3_exec(db, "PRAGMA wal_checkpoint(FULL)", nil, nil, nil) != SQLITE_OK {
            log("kc: sweep committed but WAL checkpoint failed")
        }
        sqlite3_close(db)
        db = nil
        killDaemon("securityd")
        log("kc: sweep deleted \(total) row(s)")
        return Int(total)
    }

    // Residual count after a scoped sweep (keyword + signed group), 0 == clean.
    func keychainResidual(_ keywords: [String], groups: [String]) -> Int {
        guard let dbPath = prepareKeychainAccess(writable: false) else { return -1 }
        var db: OpaquePointer?
        guard sqlite3_open_v2(dbPath, &db, SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX, nil) == SQLITE_OK, db != nil else { return -1 }
        defer { sqlite3_close(db) }
        guard sqliteQuickCheck(db, label: "kc residual") else { return -1 }
        let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
        var residual: Int32 = 0
        for table in keychainTables {
            for keyword in keywords {
                let sql: String
                if nameTables.contains(table) {
                    sql = "SELECT COUNT(*) FROM \"\(table)\" WHERE CAST(\"agrp\" AS TEXT) LIKE ? COLLATE NOCASE OR CAST(\"svce\" AS TEXT) LIKE ? COLLATE NOCASE OR CAST(\"acct\" AS TEXT) LIKE ? COLLATE NOCASE OR \"acct\" = ? OR \"svce\" = ?"
                } else {
                    sql = "SELECT COUNT(*) FROM \"\(table)\" WHERE CAST(\"agrp\" AS TEXT) LIKE ? COLLATE NOCASE"
                }
                var stmt: OpaquePointer?
                guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else { return -1 }
                let pattern = "%\(keyword)%"
                guard sqlite3_bind_text(stmt, 1, pattern, -1, transient) == SQLITE_OK else {
                    sqlite3_finalize(stmt)
                    return -1
                }
                if nameTables.contains(table) {
                    guard sqlite3_bind_text(stmt, 2, pattern, -1, transient) == SQLITE_OK,
                          sqlite3_bind_text(stmt, 3, pattern, -1, transient) == SQLITE_OK else {
                        sqlite3_finalize(stmt)
                        return -1
                    }
                    let digest = sha1(keyword)
                    let bound = digest.withUnsafeBytes { ptr in
                        sqlite3_bind_blob(stmt, 4, ptr.baseAddress, Int32(digest.count), transient) == SQLITE_OK
                            && sqlite3_bind_blob(stmt, 5, ptr.baseAddress, Int32(digest.count), transient) == SQLITE_OK
                    }
                    guard bound else {
                        sqlite3_finalize(stmt)
                        return -1
                    }
                }
                guard sqlite3_step(stmt) == SQLITE_ROW else {
                    sqlite3_finalize(stmt)
                    return -1
                }
                residual += sqlite3_column_int(stmt, 0)
                sqlite3_finalize(stmt)
            }
            for group in groups {
                let sql = "SELECT COUNT(*) FROM \"\(table)\" WHERE \"agrp\" = ?"
                var stmt: OpaquePointer?
                guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else { return -1 }
                guard sqlite3_bind_text(stmt, 1, group, -1, transient) == SQLITE_OK,
                      sqlite3_step(stmt) == SQLITE_ROW else {
                    sqlite3_finalize(stmt)
                    return -1
                }
                residual += sqlite3_column_int(stmt, 0)
                sqlite3_finalize(stmt)
            }
        }
        return Int(residual)
    }

    private func archivedInt64(_ value: Any?) -> Int64? {
        if let encoded = value as? [String: Any],
           encoded[archivedSQLiteTypeKey] as? String == "integer",
           let raw = encoded[archivedSQLiteValueKey] as? String {
            return Int64(raw)
        }
        if let value = value as? Int64 { return value }
        if let value = value as? Int { return Int64(value) }
        if let value = value as? NSNumber { return value.int64Value }
        return nil
    }

    private func bindArchivedSQLiteValue(
        _ value: Any?,
        to stmt: OpaquePointer?,
        index: Int32,
        transient: sqlite3_destructor_type
    ) -> Bool {
        guard let stmt else { return false }
        guard let encoded = normalizedArchivedSQLiteValue(value),
              let type = encoded[archivedSQLiteTypeKey] as? String else { return false }
        switch type {
        case "null":
            return sqlite3_bind_null(stmt, index) == SQLITE_OK
        case "integer":
            guard let raw = encoded[archivedSQLiteValueKey] as? String,
                  let integer = Int64(raw) else { return false }
            return sqlite3_bind_int64(stmt, index, integer) == SQLITE_OK
        case "float":
            guard let raw = encoded[archivedSQLiteValueKey] as? String,
                  let bits = UInt64(raw) else { return false }
            return sqlite3_bind_double(stmt, index, Double(bitPattern: bits)) == SQLITE_OK
        case "text":
            guard let string = encoded[archivedSQLiteValueKey] as? String else { return false }
            let data = Data(string.utf8)
            if data.isEmpty {
                return sqlite3_bind_text(stmt, index, "", 0, transient) == SQLITE_OK
            }
            return data.withUnsafeBytes { bytes in
                sqlite3_bind_text(
                    stmt,
                    index,
                    bytes.baseAddress?.assumingMemoryBound(to: CChar.self),
                    Int32(data.count),
                    transient
                ) == SQLITE_OK
            }
        case "blob":
            guard let raw = encoded[archivedSQLiteValueKey] as? String,
                  let data = Data(base64Encoded: raw) else { return false }
            if data.isEmpty { return sqlite3_bind_zeroblob(stmt, index, 0) == SQLITE_OK }
            return data.withUnsafeBytes {
                sqlite3_bind_blob(stmt, index, $0.baseAddress, Int32(data.count), transient) == SQLITE_OK
            }
        default:
            return false
        }
    }

    private func canonicalKeychainRow(_ row: [String: Any]) -> Data? {
        var normalized: [String: Any] = [:]
        for (key, value) in row {
            if key == "_table" || key == "_rowid" || key == "rowid" {
                normalized[key] = value
            } else {
                guard let encoded = normalizedArchivedSQLiteValue(value) else { return nil }
                normalized[key] = encoded
            }
        }
        return try? JSONSerialization.data(withJSONObject: normalized, options: [.sortedKeys])
    }

    private func keychainRowsMatchExactly(
        expected: [[String: Any]],
        actual: [[String: Any]]
    ) -> Bool {
        guard expected.count == actual.count else { return false }

        func indexed(_ rows: [[String: Any]]) -> [String: Data]? {
            var result: [String: Data] = [:]
            for row in rows {
                guard let table = row["_table"] as? String,
                      let rowid = archivedInt64(row["_rowid"]),
                      let encoded = canonicalKeychainRow(row) else { return nil }
                let key = "\(table):\(rowid)"
                guard result[key] == nil else { return nil }
                result[key] = encoded
            }
            return result
        }

        guard let lhs = indexed(expected), let rhs = indexed(actual) else {
            log("kc: exact verification could not index one or more archived rows")
            return false
        }
        let expectedKeys = Set(lhs.keys)
        let actualKeys = Set(rhs.keys)
        if expectedKeys != actualKeys {
            log("kc: exact verification row identities differ (missing=\(expectedKeys.subtracting(actualKeys).count) extra=\(actualKeys.subtracting(expectedKeys).count))")
            return false
        }
        for key in expectedKeys.sorted() where lhs[key] != rhs[key] {
            log("kc: exact verification column mismatch at \(key)")
            return false
        }
        return true
    }

    // Restore a byte-for-byte row snapshot, including the original SQLite
    // rowid. The operation is atomic and never replaces an unrelated row.
    @discardableResult
    func restoreKeychainRows(_ rows: [[String: Any]]) -> Int {
        guard !rows.isEmpty else { return 0 }
        guard let dbPath = prepareKeychainAccess(writable: true) else { return 0 }
        killDaemon("securityd")
        var db: OpaquePointer?
        guard sqlite3_open_v2(dbPath, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX, nil) == SQLITE_OK, db != nil else { return 0 }
        sqlite3_busy_timeout(db, 8000)
        defer {
            if db != nil {
                sqlite3_exec(db, "PRAGMA wal_checkpoint(FULL)", nil, nil, nil)
                sqlite3_close(db)
            }
        }
        guard sqliteQuickCheck(db, label: "kc restore") else {
            log("kc: restore refused - database integrity check failed")
            return 0
        }
        let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
        guard sqlite3_exec(db, "BEGIN IMMEDIATE", nil, nil, nil) == SQLITE_OK else {
            log("kc: restore transaction could not start")
            return 0
        }
        var restored = 0
        var failed = false
        var seen = Set<String>()
        for row in rows {
            guard let table = row["_table"] as? String,
                  keychainTables.contains(table),
                  let rowid = archivedInt64(row["_rowid"]),
                  seen.insert("\(table):\(rowid)").inserted,
                  let liveColumns = sqliteColumns(db, table: table) else {
                log("kc: archived row is missing its table/rowid identity")
                failed = true
                break
            }

            // A collision means the database changed after the target sweep.
            // Replacing that row could destroy another app's credential.
            var collisionStmt: OpaquePointer?
            let collisionSQL = "SELECT 1 FROM \"\(table)\" WHERE rowid = ? LIMIT 1"
            guard sqlite3_prepare_v2(db, collisionSQL, -1, &collisionStmt, nil) == SQLITE_OK,
                  let collisionStmt,
                  sqlite3_bind_int64(collisionStmt, 1, rowid) == SQLITE_OK else {
                if collisionStmt != nil { sqlite3_finalize(collisionStmt) }
                failed = true
                break
            }
            let collisionStep = sqlite3_step(collisionStmt)
            let collision = collisionStep == SQLITE_ROW
            sqlite3_finalize(collisionStmt)
            if collision || collisionStep != SQLITE_DONE {
                log("kc: rowid collision in \(table):\(rowid); refusing to overwrite it")
                failed = true
                break
            }

            let dataCols = row.keys.filter {
                $0 != "_table" && $0 != "_rowid" && $0 != "rowid"
            }.sorted()
            if dataCols.isEmpty {
                failed = true
                break
            }
            if !Set(dataCols).isSubset(of: liveColumns) {
                log("kc: archived columns do not match live schema for \(table):\(rowid)")
                failed = true
                break
            }
            let cols = ["rowid"] + dataCols
            let placeholders = cols.map { _ in "?" }.joined(separator: ", ")
            let colNames = cols.map { "\"\($0)\"" }.joined(separator: ", ")
            let sql = "INSERT INTO \"\(table)\" (\(colNames)) VALUES (\(placeholders))"
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else {
                failed = true
                break
            }
            for (i, col) in cols.enumerated() {
                let idx = Int32(i + 1)
                if col == "rowid" {
                    if sqlite3_bind_int64(stmt, idx, rowid) != SQLITE_OK { failed = true }
                    continue
                }
                if !bindArchivedSQLiteValue(row[col], to: stmt, index: idx, transient: transient) {
                    log("kc: invalid archived value for \(table):\(rowid).\(col)")
                    failed = true
                    break
                }
            }
            if failed {
                sqlite3_finalize(stmt)
                break
            }
            let rc = sqlite3_step(stmt)
            if rc == SQLITE_DONE {
                restored += 1
            } else {
                let message = db.map { String(cString: sqlite3_errmsg($0)) } ?? "unknown sqlite error"
                log("kc: insert failed for \(table):\(rowid): \(message)")
                failed = true
            }
            sqlite3_finalize(stmt)
            if failed { break }
        }
        if failed || restored != rows.count {
            sqlite3_exec(db, "ROLLBACK", nil, nil, nil)
            log("kc: restore rolled back (\(restored)/\(rows.count) staged)")
            return 0
        }
        guard sqlite3_exec(db, "COMMIT", nil, nil, nil) == SQLITE_OK else {
            sqlite3_exec(db, "ROLLBACK", nil, nil, nil)
            log("kc: restore commit failed")
            return 0
        }
        // Finish and close our direct SQLite writer before restarting
        // securityd. Previously launchd could start it against an open WAL
        // between COMMIT and the deferred checkpoint.
        guard sqlite3_exec(db, "PRAGMA wal_checkpoint(FULL)", nil, nil, nil) == SQLITE_OK else {
            log("kc: restore committed but WAL checkpoint failed")
            return 0
        }
        sqlite3_close(db)
        db = nil
        killDaemon("securityd")
        log("kc: restored \(restored)/\(rows.count) row(s)")
        return restored
    }

    @discardableResult
    func restoreKeychainAuxiliaryRows(_ rows: [[String: Any]]) -> Int {
        lastKeychainAuxRestoreSucceeded = false
        if rows.isEmpty {
            lastKeychainAuxRestoreSucceeded = true
            return 0
        }
        guard let dbPath = prepareKeychainAccess(writable: true) else { return 0 }
        killDaemon("securityd")
        var db: OpaquePointer?
        guard sqlite3_open_v2(dbPath, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX, nil) == SQLITE_OK,
              db != nil else {
            if db != nil { sqlite3_close(db) }
            return 0
        }
        sqlite3_busy_timeout(db, 8000)
        defer { if db != nil { sqlite3_close(db) } }
        guard sqliteQuickCheck(db, label: "kc auxiliary restore"),
              sqlite3_exec(db, "BEGIN IMMEDIATE", nil, nil, nil) == SQLITE_OK else { return 0 }

        let allowed = Set(["ckmirror", "currentitems", "synckeys", "incomingqueue", "outgoingqueue"])
        let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
        var seen = Set<String>()
        var restored = 0
        var failed = false
        for row in rows {
            guard let table = row["_table"] as? String,
                  allowed.contains(table),
                  let rowid = archivedInt64(row["_rowid"]),
                  seen.insert("\(table):\(rowid)").inserted,
                  let liveColumns = sqliteColumns(db, table: table) else {
                failed = true
                break
            }
            let columns = row.keys
                .filter { $0 != "_table" && $0 != "_rowid" && $0 != "rowid" }
                .sorted()
            guard !columns.isEmpty, Set(columns).isSubset(of: liveColumns) else {
                failed = true
                break
            }
            let names = (["rowid"] + columns).map { "\"\($0)\"" }.joined(separator: ", ")
            let placeholders = Array(repeating: "?", count: columns.count + 1).joined(separator: ", ")
            let sql = "INSERT INTO \"\(table)\" (\(names)) VALUES (\(placeholders))"
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK,
                  let stmt,
                  sqlite3_bind_int64(stmt, 1, rowid) == SQLITE_OK else {
                if stmt != nil { sqlite3_finalize(stmt) }
                failed = true
                break
            }
            for (offset, column) in columns.enumerated() {
                if !bindArchivedSQLiteValue(
                    row[column],
                    to: stmt,
                    index: Int32(offset + 2),
                    transient: transient
                ) {
                    failed = true
                    break
                }
            }
            if !failed, sqlite3_step(stmt) == SQLITE_DONE {
                restored += 1
            } else {
                failed = true
            }
            sqlite3_finalize(stmt)
            if failed { break }
        }
        if failed || restored != rows.count {
            sqlite3_exec(db, "ROLLBACK", nil, nil, nil)
            log("kc auxiliary: restore rolled back (\(restored)/\(rows.count))")
            return 0
        }
        guard sqlite3_exec(db, "COMMIT", nil, nil, nil) == SQLITE_OK,
              sqlite3_exec(db, "PRAGMA wal_checkpoint(FULL)", nil, nil, nil) == SQLITE_OK else {
            sqlite3_exec(db, "ROLLBACK", nil, nil, nil)
            return 0
        }
        sqlite3_close(db)
        db = nil
        killDaemon("securityd")
        lastKeychainAuxRestoreSucceeded = true
        log("kc auxiliary: restored \(restored)/\(rows.count) row(s)")
        return restored
    }

    private func restoreKeychainSnapshot(
        mainRows: [[String: Any]],
        auxiliaryRows: [[String: Any]]
    ) -> (main: Int, auxiliary: Int) {
        lastKeychainAuxRestoreSucceeded = false
        guard let dbPath = prepareKeychainAccess(writable: true) else { return (0, 0) }
        killDaemon("securityd")

        var db: OpaquePointer?
        let openRC = sqlite3_open_v2(
            dbPath,
            &db,
            SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX,
            nil
        )
        guard openRC == SQLITE_OK, db != nil else {
            let detail = db.map { String(cString: sqlite3_errmsg($0)) } ?? "no database handle"
            log("kc snapshot restore: sqlite open failed rc=\(openRC): \(detail)")
            if db != nil { sqlite3_close(db) }
            return (0, 0)
        }
        sqlite3_busy_timeout(db, 8000)
        defer { if db != nil { sqlite3_close(db) } }
        guard sqliteQuickCheck(db, label: "kc snapshot restore") else { return (0, 0) }

        let beginRC = sqlite3_exec(db, "BEGIN IMMEDIATE", nil, nil, nil)
        guard beginRC == SQLITE_OK else {
            let detail = db.map { String(cString: sqlite3_errmsg($0)) } ?? "no database handle"
            log("kc snapshot restore: BEGIN IMMEDIATE failed rc=\(beginRC): \(detail)")
            return (0, 0)
        }

        let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
        let mainTables = Set(keychainTables)
        let auxiliaryTables = Set([
            "ckmirror", "currentitems", "synckeys", "incomingqueue", "outgoingqueue",
        ])
        var seen = Set<String>()

        func insert(_ rows: [[String: Any]], allowedTables: Set<String>, label: String) -> Int? {
            var inserted = 0
            for row in rows {
                guard let table = row["_table"] as? String,
                      allowedTables.contains(table),
                      let rowid = archivedInt64(row["_rowid"]),
                      seen.insert("\(table):\(rowid)").inserted,
                      let liveColumns = sqliteColumns(db, table: table),
                      archivedSQLiteRowValuesAreValid(row) else {
                    log("kc snapshot restore: invalid \(label) row")
                    return nil
                }

                var collisionStmt: OpaquePointer?
                let collisionSQL = "SELECT 1 FROM \"\(table)\" WHERE rowid = ? LIMIT 1"
                guard sqlite3_prepare_v2(db, collisionSQL, -1, &collisionStmt, nil) == SQLITE_OK,
                      let collisionStmt,
                      sqlite3_bind_int64(collisionStmt, 1, rowid) == SQLITE_OK else {
                    if collisionStmt != nil { sqlite3_finalize(collisionStmt) }
                    return nil
                }
                let collisionStep = sqlite3_step(collisionStmt)
                sqlite3_finalize(collisionStmt)
                guard collisionStep == SQLITE_DONE else {
                    log("kc snapshot restore: rowid collision at \(table):\(rowid)")
                    return nil
                }

                let columns = row.keys
                    .filter { $0 != "_table" && $0 != "_rowid" && $0 != "rowid" }
                    .sorted()
                guard !columns.isEmpty, Set(columns).isSubset(of: liveColumns) else {
                    log("kc snapshot restore: schema mismatch at \(table):\(rowid)")
                    return nil
                }
                let names = (["rowid"] + columns).map { "\"\($0)\"" }.joined(separator: ", ")
                let placeholders = Array(repeating: "?", count: columns.count + 1)
                    .joined(separator: ", ")
                let sql = "INSERT INTO \"\(table)\" (\(names)) VALUES (\(placeholders))"
                var stmt: OpaquePointer?
                guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK,
                      let stmt,
                      sqlite3_bind_int64(stmt, 1, rowid) == SQLITE_OK else {
                    if stmt != nil { sqlite3_finalize(stmt) }
                    return nil
                }
                var bound = true
                for (offset, column) in columns.enumerated() {
                    if !bindArchivedSQLiteValue(
                        row[column],
                        to: stmt,
                        index: Int32(offset + 2),
                        transient: transient
                    ) {
                        bound = false
                        break
                    }
                }
                let stepRC = bound ? sqlite3_step(stmt) : SQLITE_MISUSE
                sqlite3_finalize(stmt)
                guard stepRC == SQLITE_DONE else {
                    let detail = db.map { String(cString: sqlite3_errmsg($0)) } ?? "unknown sqlite error"
                    log("kc snapshot restore: insert failed at \(table):\(rowid) rc=\(stepRC): \(detail)")
                    return nil
                }
                inserted += 1
            }
            return inserted
        }

        guard let main = insert(mainRows, allowedTables: mainTables, label: "main"),
              let auxiliary = insert(
                auxiliaryRows,
                allowedTables: auxiliaryTables,
                label: "auxiliary"
              ),
              main == mainRows.count,
              auxiliary == auxiliaryRows.count else {
            sqlite3_exec(db, "ROLLBACK", nil, nil, nil)
            log("kc snapshot restore: all row inserts rolled back")
            return (0, 0)
        }

        let commitRC = sqlite3_exec(db, "COMMIT", nil, nil, nil)
        guard commitRC == SQLITE_OK else {
            let detail = db.map { String(cString: sqlite3_errmsg($0)) } ?? "no database handle"
            sqlite3_exec(db, "ROLLBACK", nil, nil, nil)
            log("kc snapshot restore: COMMIT failed rc=\(commitRC): \(detail)")
            return (0, 0)
        }
        guard sqlite3_exec(db, "PRAGMA wal_checkpoint(FULL)", nil, nil, nil) == SQLITE_OK else {
            log("kc snapshot restore: committed but WAL checkpoint failed")
            return (0, 0)
        }
        sqlite3_close(db)
        db = nil
        killDaemon("securityd")
        lastKeychainAuxRestoreSucceeded = true
        log("kc snapshot restore: atomically restored main=\(main) auxiliary=\(auxiliary)")
        return (main, auxiliary)
    }

    // MARK: System dirs — capture / wipe / restore

    private struct SystemRootSpec {
        let label: String
        let root: String
        let daemon: String?
        let registeredContainer: Bool
    }

    private let fixedSystemRoots: [SystemRootSpec] = [
        SystemRootSpec(label: "splashboard", root: "/private/var/mobile/Library/SplashBoard/Snapshots", daemon: "splashboardd", registeredContainer: false),
        SystemRootSpec(label: "usernotifications", root: "/private/var/mobile/Library/UserNotifications", daemon: "usernoted", registeredContainer: false),
        SystemRootSpec(label: "pushstore", root: "/private/var/mobile/Library/SpringBoard/PushStore", daemon: "apsd", registeredContainer: false),
        SystemRootSpec(label: "safari-cookies", root: "/private/var/mobile/Library/Cookies", daemon: "cookied", registeredContainer: false),
        SystemRootSpec(label: "safari-webkit", root: "/private/var/mobile/Library/WebKit", daemon: "cookied", registeredContainer: false),
        SystemRootSpec(label: "safari-library", root: "/private/var/mobile/Library/Safari", daemon: "cookied", registeredContainer: false),
        SystemRootSpec(label: "safari-http-storages", root: "/private/var/mobile/Library/HTTPStorages", daemon: "cookied", registeredContainer: false),
        SystemRootSpec(label: "safari-safe-browsing", root: "/private/var/mobile/Library/SafariSafeBrowsing", daemon: "cookied", registeredContainer: false),
        SystemRootSpec(label: "safari-cache", root: "/private/var/mobile/Library/Caches/com.apple.mobilesafari", daemon: "cookied", registeredContainer: false),
        SystemRootSpec(label: "safari-view-service-cache", root: "/private/var/mobile/Library/Caches/com.apple.SafariViewService", daemon: "cookied", registeredContainer: false),
        SystemRootSpec(label: "webkit-networking-cache", root: "/private/var/mobile/Library/Caches/com.apple.WebKit.Networking", daemon: "cookied", registeredContainer: false),
    ]
    private let sharedWebProcessKeywords = [
        "mobilesafari", "safariviewservice", "webkit.networking", "webkit.webcontent", "cookied",
    ]

    private let safariContainerKeywords = [
        "com.apple.mobilesafari", "mobilesafari", "safariviewservice",
        "safari", "webkit", "com.apple.webapp",
    ]

    private func safariRegisteredContainers() -> [MatchedContainer] {
        var found = scanContainers(
            safariContainerKeywords,
            appIdentifiers: ["com.apple.mobilesafari", "com.apple.SafariViewService"]
        )
        var discoveryOK = lastContainerScanSucceeded

        // System groups use either MCM metadata or the identifier itself as
        // the directory name. They are outside the app/app-group families
        // covered by scanContainers.
        let systemGroupRoots = [
            "/var/containers/Shared/SystemGroup",
            "/private/var/containers/Shared/SystemGroup",
        ]
        var enumeratedSystemGroups = false
        for root in systemGroupRoots {
            guard let entries = listDir(root) else { continue }
            enumeratedSystemGroups = true
            for entry in entries {
                let path = "\(root)/\(entry)"
                let registered = readBundleID(path)
                if registered == nil,
                   containerMetadataIsAbsent(path) != true,
                   !entry.lowercased().hasPrefix("systemgroup.") {
                    discoveryOK = false
                    log("Safari system-group metadata unreadable for \(path)")
                }
                let identifier = registered ?? entry
                let lower = identifier.lowercased()
                if safariContainerKeywords.contains(where: { lower.contains($0) }) {
                    found.append(MatchedContainer(path: path, identifier: identifier, isGroup: true))
                }
            }
            break
        }
        if !enumeratedSystemGroups,
           !systemGroupRoots.allSatisfy({ pathIsAbsent($0) }) {
            discoveryOK = false
            log("Safari system-group discovery failed: roots are not absent but cannot be enumerated")
        }

        var seen = Set<String>()
        let unique = found.filter { seen.insert($0.path).inserted }
        lastSystemRootDiscoverySucceeded = discoveryOK
        return unique
    }

    private func systemLabelComponent(_ value: String) -> String {
        let normalized = value.replacingOccurrences(
            of: "[^A-Za-z0-9._-]",
            with: "_",
            options: .regularExpression
        )
        return normalized.isEmpty ? "unknown" : normalized
    }

    private func currentSystemRoots() -> [SystemRootSpec] {
        let safari = safariRegisteredContainers().map { container -> SystemRootSpec in
            let family: String
            if container.path.contains("/Shared/SystemGroup/") {
                family = "system-group"
            } else if container.path.contains("/Shared/AppGroup/") {
                family = "app-group"
            } else if container.path.contains("/PluginKitPlugin/") {
                family = "plugin"
            } else {
                family = "app"
            }
            return SystemRootSpec(
                label: "safari-container-\(family)-\(systemLabelComponent(container.identifier))",
                root: container.path,
                daemon: "cookied",
                registeredContainer: true
            )
        }
        let duplicateLabels = Dictionary(grouping: safari, by: \.label)
            .filter { $0.value.count > 1 }
            .keys
            .sorted()
        if !duplicateLabels.isEmpty {
            lastSystemRootDiscoverySucceeded = false
            log("Safari container discovery found duplicate registrations for \(duplicateLabels)")
        }
        return fixedSystemRoots + safari
    }

    private func quiesceSystemRootWriters() {
        _ = killTargetProcs(sharedWebProcessKeywords)
        for daemon in Set(fixedSystemRoots.compactMap { $0.daemon }) {
            killDaemon(daemon)
        }
    }

    private enum SystemRootAccess {
        case absent
        case accessible(String)
        // Every lookup for the root was denied by the sandbox (EPERM/EACCES):
        // the tree exists but gecko can never touch it from this process.
        // Owners treat this as a non-binding skip — the surface is simply
        // unmanaged this run.
        case denied
        case inaccessible
    }

    private func pathVariants(for path: String) -> [String] {
        var variants: [String]
        if path.hasPrefix("/private/var/") {
            variants = [String(path.dropFirst("/private".count)), path]
        } else if path.hasPrefix("/var/") {
            variants = [path, "/private" + path]
        } else {
            variants = [path]
        }
        var unique: [String] = []
        for variant in variants where !unique.contains(variant) {
            unique.append(variant)
        }
        return unique
    }

    // MARK: APN token rows (com.apple.apsd genp) — capture / sweep / restore

    private let apnAccessGroup = "com.apple.apsd"

    // APNs per-topic token rows live in the keychain under com.apple.apsd.
    // They are NOT keyword-scoped: the group is the closed set, and purging
    // it forces a fresh APNs registration on the next app launch (proven
    // on-device: the MITM'd pushToken changed after this sweep). Profiles
    // archive their own rows so a switch restores the profile's tokens —
    // accounts then never share a token on the app's backend.
    func captureAPNRows(quiesceSecurityd: Bool = true) -> [[String: Any]] {
        lastAPNCaptureSucceeded = false
        guard let dbPath = prepareKeychainAccess(writable: false) else {
            log("apn: capture failed - database and sidecars are not accessible")
            return []
        }
        if quiesceSecurityd { killDaemon("securityd") }
        var db: OpaquePointer?
        guard sqlite3_open_v2(dbPath, &db, SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX, nil) == SQLITE_OK, db != nil else {
            log("apn: capture failed - sqlite open failed")
            if db != nil { sqlite3_close(db) }
            return []
        }
        sqlite3_busy_timeout(db, 8000)
        defer { sqlite3_close(db) }
        guard sqliteQuickCheck(db, label: "apn capture") else {
            log("apn: capture failed - database integrity check failed")
            return []
        }
        guard sqlite3_exec(db, "BEGIN DEFERRED", nil, nil, nil) == SQLITE_OK else {
            log("apn: capture snapshot transaction could not start")
            return []
        }
        let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
        var stmt: OpaquePointer?
        let sql = "SELECT rowid, * FROM genp WHERE CAST(\"agrp\" AS TEXT) = ?"
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else {
            sqlite3_exec(db, "ROLLBACK", nil, nil, nil)
            log("apn: capture query failed")
            return []
        }
        sqlite3_bind_text(stmt, 1, apnAccessGroup, -1, transient)
        var rows: [[String: Any]] = []
        var ingestOK = true
        stepLoop: while true {
            let rc = sqlite3_step(stmt)
            if rc == SQLITE_DONE { break }
            guard rc == SQLITE_ROW else { ingestOK = false; break }
            let rid = sqlite3_column_int64(stmt, 0)
            var row: [String: Any] = ["_table": "genp", "_rowid": rid]
            let colCount = sqlite3_column_count(stmt)
            for i in 1..<colCount {
                guard let cn = sqlite3_column_name(stmt, i) else { continue }
                guard let value = archiveSQLiteValue(stmt, column: i) else { ingestOK = false; break stepLoop }
                row[String(cString: cn)] = value
            }
            rows.append(row)
        }
        sqlite3_finalize(stmt)
        let commitOK = sqlite3_exec(db, "COMMIT", nil, nil, nil) == SQLITE_OK
        lastAPNCaptureSucceeded = ingestOK && commitOK
        if !commitOK { log("apn: capture snapshot transaction could not finish") }
        log("apn: captured \(rows.count) token row(s)")
        return rows
    }

    // Delete every com.apple.apsd genp row (purge-only semantics: next
    // registration mints fresh tokens). One transaction, residual-verified.
    @discardableResult
    func sweepAPNRows() -> Int {
        lastAPNSweepSucceeded = false
        guard let dbPath = prepareKeychainAccess(writable: true) else {
            log("apn: sweep failed - database and sidecars are not accessible")
            return 0
        }
        killDaemon("securityd")
        var db: OpaquePointer?
        guard sqlite3_open_v2(dbPath, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX, nil) == SQLITE_OK, db != nil else {
            log("apn: sweep failed - sqlite open failed")
            if db != nil { sqlite3_close(db) }
            return 0
        }
        sqlite3_busy_timeout(db, 8000)
        defer {
            if db != nil {
                sqlite3_exec(db, "PRAGMA wal_checkpoint(FULL)", nil, nil, nil)
                sqlite3_close(db)
            }
        }
        guard sqliteQuickCheck(db, label: "apn sweep") else {
            log("apn: sweep refused - database integrity check failed")
            return 0
        }
        guard sqlite3_exec(db, "BEGIN IMMEDIATE", nil, nil, nil) == SQLITE_OK else {
            log("apn: sweep transaction could not start")
            return 0
        }
        let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
        var deleted = 0
        var stmt: OpaquePointer?
        if sqlite3_prepare_v2(db, "DELETE FROM genp WHERE CAST(\"agrp\" AS TEXT) = ?", -1, &stmt, nil) == SQLITE_OK, let stmt {
            sqlite3_bind_text(stmt, 1, apnAccessGroup, -1, transient)
            sqlite3_step(stmt)
            deleted = Int(sqlite3_changes(db))
            sqlite3_finalize(stmt)
        }
        var residual = -1
        if sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM genp WHERE CAST(\"agrp\" AS TEXT) = ?", -1, &stmt, nil) == SQLITE_OK, let stmt {
            sqlite3_bind_text(stmt, 1, apnAccessGroup, -1, transient)
            if sqlite3_step(stmt) == SQLITE_ROW { residual = Int(sqlite3_column_int64(stmt, 0)) }
            sqlite3_finalize(stmt)
        }
        if residual != 0 {
            sqlite3_exec(db, "ROLLBACK", nil, nil, nil)
            log("apn: sweep rolled back - residual \(residual)")
            return 0
        }
        guard sqlite3_exec(db, "COMMIT", nil, nil, nil) == SQLITE_OK else {
            sqlite3_exec(db, "ROLLBACK", nil, nil, nil)
            log("apn: sweep commit failed")
            return 0
        }
        lastAPNSweepSucceeded = true
        log("apn: swept \(deleted) token row(s)")
        if deleted > 0 {
            // NOTE: apsd's in-RAM registry still holds the old tokens until
            // its next restart. Do not open a per-surface launchd session here;
            // the workflow's shared protected-daemon batch runs after every
            // store mutation and exit-proves the old apsd instance there.
            log("apn: apsd restart deferred to the shared protected-daemon batch")
        }
        return deleted
    }

    // Purge the live rows, then insert the archived rows under one
    // transaction: every activation = purge current + restore own. Exact
    // rowid is preferred (persistent identity); on a collision with a row
    // created after the archive, the row is inserted under a fresh rowid —
    // apsd resolves items by agrp/acct, not by DB rowid.
    func restoreAPNRows(_ rows: [[String: Any]], reloadRegistry: Bool = true) -> Int {
        lastAPNRestoreSucceeded = true
        guard !rows.isEmpty else { return 0 }
        guard let dbPath = prepareKeychainAccess(writable: true) else {
            lastAPNRestoreSucceeded = false
            return 0
        }
        killDaemon("securityd")
        var db: OpaquePointer?
        guard sqlite3_open_v2(dbPath, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX, nil) == SQLITE_OK, db != nil else {
            lastAPNRestoreSucceeded = false
            return 0
        }
        sqlite3_busy_timeout(db, 8000)
        defer {
            if db != nil {
                sqlite3_exec(db, "PRAGMA wal_checkpoint(FULL)", nil, nil, nil)
                sqlite3_close(db)
            }
        }
        guard sqliteQuickCheck(db, label: "apn restore") else {
            log("apn: restore refused - database integrity check failed")
            return 0
        }
        let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
        guard sqlite3_exec(db, "BEGIN IMMEDIATE", nil, nil, nil) == SQLITE_OK else {
            log("apn: restore transaction could not start")
            return 0
        }
        var purgeStmt: OpaquePointer?
        if sqlite3_prepare_v2(db, "DELETE FROM genp WHERE CAST(\"agrp\" AS TEXT) = ?", -1, &purgeStmt, nil) == SQLITE_OK, let purgeStmt {
            sqlite3_bind_text(purgeStmt, 1, apnAccessGroup, -1, transient)
            sqlite3_step(purgeStmt)
            sqlite3_finalize(purgeStmt)
        } else {
            sqlite3_exec(db, "ROLLBACK", nil, nil, nil)
            log("apn: restore purge failed")
            lastAPNRestoreSucceeded = false
            return 0
        }
        guard let liveColumns = sqliteColumns(db, table: "genp") else {
            sqlite3_exec(db, "ROLLBACK", nil, nil, nil)
            log("apn: genp columns unavailable")
            lastAPNRestoreSucceeded = false
            return 0
        }
        var restored = 0
        var failed = false
        var seen = Set<String>()
        for row in rows {
            guard let rowid = archivedInt64(row["_rowid"]),
                  seen.insert("genp:\(rowid)").inserted else {
                failed = true
                break
            }
            let dataCols = row.keys.filter { $0 != "_table" && $0 != "_rowid" && $0 != "rowid" }.sorted()
            guard !dataCols.isEmpty, Set(dataCols).isSubset(of: liveColumns) else {
                failed = true
                break
            }
            var collisionStmt: OpaquePointer?
            var useRowid = true
            if sqlite3_prepare_v2(db, "SELECT 1 FROM genp WHERE rowid = ? LIMIT 1", -1, &collisionStmt, nil) == SQLITE_OK, let collisionStmt {
                sqlite3_bind_int64(collisionStmt, 1, rowid)
                if sqlite3_step(collisionStmt) == SQLITE_ROW { useRowid = false }
                sqlite3_finalize(collisionStmt)
            }
            let cols = useRowid ? (["rowid"] + dataCols) : dataCols
            let placeholders = cols.map { _ in "?" }.joined(separator: ", ")
            let colNames = cols.map { "\"\($0)\"" }.joined(separator: ", ")
            let sql = "INSERT INTO genp (\(colNames)) VALUES (\(placeholders))"
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else {
                failed = true
                break
            }
            var bindOK = true
            for (i, col) in cols.enumerated() {
                let idx = Int32(i + 1)
                if col == "rowid" {
                    if sqlite3_bind_int64(stmt, idx, rowid) != SQLITE_OK { bindOK = false }
                    continue
                }
                if !bindArchivedSQLiteValue(row[col], to: stmt, index: idx, transient: transient) {
                    bindOK = false
                    break
                }
            }
            if bindOK, sqlite3_step(stmt) == SQLITE_DONE {
                restored += 1
                if !useRowid { log("apn: rowid \(rowid) collided; row restored under a fresh rowid") }
            } else {
                failed = true
            }
            sqlite3_finalize(stmt)
            if failed { break }
        }
        if failed || restored != rows.count {
            sqlite3_exec(db, "ROLLBACK", nil, nil, nil)
            log("apn: restore rolled back (\(restored)/\(rows.count) staged)")
            lastAPNRestoreSucceeded = false
            return 0
        }
        guard sqlite3_exec(db, "COMMIT", nil, nil, nil) == SQLITE_OK else {
            sqlite3_exec(db, "ROLLBACK", nil, nil, nil)
            log("apn: restore commit failed")
            lastAPNRestoreSucceeded = false
            return 0
        }
        guard sqlite3_exec(db, "PRAGMA wal_checkpoint(FULL)", nil, nil, nil) == SQLITE_OK else {
            log("apn: restore committed but WAL checkpoint failed")
            lastAPNRestoreSucceeded = false
            return 0
        }
        // ---- readback verification ----
        // The transaction proves the writes staged; this proves they persisted
        // and are queryable. Every archived row's UUID must be present exactly
        // once under the apsd group — UUIDs are the stable identity across
        // the rowid remap that collision fallbacks perform. Fail-closed: a
        // row without an archived UUID counts as unverified.
        var verifiedRows = 0
        for row in rows {
            // The archived UUID is a type-tagged dict ({"type": ..., "value": ...}),
            // not a plain String — decode and bind it exactly as the INSERT did,
            // so the comparison is storage-class-correct. A NULL/missing UUID
            // binds NULL and never matches (fail-closed, as documented).
            guard let archivedUUID = row["UUID"] else { continue }
            var vStmt: OpaquePointer?
            if sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM genp WHERE CAST(\"agrp\" AS TEXT) = ? AND \"UUID\" = ?", -1, &vStmt, nil) == SQLITE_OK, let vStmt {
                sqlite3_bind_text(vStmt, 1, apnAccessGroup, -1, transient)
                if bindArchivedSQLiteValue(archivedUUID, to: vStmt, index: 2, transient: transient),
                   sqlite3_step(vStmt) == SQLITE_ROW,
                   sqlite3_column_int64(vStmt, 0) == 1 {
                    verifiedRows += 1
                }
                sqlite3_finalize(vStmt)
            }
        }
        lastAPNRestoreSucceeded = (verifiedRows == rows.count)
        if lastAPNRestoreSucceeded {
            log("verify apn restore: PASS (\(verifiedRows)/\(rows.count) rows, UUIDs matched)")
        } else {
            log("verify apn restore: FAIL (\(verifiedRows)/\(rows.count) rows matched)")
        }
        sqlite3_close(db)
        db = nil
        killDaemon("securityd")
        // apsd loads its token registry from the keychain at daemon startup
        // and never re-reads it per registration (proven: rows hold
        // cdat==mdat across weeks of launches, yet a restored row was never
        // served to a live apsd). Restarting apsd AFTER the rows are
        // committed is what makes the restore take effect — without it the
        // app's next registration misses in apsd's RAM registry, hits APNs,
        // and mints a brand-new token, orphaning the restored rows.
        // Best-effort by design: the DB restore is 100% verified above
        // (UUID readback), so a failed registry reload must NOT fail the
        // switch — it degrades to fresh-registration semantics and
        // self-heals at apsd's next natural restart. Reported via
        // lastAPNRegistryReloaded for the result card, never as an error.
        lastAPNRegistryReloaded = false
        if !reloadRegistry {
            log("apn: apsd reload deferred to the shared protected-daemon batch")
        } else if RemoteCall.launchdRemoteCallRequiresReboot() {
            log("apn: apsd reload skipped — launchd quarantined (reboot pending); registry will load restored rows at apsd's next natural restart")
        } else if mgr.reloadDaemonForCache("apsd") {
            lastAPNRegistryReloaded = true
            log("apn: apsd restarted — registry loaded the restored rows")
        } else {
            log("apn: apsd reload FAILED — registry stale; next registration mints fresh (rows remain verified in DB)")
        }
        log("apn: restored \(restored)/\(rows.count) token row(s)")
        return restored
    }

    private func resolveSystemRoot(_ root: String) -> SystemRootAccess {
        var existing: [String] = []
        var lookupFailed = false
        var allFailuresDenied = true
        for candidate in pathVariants(for: root) {
            var st = stat()
            if stat(candidate, &st) == 0 {
                existing.append(candidate)
                if (try? fm.contentsOfDirectory(atPath: candidate)) != nil {
                    if candidate != root { log("system root alias: \(root) -> \(candidate)") }
                    return .accessible(candidate)
                }
            } else {
                let code = errno
                if code != ENOENT && code != ENOTDIR {
                    lookupFailed = true
                    if code != EPERM && code != EACCES { allFailuresDenied = false }
                    // stat itself can be denied even though the vnode exists.
                    // Give VFS one chance, then preserve the failure as
                    // inaccessible rather than misreporting a clean absence.
                    if vfs_make_accessible(candidate, true) == 0,
                       stat(candidate, &st) == 0 {
                        existing.append(candidate)
                        if (try? fm.contentsOfDirectory(atPath: candidate)) != nil {
                            if candidate != root { log("system root alias: \(root) -> \(candidate)") }
                            return .accessible(candidate)
                        }
                    }
                }
            }
        }
        for candidate in existing {
            guard vfs_make_accessible(candidate, true) == 0,
                  (try? fm.contentsOfDirectory(atPath: candidate)) != nil else { continue }
            if candidate != root { log("system root alias: \(root) -> \(candidate)") }
            return .accessible(candidate)
        }
        if existing.isEmpty && !lookupFailed { return .absent }
        if existing.isEmpty && lookupFailed && allFailuresDenied { return .denied }
        return .inaccessible
    }

    private func matchedSystemEntries(root: String, keywords: [String]) -> [String]? {
        // These stores contain opaque filenames and aggregate databases.
        // Attribution by bundle substring leaves cross-profile state behind,
        // so profiles snapshot and reset the complete registered roots.
        _ = keywords
        return listDir(root)
    }

    // Copies every item into <archive>/<label>/. The destructive half is
    // optional so captureState can remain a true read-only snapshot operation.
    @discardableResult
    func captureAndWipeSystemDirs(_ keywords: [String], archive: String?, removeAfterCapture: Bool = true) -> Int {
        lastSystemOperationSucceeded = true
        quiesceSystemRootWriters()
        var captured = 0
        let specs = currentSystemRoots()
        guard lastSystemRootDiscoverySucceeded else {
            lastSystemOperationSucceeded = false
            log("system capture/reset refused: Safari container discovery was incomplete")
            return 0
        }
        for spec in specs {
            let root: String
            switch resolveSystemRoot(spec.root) {
            case .absent:
                if let archive {
                    do {
                        // An empty directory is an explicit "absent/empty at
                        // capture" marker. If the store appears later, restore
                        // must wipe it instead of confusing this profile with a
                        // legacy archive that never covered the surface.
                        try fm.createDirectory(
                            atPath: "\(archive)/\(spec.label)",
                            withIntermediateDirectories: true
                        )
                    } catch {
                        lastSystemOperationSucceeded = false
                        log("\(spec.label): absence marker create failed: \(error.localizedDescription)")
                    }
                }
                log("\(spec.label): system root is absent")
                continue
            case .denied:
                log("\(spec.label): DENIED (sandbox) — non-binding, not archived")
                continue
            case .inaccessible:
                lastSystemOperationSucceeded = false
                log("\(spec.label): existing system root is inaccessible")
                continue
            case .accessible(let resolvedRoot):
                root = resolvedRoot
            }
            if let archive {
                do {
                    try fm.createDirectory(
                        atPath: "\(archive)/\(spec.label)",
                        withIntermediateDirectories: true
                    )
                } catch {
                    lastSystemOperationSucceeded = false
                    log("\(spec.label): archive root create failed: \(error.localizedDescription)")
                    continue
                }
            }
            if spec.registeredContainer {
                if let archive {
                    lastCopyFailed = []
                    _ = copyContainerPayload(
                        src: root,
                        dst: "\(archive)/\(spec.label)"
                    )
                    if lastCopyFailed.isEmpty {
                        captured += listDir("\(archive)/\(spec.label)")?.count ?? 0
                        log("\(spec.label): captured registered Safari container payload")
                    } else {
                        lastSystemOperationSucceeded = false
                        log("\(spec.label): registered Safari container capture failed")
                    }
                }
                if removeAfterCapture {
                    let removed = wipeContainer(root)
                    let residual = payloadEntryCount(root)
                    if archive == nil { captured += removed }
                    if residual != 0 {
                        lastSystemOperationSucceeded = false
                        log("verify \(spec.label): FAIL (\(residual) payload item(s) remain)")
                    } else {
                        log("verify \(spec.label): PASS (registration retained, payload empty)")
                    }
                }
                continue
            }
            guard let matches = matchedSystemEntries(root: root, keywords: keywords) else {
                lastSystemOperationSucceeded = false
                log("\(spec.label): system root became unreadable before capture")
                continue
            }
            for m in matches {
                let src = "\(root)/\(m)"
                if let archive {
                    let dst = "\(archive)/\(spec.label)/\(m)"
                    let n = copyTree(src: src, dst: dst)
                    log("\(spec.label): captured \(m) (\(n) item(s))")
                    var dstSt = stat()
                    if lstat(dst, &dstSt) == 0, lastCopyFailed.isEmpty {
                        captured += 1
                    } else {
                        lastSystemOperationSucceeded = false
                    }
                }
                if removeAfterCapture {
                    let removed = removeItem(src)
                    if !removed { lastSystemOperationSucceeded = false }
                    if archive == nil, removed { captured += 1 }
                    log("\(spec.label): \(removed ? "removed" : "REMOVE FAILED") \(m)")
                }
            }
            if removeAfterCapture {
                if let remaining = matchedSystemEntries(root: root, keywords: keywords) {
                    let leftover = remaining.count
                    if leftover != 0 { lastSystemOperationSucceeded = false }
                    log("verify \(spec.label): \(leftover == 0 ? "PASS" : "FAIL (\(leftover) remain)")")
                } else {
                    lastSystemOperationSucceeded = false
                    log("verify \(spec.label): FAIL (root unreadable)")
                }
            }
        }
        if removeAfterCapture { quiesceSystemRootWriters() }
        return captured
    }

    @discardableResult
    func restoreSystemDirs(archive: String) -> Int {
        lastSystemOperationSucceeded = true
        quiesceSystemRootWriters()
        var restored = 0
        let specs = currentSystemRoots()
        guard lastSystemRootDiscoverySucceeded else {
            lastSystemOperationSucceeded = false
            log("system restore refused: Safari container discovery was incomplete")
            return 0
        }
        let knownLabels = Set(specs.map(\.label))
        guard let archiveLabels = listDir(archive) else {
            lastSystemOperationSucceeded = false
            log("system restore archive root is unreadable")
            return 0
        }
        let archivedLabels = Set(archiveLabels)
        let missingDestinations = archivedLabels.subtracting(knownLabels)
        if !missingDestinations.isEmpty {
            lastSystemOperationSucceeded = false
            log("system restore: registered destinations missing for \(missingDestinations.sorted())")
        }
        for spec in specs {
            let src = "\(archive)/\(spec.label)"
            var sourceStatus = stat()
            if lstat(src, &sourceStatus) != 0 {
                let code = errno
                guard code == ENOENT || code == ENOTDIR else {
                    lastSystemOperationSucceeded = false
                    log("\(spec.label): archive lookup failed errno=\(code)")
                    continue
                }
                // A Safari/WebKit container may be registered after the
                // profile was captured. It has no state in this profile and
                // therefore must be empty rather than inheriting the previous
                // live profile's payload.
                if spec.registeredContainer {
                    _ = wipeContainer(spec.root)
                    if payloadEntryCount(spec.root) != 0 {
                        lastSystemOperationSucceeded = false
                        log("\(spec.label): unarchived registered container could not be reset")
                    }
                }
                continue
            }
            guard let items = listDir(src) else {
                lastSystemOperationSucceeded = false
                continue
            }
            let root: String
            switch resolveSystemRoot(spec.root) {
            case .absent where items.isEmpty:
                log("\(spec.label): empty archive matches absent restore root")
                continue
            case .absent:
                lastSystemOperationSucceeded = false
                log("\(spec.label): restore root is absent")
                continue
            case .denied:
                log("\(spec.label): live root DENIED (sandbox) — restore skipped, non-binding")
                continue
            case .inaccessible:
                lastSystemOperationSucceeded = false
                log("\(spec.label): restore root is inaccessible")
                continue
            case .accessible(let resolvedRoot):
                root = resolvedRoot
            }
            if spec.registeredContainer {
                _ = wipeContainer(root)
                guard payloadEntryCount(root) == 0 else {
                    lastSystemOperationSucceeded = false
                    log("\(spec.label): registered-container pre-restore wipe left payload")
                    continue
                }
                lastCopyFailed = []
                _ = copyContainerPayload(src: src, dst: root)
                if lastCopyFailed.isEmpty {
                    restored += items.count
                    log("\(spec.label): restored registered Safari container payload")
                } else {
                    lastSystemOperationSucceeded = false
                    log("\(spec.label): registered Safari container restore failed")
                }
                continue
            }
            guard let liveItems = listDir(root) else {
                lastSystemOperationSucceeded = false
                log("\(spec.label): restore destination could not be enumerated")
                continue
            }
            for liveItem in liveItems {
                if !removeItem("\(root)/\(liveItem)") {
                    lastSystemOperationSucceeded = false
                    log("\(spec.label): pre-restore clean failed for \(liveItem)")
                }
            }
            if let residual = listDir(root), !residual.isEmpty {
                lastSystemOperationSucceeded = false
                log("\(spec.label): pre-restore clean left \(residual.count) item(s)")
                continue
            }
            for item in items {
                let dst = "\(root)/\(item)"
                _ = removeItem(dst) // belt: destination must not pre-exist
                let n = copyTree(src: "\(src)/\(item)", dst: dst)
                if n >= 0, lastCopyFailed.isEmpty {
                    var st = stat()
                    if lstat(dst, &st) == 0 {
                        restored += 1
                        log("\(spec.label): restored \(item)")
                    } else {
                        lastSystemOperationSucceeded = false
                        log("\(spec.label): restore FAILED \(item)")
                    }
                } else {
                    lastSystemOperationSucceeded = false
                    log("\(spec.label): restore FAILED \(item) (copy left \(lastCopyFailed.count) unresolved item(s))")
                }
            }
        }
        quiesceSystemRootWriters()
        return restored
    }

    // MARK: Safari cookies — capture / drop / merge-back

    private let cookiesDir = "/private/var/mobile/Library/Cookies"
    private var cookiesPath: String { "\(cookiesDir)/Cookies.binarycookies" }

    // MARK: - Install fingerprint (birth times + iTunesMetadata)
    //
    // The nuke stamps every surviving directory's APFS birth time; profiles
    // own the same surface twice over. Capture records the exact birth/mtime
    // of every directory that survives a wipe (container roots, skeleton
    // dirs, registration plists, bundle container roots, emptied system store
    // roots) and archives iTunesMetadata.plist — the one fingerprint file in
    // the bundle container, which is otherwise never archived. Restore replays
    // the recorded values exactly: a restored identity keeps its own install
    // moment instead of inheriting the switch time. Keys are identifier-based
    // (same "app:<id>"/"group:<id>" shape the container payload uses), so
    // archives stay applicable across reinstalls.

    private let fingerprintSkeletonDirs = ["Documents", "Library", "tmp", "SystemData"]

    // MCM's registration plists are owned by installd and refuse setattrlist
    // even after a sandbox grant from Gecko. They are not user-visible content
    // or account state, so a non-replayable metadata timestamp must not abort
    // an otherwise fully verified profile save/switch.
    private func isOptionalFingerprintTimestamp(_ key: String) -> Bool {
        key.hasSuffix("|reg") || key.hasSuffix("|reg2")
    }

    private func fingerprintContainerSubpaths(_ container: String) -> [(String, String)] {
        var out: [(String, String)] = []
        for d in fingerprintSkeletonDirs {
            out.append(("d:\(d)", "\(container)/\(d)"))
        }
        out.append(("reg", "\(container)/.com.apple.mobile_container_manager.metadata.plist"))
        out.append(("regdir", "\(container)/.com.apple.mobile_container_manager"))
        out.append(("reg2", "\(container)/.com.apple.mobile_container_manager/metadata.plist"))
        return out
    }

    // Bundle container dir per bundle ID for the scope's apps. Identifier
    // resolution mirrors the nuke's fingerprint phase: Info.plist walk over
    // the Bundle/Application family; remaining roots are path aliases.
    private func bundleContainerPaths(for bundleIdentifiers: Set<String>) -> [String: String] {
        var out: [String: String] = [:]
        let wanted = Set(bundleIdentifiers.map { $0.lowercased() })
        for root in ["/private/var/containers/Bundle/Application",
                     "/var/containers/Bundle/Application"] {
            guard let uuids = listDir(root) else { continue }
            var enumeratedAny = false
            for uuid in uuids {
                let containerDir = "\(root)/\(uuid)"
                guard let entries = listDir(containerDir),
                      let appName = entries.first(where: { $0.hasSuffix(".app") }) else { continue }
                let infoPath = "\(containerDir)/\(appName)/Info.plist"
                var info = NSDictionary(contentsOfFile: infoPath)
                if info == nil {
                    _ = vfs_make_accessible(infoPath, false)
                    info = NSDictionary(contentsOfFile: infoPath)
                }
                guard let bid = (info?["CFBundleIdentifier"] as? String)?.lowercased(),
                      wanted.contains(bid) else { continue }
                enumeratedAny = true
                if out[bid] == nil { out[bid] = containerDir }
            }
            if enumeratedAny { break }
        }
        return out
    }

    // Records the fingerprint surface into the archive: timestamps.json plus
    // itunesmetadata/<bundle>.plist for every bundle whose file exists. Must
    // run before manifest creation so both hash into the archive.
    private func captureInstallFingerprint(
        dir: String, matched: [MatchedContainer], bundleIdentifiers: Set<String>
    ) -> (captured: Int, ok: Bool) {
        var stamps: [[String: Any]] = []
        func record(_ key: String, _ path: String) {
            var st = stat()
            guard lstat(path, &st) == 0 else { return }
            stamps.append([
                "key": key,
                "bs": Int64(st.st_birthtimespec.tv_sec),
                "bns": Int64(st.st_birthtimespec.tv_nsec),
                "ms": Int64(st.st_mtimespec.tv_sec),
                "mns": Int64(st.st_mtimespec.tv_nsec),
            ])
        }
        for mc in matched {
            let base = "\(mc.isGroup ? "group" : "app"):\(mc.identifier)"
            record(base, mc.path)
            for (suffix, path) in fingerprintContainerSubpaths(mc.path) {
                record("\(base)|\(suffix)", path)
            }
        }
        var itunesArchived = 0
        for (bid, containerDir) in bundleContainerPaths(for: bundleIdentifiers).sorted(by: { $0.key < $1.key }) {
            record("bundle:\(bid)", containerDir)
            let metaPath = "\(containerDir)/iTunesMetadata.plist"
            record("bundle:\(bid)|itunes", metaPath)
            var st = stat()
            guard lstat(metaPath, &st) == 0 else { continue }
            var data = fm.contents(atPath: metaPath)
            if data == nil {
                _ = vfs_make_accessible(metaPath, false)
                data = fm.contents(atPath: metaPath)
            }
            guard let data else {
                log("fingerprint: iTunesMetadata unreadable for \(bid)")
                return (stamps.count, false)
            }
            do {
                try fm.createDirectory(atPath: "\(dir)/itunesmetadata", withIntermediateDirectories: true)
                try data.write(to: URL(fileURLWithPath: "\(dir)/itunesmetadata/\(bid).plist"), options: .atomic)
                itunesArchived += 1
            } catch {
                log("fingerprint: iTunesMetadata archive write failed for \(bid): \(error.localizedDescription)")
                return (stamps.count, false)
            }
        }
        for spec in currentSystemRoots() {
            if case .accessible(let path) = resolveSystemRoot(spec.root) {
                record("system:\(spec.label)", path)
            }
        }
        guard writeJSONArray(stamps, to: "\(dir)/timestamps.json") else {
            return (stamps.count, false)
        }
        log("fingerprint: \(stamps.count) timestamp(s) recorded, \(itunesArchived) iTunesMetadata file(s) archived")
        return (stamps.count, true)
    }

    // Replays the captured fingerprint onto the CURRENT allocation. Container
    // paths resolve through the same identifier keys the payload restore
    // uses, bundle containers through a fresh Info.plist walk, system roots
    // through the live spec set. Must run after every content write
    // (container copy, registration rebasing, system restore) so nothing
    // rewrites the stamps afterwards. Legacy archives without timestamps.json
    // skip cleanly and degrade to restore-moment dates.
    private func restoreInstallFingerprint(
        dir: String,
        currentByKey: [String: MatchedContainer],
        bundleIdentifiers: Set<String>
    ) -> (stamped: Int, failed: Int, skipped: Bool) {
        let tsPath = "\(dir)/timestamps.json"
        guard fm.fileExists(atPath: tsPath) else {
            log("fingerprint: no timestamp archive (legacy profile) — dates stay at restore moment")
            return (0, 0, true)
        }
        guard let data = fm.contents(atPath: tsPath),
              let rawStamps = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] else {
            log("fingerprint: timestamps.json is unreadable")
            return (0, 1, false)
        }
        var stampsByKey: [String: (bs: Int64, bns: Int64, ms: Int64, mns: Int64)] = [:]
        for entry in rawStamps {
            guard let key = entry["key"] as? String,
                  let bs = archivedInt64(entry["bs"]), let bns = archivedInt64(entry["bns"]),
                  let ms = archivedInt64(entry["ms"]), let mns = archivedInt64(entry["mns"]) else { continue }
            stampsByKey[key] = (bs, bns, ms, mns)
        }

        let bundleDirs = bundleContainerPaths(for: bundleIdentifiers)
        var systemRootsByKey: [String: String] = [:]
        for spec in currentSystemRoots() {
            if case .accessible(let path) = resolveSystemRoot(spec.root) {
                systemRootsByKey["system:\(spec.label)"] = path
            }
        }

        func livePath(forKey key: String) -> String? {
            if key.hasPrefix("system:") { return systemRootsByKey[key] }
            let parts = key.split(separator: "|", maxSplits: 1).map(String.init)
            let base = parts[0]
            let suffix = parts.count > 1 ? parts[1] : nil
            if base.hasPrefix("bundle:") {
                guard let dirPath = bundleDirs[String(base.dropFirst("bundle:".count))] else { return nil }
                if suffix == nil { return dirPath }
                if suffix == "itunes" { return "\(dirPath)/iTunesMetadata.plist" }
                return nil
            }
            guard let mc = currentByKey[base] else { return nil }
            if suffix == nil { return mc.path }
            for (s, path) in fingerprintContainerSubpaths(mc.path) where s == suffix { return path }
            return nil
        }

        // iTunesMetadata symmetry FIRST, so the one-stamp-pass covers the
        // rewritten file too: archived copy returns (fresh bytes), an archive
        // captured without one removes the live file.
        var itunesHandled = 0
        var failed = 0
        for (bid, containerDir) in bundleDirs {
            let archivedPath = "\(dir)/itunesmetadata/\(bid).plist"
            let metaPath = "\(containerDir)/iTunesMetadata.plist"
            var st = stat()
            let liveExists = lstat(metaPath, &st) == 0
            if fm.fileExists(atPath: archivedPath) {
                guard let data = fm.contents(atPath: archivedPath) else {
                    log("fingerprint: archived iTunesMetadata unreadable for \(bid)")
                    failed += 1
                    continue
                }
                if liveExists && !deleteLiveITunesMetadata(metaPath, containerDir: containerDir) {
                    failed += 1
                    continue
                }
                _ = vfs_make_accessible(containerDir, true)
                do {
                    try data.write(to: URL(fileURLWithPath: metaPath), options: .atomic)
                    itunesHandled += 1
                } catch {
                    log("fingerprint: iTunesMetadata write failed for \(bid): \(error.localizedDescription)")
                    failed += 1
                }
            } else if liveExists {
                if deleteLiveITunesMetadata(metaPath, containerDir: containerDir) {
                    itunesHandled += 1
                } else {
                    log("fingerprint: live iTunesMetadata could not be removed for \(bid)")
                    failed += 1
                }
            }
        }

        var stamped = 0
        for (key, times) in stampsByKey {
            let optional = isOptionalFingerprintTimestamp(key)
            guard let path = livePath(forKey: key) else {
                if optional { continue }
                log("fingerprint: no live destination for \(key)")
                failed += 1
                continue
            }
            var st = stat()
            guard lstat(path, &st) == 0 else { continue } // absent in this allocation
            let rc = vfs_set_file_times(path, times.bs, times.bns, times.ms, times.mns)
            var after = stat()
            if rc == 0, lstat(path, &after) == 0,
               Int64(after.st_birthtimespec.tv_sec) == times.bs,
               Int64(after.st_mtimespec.tv_sec) == times.ms {
                stamped += 1
            } else if optional {
                log("fingerprint: optional MCM metadata timestamp not replayed for \(path) (rc=\(rc), non-binding)")
            } else {
                failed += 1
                log("[GE-FP-002] fingerprint: stamp FAILED for \(path) (rc=\(rc))")
            }
        }
        log("fingerprint: \(stamped) timestamp(s) replayed, \(itunesHandled) iTunesMetadata file(s) handled, \(failed) failure(s)")
        return (stamped, failed, false)
    }

    // The save's destructive reset must match the nuke's leave-clean promise:
    // stamp the surviving surfaces fresh (jittered, fabricated install) and
    // remove iTunesMetadata so the saved identity's Apple-ID fingerprint
    // leaves the device with everything else.
    private func rotateLiveInstallFingerprint(
        matched: [MatchedContainer], bundleIdentifiers: Set<String>
    ) -> (set: Int, failed: Int) {
        let now = Int64(Date().timeIntervalSince1970)
        var setCount = 0
        var failedCount = 0
        func stamp(_ path: String) {
            var st = stat()
            guard lstat(path, &st) == 0 else { return }
            let rc = vfs_set_creation_time(path, now)
            var after = stat()
            if rc == 0, lstat(path, &after) == 0,
               abs(Int64(after.st_birthtimespec.tv_sec) - now) <= 1 {
                setCount += 1
            } else {
                failedCount += 1
                log("[GE-FP-001] fingerprint: fresh stamp FAILED for \(path) (rc=\(rc))")
            }
        }
        for mc in matched {
            stamp(mc.path)
            for (suffix, path) in fingerprintContainerSubpaths(mc.path) {
                if suffix == "reg" || suffix == "reg2" { continue }
                stamp(path)
            }
        }
        for (bid, containerDir) in bundleContainerPaths(for: bundleIdentifiers) {
            stamp(containerDir)
            let metaPath = "\(containerDir)/iTunesMetadata.plist"
            var st = stat()
            if lstat(metaPath, &st) == 0 {
                if deleteLiveITunesMetadata(metaPath, containerDir: containerDir) {
                    log("fingerprint: iTunesMetadata deleted for \(bid)")
                } else {
                    failedCount += 1
                    log("fingerprint: iTunesMetadata delete FAILED for \(bid)")
                }
            }
        }
        for spec in currentSystemRoots() {
            if case .accessible(let path) = resolveSystemRoot(spec.root) { stamp(path) }
        }
        log("fingerprint: fresh-stamped \(setCount) entr(yes), \(failedCount) failed")
        return (setCount, failedCount)
    }

    // Same escalation the nuke's iTunesMetadata deletion uses: unlink rights
    // live on the installd-owned parent, and the file can carry UF_IMMUTABLE.
    private func deleteLiveITunesMetadata(_ metaPath: String, containerDir: String) -> Bool {
        _ = vfs_make_accessible(containerDir, true)
        _ = vfs_make_accessible(metaPath, true)
        chflags(metaPath, 0)
        guard removeItem(metaPath) else { return false }
        var st = stat()
        return lstat(metaPath, &st) != 0
    }

    private func writeJSONArray(_ value: [[String: Any]], to path: String) -> Bool {
        do {
            try fm.createDirectory(
                atPath: (path as NSString).deletingLastPathComponent,
                withIntermediateDirectories: true
            )
            let data = try JSONSerialization.data(withJSONObject: value, options: [.prettyPrinted, .sortedKeys])
            try data.write(to: URL(fileURLWithPath: path), options: .atomic)
            return true
        } catch {
            log("json: write failed at \(path): \(error.localizedDescription)")
            return false
        }
    }

    private func atomicallyReplaceFile(
        at path: String,
        contents: Data,
        preserving originalMetadata: stat? = nil
    ) -> Bool {
        let temporary = "\(path).gecko-\(UUID().uuidString)"
        defer { try? fm.removeItem(atPath: temporary) }
        guard fm.createFile(atPath: temporary, contents: contents) else { return false }
        do {
            let handle = try FileHandle(forWritingTo: URL(fileURLWithPath: temporary))
            try handle.synchronize()
            try handle.close()
        } catch {
            log("atomic write: temporary sync failed at \(temporary): \(error.localizedDescription)")
            return false
        }
        var fallbackMetadata = stat()
        let metadata: stat?
        if let originalMetadata {
            metadata = originalMetadata
        } else if lstat(path, &fallbackMetadata) == 0 {
            metadata = fallbackMetadata
        } else {
            metadata = nil
        }
        if let metadata {
            guard chmod(temporary, metadata.st_mode & 0o7777) == 0,
                  chown(temporary, metadata.st_uid, metadata.st_gid) == 0 else {
                log("atomic write: could not preserve mode/owner for \(path)")
                return false
            }
        }
        guard rename(temporary, path) == 0 else {
            log("atomic write: rename failed at \(path), errno=\(errno)")
            return false
        }
        if let metadata, chflags(path, metadata.st_flags) != 0 {
            log("atomic write: could not preserve BSD flags for \(path), errno=\(errno)")
            return false
        }
        return true
    }

    @discardableResult
    func captureAndDropCookies(_ keywords: [String], archive: String?, dropAfterCapture: Bool = true) -> Int {
        lastCookieOperationSucceeded = true
        var st = stat()
        if stat(cookiesPath, &st) != 0 {
            let code = errno
            if code == ENOENT || code == ENOTDIR {
                if let archive, !writeJSONArray([], to: "\(archive)/cookies.json") {
                    lastCookieOperationSucceeded = false
                }
                log("cookies: shared jar is absent — nothing to do")
                return 0
            }
            _ = vfs_make_accessible(cookiesDir, true)
            _ = vfs_make_accessible(cookiesPath, true)
            guard stat(cookiesPath, &st) == 0 else {
                lastCookieOperationSucceeded = false
                log("cookies: jar lookup failed errno=\(errno); not treated as absence")
                return 0
            }
        }
        guard vfs_make_accessible(cookiesDir, true) == 0,
              vfs_make_accessible(cookiesPath, true) == 0 else {
            lastCookieOperationSucceeded = false
            log("cookies: VFS access failed; live jar left untouched")
            return 0
        }
        guard let data = fm.contents(atPath: cookiesPath),
              let jar = ProfileCookieJar(data: data) else {
            lastCookieOperationSucceeded = false
            log("cookies: jar unreadable/unparseable — left untouched")
            return 0
        }
        let matches = jar.records.filter { rec in
            let d = rec.domain.lowercased()
            return keywords.contains(where: { d.contains($0) })
        }
        if let archive {
            let payload: [[String: Any]] = matches.map {
                ["domain": $0.domain, "raw": Data($0.raw).base64EncodedString()]
            }
            if !writeJSONArray(payload, to: "\(archive)/cookies.json") {
                lastCookieOperationSucceeded = false
                return 0
            }
        }
        if matches.isEmpty {
            log("cookies: 0 target record(s) — jar clean")
            return 0
        }
        if !dropAfterCapture {
            log("cookies: captured \(matches.count) target record(s), live jar left intact")
            return matches.count
        }
        let kept = jar.records.filter { rec in
            let d = rec.domain.lowercased()
            return !keywords.contains(where: { d.contains($0) })
        }.map { $0.raw }
        let rebuilt = ProfileCookieJar.build(records: kept)
        guard atomicallyReplaceFile(
            at: cookiesPath,
            contents: rebuilt,
            preserving: st
        ) else {
            lastCookieOperationSucceeded = false
            log("cookies: rewrite FAILED")
            return 0
        }
        // verify
        var residual = 0
        if let check = fm.contents(atPath: cookiesPath), let jar2 = ProfileCookieJar(data: check) {
            residual = jar2.records.filter { rec in
                let d = rec.domain.lowercased()
                return keywords.contains(where: { d.contains($0) })
            }.count
        } else {
            lastCookieOperationSucceeded = false
        }
        if residual != 0 { lastCookieOperationSucceeded = false }
        log("verify cookies: \(residual == 0 ? "PASS (\(matches.count) dropped)" : "FAIL (\(residual) remain)")")
        return matches.count
    }

    @discardableResult
    func restoreCookies(archive: String, keywords: [String]) -> Int {
        lastCookieOperationSucceeded = true
        let path = "\(archive)/cookies.json"
        guard let jd = try? Data(contentsOf: URL(fileURLWithPath: path)),
              let payload = try? JSONSerialization.jsonObject(with: jd) as? [[String: String]] else {
            lastCookieOperationSucceeded = false
            return 0
        }
        if payload.isEmpty { return 0 }
        var archived: [(domain: String, raw: [UInt8])] = []
        for e in payload {
            guard let domain = e["domain"], let b64 = e["raw"], let data = Data(base64Encoded: b64) else {
                lastCookieOperationSucceeded = false
                return 0
            }
            archived.append((domain, [UInt8](data)))
        }
        var originalMetadata: stat?
        var cookieStatus = stat()
        if lstat(cookiesPath, &cookieStatus) == 0 {
            originalMetadata = cookieStatus
        }
        guard vfs_make_accessible(cookiesDir, true) == 0 else {
            lastCookieOperationSucceeded = false
            return 0
        }
        var existing: [ProfileCookieJar.Record] = []
        if fm.fileExists(atPath: cookiesPath) {
            guard let data = fm.contents(atPath: cookiesPath), let jar = ProfileCookieJar(data: data) else {
                lastCookieOperationSucceeded = false
                log("cookies: existing jar is corrupt; merge-back refused")
                return 0
            }
            existing = jar.records
        }
        // drop live records colliding with archived domains, then append
        let archivedDomains = Set(archived.map { $0.domain.lowercased() })
        var kept = existing.filter { !archivedDomains.contains($0.domain.lowercased()) }.map { $0.raw }
        let expectedPreservedRecords = kept
        kept.append(contentsOf: archived.map { $0.raw })
        let rebuilt = ProfileCookieJar.build(records: kept)
        guard atomicallyReplaceFile(
            at: cookiesPath,
            contents: rebuilt,
            preserving: originalMetadata
        ) else {
            lastCookieOperationSucceeded = false
            log("cookies: merge-back FAILED")
            return 0
        }
        // Verify the full raw-record multiset. Several session cookies can
        // share one domain; a domain-only comparison is a false positive.
        var restoredRecords: [[UInt8]] = []
        var preservedRecords: [[UInt8]] = []
        if let check = fm.contents(atPath: cookiesPath), let jar2 = ProfileCookieJar(data: check) {
            restoredRecords = jar2.records
                .filter { archivedDomains.contains($0.domain.lowercased()) }
                .map { $0.raw }
            preservedRecords = jar2.records
                .filter { !archivedDomains.contains($0.domain.lowercased()) }
                .map { $0.raw }
        } else {
            lastCookieOperationSucceeded = false
            return 0
        }
        func counts(_ records: [[UInt8]]) -> [Data: Int] {
            var result: [Data: Int] = [:]
            for record in records { result[Data(record), default: 0] += 1 }
            return result
        }
        let ok = counts(restoredRecords) == counts(archived.map { $0.raw })
            && counts(preservedRecords) == counts(expectedPreservedRecords)
        lastCookieOperationSucceeded = ok
        log("verify cookies restore: \(ok ? "PASS (\(archived.count) exact records)" : "FAIL (raw-record mismatch)")")
        return ok ? archived.count : 0
    }

    // MARK: TCC — capture / delete / restore

    private let tccPath = "/private/var/mobile/Library/TCC/TCC.db"

    // Read the archived row shape from an already-open SQLite database. The
    // caller owns the database and transaction. Used for both the VFS fallback
    // and a byte-exact snapshot materialized from tccd's own process.
    private func tccReadRows(_ db: OpaquePointer?, keywords: [String]) -> [[String: Any]]? {
        guard let db else { return nil }
        guard sqlite3_exec(db, "BEGIN DEFERRED", nil, nil, nil) == SQLITE_OK else {
            log("tcc: capture snapshot transaction could not start")
            return nil
        }
        let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
        var rows: [[String: Any]] = []
        var seen = Set<String>()
        var failed = false
        for table in ["access", "clientversions"] {
            guard sqliteTableExists(db, name: table) else { continue }
            for keyword in keywords {
                let sql = "SELECT rowid, * FROM \"\(table)\" WHERE CAST(\"client\" AS TEXT) LIKE ? COLLATE NOCASE"
                var stmt: OpaquePointer?
                guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else {
                    failed = true
                    continue
                }
                guard sqlite3_bind_text(stmt, 1, "%\(keyword)%", -1, transient) == SQLITE_OK else {
                    sqlite3_finalize(stmt)
                    failed = true
                    continue
                }
                while true {
                    let rc = sqlite3_step(stmt)
                    if rc == SQLITE_DONE { break }
                    guard rc == SQLITE_ROW else {
                        failed = true
                        break
                    }
                    let rowid = sqlite3_column_int64(stmt, 0)
                    let key = "\(table):\(rowid)"
                    if !seen.insert(key).inserted { continue }
                    var row: [String: Any] = ["_table": table, "_rowid": rowid]
                    let colCount = sqlite3_column_count(stmt)
                    for i in 1..<colCount {
                        guard let cn = sqlite3_column_name(stmt, i) else { continue }
                        let colName = String(cString: cn)
                        guard let value = archiveSQLiteValue(stmt, column: i) else {
                            failed = true
                            break
                        }
                        row[colName] = value
                    }
                    if failed { break }
                    rows.append(row)
                }
                sqlite3_finalize(stmt)
            }
        }
        let committed = !failed && sqlite3_exec(db, "COMMIT", nil, nil, nil) == SQLITE_OK
        if !committed { sqlite3_exec(db, "ROLLBACK", nil, nil, nil) }
        if !committed { log("tcc: capture snapshot transaction failed") }
        return committed ? rows : nil
    }

    // Primary capture path. tccd owns TCC.db, so a read-only snapshot through
    // its RemoteCall context is reliable even when Gecko's sandbox cannot stat
    // the protected TCC directory. The same primitive already powers the TCC
    // Dump tool. We materialize the byte-exact database/WAL/SHM copy in our
    // own temporary directory and query it with SQLite there.
    private func tccCaptureRowsFromTCCDSnapshot(_ keywords: [String]) -> [[String: Any]]? {
        var snapshot = rc_tcc_db_snapshot()
        defer { rc_tcc_db_snapshot_free(&snapshot) }
        guard snapshot.status == Int32(RC_TCC_PROBE_OK) else {
            log("tcc: tccd snapshot unavailable status=\(snapshot.status) pid=\(snapshot.target_pid) cleanup=\(snapshot.cleanup_rc)")
            return nil
        }
        if snapshot.db_file_status == Int32(RC_TCC_FILE_ABSENT) {
            log("tcc: tccd reports TCC.db is absent")
            return []
        }
        guard snapshot.db_file_status == Int32(RC_TCC_FILE_OK),
              snapshot.db_bytes > 0,
              let mainBytes = snapshot.db_data else {
            log("[GE-TCC-001] tcc: tccd snapshot has no usable main image (status=\(snapshot.db_file_status) errno=\(snapshot.db_errno))")
            return nil
        }

        let workDir = fm.temporaryDirectory.appendingPathComponent("gecko-tcc-\(UUID().uuidString)", isDirectory: true)
        do {
            try fm.createDirectory(at: workDir, withIntermediateDirectories: true)
            defer { try? fm.removeItem(at: workDir) }
            let mainURL = workDir.appendingPathComponent("TCC.db")
            try Data(bytes: mainBytes, count: Int(snapshot.db_bytes)).write(to: mainURL, options: .atomic)
            if snapshot.wal_file_status == Int32(RC_TCC_FILE_OK),
               snapshot.wal_bytes > 0, let walBytes = snapshot.wal_data {
                try Data(bytes: walBytes, count: Int(snapshot.wal_bytes)).write(
                    to: workDir.appendingPathComponent("TCC.db-wal"), options: .atomic
                )
            }
            if snapshot.shm_file_status == Int32(RC_TCC_FILE_OK),
               snapshot.shm_bytes > 0, let shmBytes = snapshot.shm_data {
                try Data(bytes: shmBytes, count: Int(snapshot.shm_bytes)).write(
                    to: workDir.appendingPathComponent("TCC.db-shm"), options: .atomic
                )
            }

            var db: OpaquePointer?
            guard sqlite3_open_v2(mainURL.path, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX, nil) == SQLITE_OK,
                  let db else {
                if db != nil { sqlite3_close_v2(db) }
                log("[GE-TCC-001] tcc: local tccd snapshot could not be opened")
                return nil
            }
            defer { sqlite3_close_v2(db) }
            sqlite3_busy_timeout(db, 8000)
            guard sqlite3_exec(db, "PRAGMA wal_checkpoint(TRUNCATE)", nil, nil, nil) == SQLITE_OK else {
                log("tcc: local tccd snapshot WAL merge failed")
                return nil
            }
            guard sqliteQuickCheck(db, label: "tcc tccd snapshot") else { return nil }
            guard let rows = tccReadRows(db, keywords: keywords) else { return nil }
            log("tcc: tccd read-only snapshot captured \(rows.count) matching row(s)")
            return rows
        } catch {
            log("tcc: tccd snapshot materialization failed: \(error.localizedDescription)")
            return nil
        }
    }

    // Fallback for older environments where the tccd session is unavailable.
    // VFS must run BEFORE stat/open: TCC.db is sandbox-protected and a raw
    // stat() returns EPERM (errno=1), which previously aborted every save
    // before VFS had a chance to issue the sandbox/vnode grants.
    private func tccCaptureRowsViaVFS(_ keywords: [String]) -> [[String: Any]] {
        lastTCCOperationSucceeded = false
        guard vfs_make_accessible(tccPath, false) == 0 else {
            log("tcc: VFS read access failed for TCC.db errno=\(errno)")
            return []
        }
        var st = stat()
        guard stat(tccPath, &st) == 0 else {
            let code = errno
            if code == ENOENT || code == ENOTDIR {
                lastTCCOperationSucceeded = true
                log("tcc: TCC.db is absent")
            } else {
                log("tcc: TCC.db lookup failed after VFS read access errno=\(code); not treated as absence")
            }
            return []
        }
        var db: OpaquePointer?
        guard sqlite3_open_v2(tccPath, &db, SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX, nil) == SQLITE_OK, db != nil else {
            log("tcc: VFS fallback could not open TCC.db errno=\(errno)")
            return []
        }
        sqlite3_busy_timeout(db, 8000)
        defer { sqlite3_close(db) }
        guard sqliteQuickCheck(db, label: "tcc capture") else { return [] }
        guard let rows = tccReadRows(db, keywords: keywords) else { return [] }
        lastTCCOperationSucceeded = true
        return rows
    }

    private func tccCaptureRows(_ keywords: [String]) -> [[String: Any]] {
        lastTCCOperationSucceeded = false
        if let rows = tccCaptureRowsFromTCCDSnapshot(keywords) {
            lastTCCOperationSucceeded = true
            return rows
        }
        log("tcc: tccd snapshot unavailable; trying VFS read fallback")
        return tccCaptureRowsViaVFS(keywords)
    }

    private func tccSQLIdentifier(_ name: String) -> String {
        "\"" + name.replacingOccurrences(of: "\"", with: "\"\"") + "\""
    }

    // Serialize the exact archived SQLite value as a SQL literal. Blobs are
    // emitted as hex so arbitrary bytes (csreq etc.) survive untouched.
    private func tccSQLValue(_ value: Any?) -> String? {
        guard let encoded = normalizedArchivedSQLiteValue(value),
              let type = encoded[archivedSQLiteTypeKey] as? String else { return nil }
        switch type {
        case "null":
            return "NULL"
        case "integer":
            guard let raw = encoded[archivedSQLiteValueKey] as? String,
                  let integer = Int64(raw) else { return nil }
            return String(integer)
        case "float":
            guard let raw = encoded[archivedSQLiteValueKey] as? String,
                  let bits = UInt64(raw) else { return nil }
            let doubleValue = Double(bitPattern: bits)
            guard doubleValue.isFinite else { return nil }
            return String(format: "%.17g", doubleValue)
        case "text":
            guard let string = encoded[archivedSQLiteValueKey] as? String,
                  !string.utf8.contains(0) else { return nil }
            return "'" + string.replacingOccurrences(of: "'", with: "''") + "'"
        case "blob":
            guard let raw = encoded[archivedSQLiteValueKey] as? String,
                  let data = Data(base64Encoded: raw) else { return nil }
            return "X'" + data.map { String(format: "%02x", $0) }.joined() + "'"
        default:
            return nil
        }
    }

    // Primary restore path. The INSERTs execute inside tccd, so a sandbox or
    // inode-permission failure in Gecko's process cannot block the restore.
    // The whole set is one explicit transaction; the per-row literals preserve
    // the archived rowids and SQLite storage classes/types.
    private func restoreTCCRowsViaTCCDSQL(_ rows: [[String: Any]]) -> Int? {
        guard !rows.isEmpty else { return 0 }
        var statements = ["BEGIN IMMEDIATE;"]
        var seen = Set<String>()
        for row in rows {
            guard let table = row["_table"] as? String,
                  ["access", "clientversions"].contains(table),
                  let rowid = archivedInt64(row["_rowid"]),
                  seen.insert("\(table):\(rowid)").inserted else {
                log("tcc: tccd SQL restore rejected malformed row identity")
                return nil
            }
            let cols = row.keys.filter { $0 != "_table" && $0 != "_rowid" && $0 != "rowid" }.sorted()
            guard !cols.isEmpty else {
                log("tcc: tccd SQL restore rejected row with no columns")
                return nil
            }
            var literals = [String(rowid)]
            for col in cols {
                guard let literal = tccSQLValue(row[col]) else {
                    log("tcc: tccd SQL restore could not encode column '\(col)'; using VFS fallback")
                    return nil
                }
                literals.append(literal)
            }
            let names = (["rowid"] + cols).map { tccSQLIdentifier($0) }.joined(separator: ", ")
            statements.append("INSERT INTO \(tccSQLIdentifier(table)) (\(names)) VALUES (\(literals.joined(separator: ", ")));")
        }
        statements.append("COMMIT;")
        let rc = rc_tcc_exec_sql(statements.joined(separator: "\n"))
        if rc == 0 { return rows.count }
        log("tcc: tccd SQL restore failed rc=\(rc); trying VFS fallback")
        return nil
    }

    @discardableResult
    func captureAndResetTCC(_ keywords: [String], archive: String?, resetAfterCapture: Bool = true) -> Int {
        if ProfileEngine.tccHandlingDisabled {
            lastTCCOperationSucceeded = true
            log("tcc: handling disabled for now — capture/reset skipped (non-binding)")
            return 0
        }
        lastTCCOperationSucceeded = false
        lastTCCResetPassed = false
        lastTCCResetPostDeleteRows = nil
        // Always capture BEFORE any reset. The previous code reset first via
        // tccd and returned without archiving; conversely its read-only save
        // path ran a raw stat(TCC.db) before VFS and failed with EPERM. Going
        // through the read-only tccd snapshot fixes both directions.
        let rows = tccCaptureRows(keywords)
        guard lastTCCOperationSucceeded else {
            log("[GE-TCC-001] tcc: capture failed; destructive reset refused")
            return 0
        }
        if let archive, !writeJSONArray(rows, to: "\(archive)/tcc.json") {
            lastTCCOperationSucceeded = false
            return 0
        }
        if !resetAfterCapture {
            log("tcc: captured \(rows.count) row(s), live database left intact")
            return rows.count
        }

        // Primary destructive path: execute the DELETE inside tccd's own
        // process context, where TCC.db is writable without patching its inode.
        if !keywords.isEmpty {
            let patterns = keywords.filter { !$0.isEmpty }
            if !patterns.isEmpty {
                log("tcc: resetting via tccd RemoteCall (\(patterns.count) pattern(s))")
                let clauses = patterns
                    .map { $0.replacingOccurrences(of: "'", with: "''") }
                    .map { "client LIKE '%\($0)%'" }
                    .joined(separator: " OR ")
                // tccd's SQL schema only has the access table on this iOS 18.1
                // release. Deleting clientversions unconditionally made the
                // whole sqlite3_exec return SQLITE_ERROR (rc=1) even though
                // the access DELETE had already committed. Keep the primary
                // statement to access, matching the proven TCC reset path.
                // The VFS fallback below still conditionally handles both
                // tables where the schema provides them.
                let sql = "DELETE FROM access WHERE \(clauses);"
                let rc = rc_tcc_exec_sql(sql)
                if rc == 0 {
                    lastTCCOperationSucceeded = true
                    lastTCCResetPassed = true
                    // Prove the DELETE immediately, while the original tccd
                    // session is still alive and settled. The final check runs
                    // only after the daemon batch has replaced tccd; attempting
                    // RemoteCall into that fresh process was the source of a
                    // false GE-TCC-004 failure on r8.
                    let residual = tccCaptureRows(keywords)
                    if lastTCCOperationSucceeded {
                        lastTCCResetPostDeleteRows = residual.count
                        if !residual.isEmpty {
                            lastTCCResetPassed = false
                            lastTCCOperationSucceeded = false
                            log("[GE-TCC-004] tcc: reset via tccd RemoteCall returned rc0 but \(residual.count) row(s) remain")
                            return 0
                        }
                        log("tcc: reset via tccd RemoteCall PASS (\(rows.count) row(s) archived); immediate snapshot confirms 0 residual")
                    } else {
                        // DELETE itself returned rc0. The immediate read-only
                        // proof was unavailable (for example tccd was already
                        // replaced), so accept the authoritative SQL result
                        // and skip the post-restart read instead of failing a
                        // successful reset on an unsafe RemoteCall attach.
                        lastTCCOperationSucceeded = true
                        lastTCCResetPostDeleteRows = nil
                        log("tcc: reset via tccd RemoteCall PASS (\(rows.count) row(s) archived); immediate re-read unavailable, SQL rc0 accepted")
                    }
                    return rows.count
                }
                if rc > 0 {
                    log("[GE-TCC-003] tcc: tccd RemoteCall SQLite error rc=\(rc)")
                    lastTCCOperationSucceeded = false
                    return 0
                }
                log("tcc: tccd RemoteCall session failed rc=\(rc) — falling back to VFS access")
            }
        }

        // Legacy fallback: grant access through VFS BEFORE stat/open. TCC.db
        // is sandbox-protected and raw stat() returns EPERM without this.
        guard vfs_make_accessible(tccPath, true) == 0 else {
            lastTCCOperationSucceeded = false
            log("tcc: VFS write access failed for TCC.db errno=\(errno)")
            return 0
        }
        var st = stat()
        guard stat(tccPath, &st) == 0 else {
            lastTCCOperationSucceeded = false
            log("tcc: TCC.db lookup failed after VFS write access errno=\(errno)")
            return 0
        }
        killDaemon("tccd")
        killDaemon("locationd")
        var db: OpaquePointer?
        guard sqlite3_open_v2(tccPath, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX, nil) == SQLITE_OK, db != nil else {
            lastTCCOperationSucceeded = false
            return 0
        }
        sqlite3_busy_timeout(db, 8000)
        defer { sqlite3_close(db) }
        guard sqliteQuickCheck(db, label: "tcc reset") else {
            lastTCCOperationSucceeded = false
            return 0
        }
        let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
        guard sqlite3_exec(db, "BEGIN IMMEDIATE", nil, nil, nil) == SQLITE_OK else {
            lastTCCOperationSucceeded = false
            return 0
        }
        var total: Int32 = 0
        var failed = false
        for table in ["access", "clientversions"] {
            guard sqliteTableExists(db, name: table) else { continue }
            for keyword in keywords {
                let sql = "DELETE FROM \"\(table)\" WHERE CAST(\"client\" AS TEXT) LIKE ? COLLATE NOCASE"
                var stmt: OpaquePointer?
                guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else {
                    failed = true
                    continue
                }
                if sqlite3_bind_text(stmt, 1, "%\(keyword)%", -1, transient) == SQLITE_OK,
                   sqlite3_step(stmt) == SQLITE_DONE {
                    total += sqlite3_changes(db)
                } else { failed = true }
                sqlite3_finalize(stmt)
            }
        }
        if failed {
            sqlite3_exec(db, "ROLLBACK", nil, nil, nil)
            lastTCCOperationSucceeded = false
            return 0
        }
        guard sqlite3_exec(db, "COMMIT", nil, nil, nil) == SQLITE_OK,
              sqlite3_exec(db, "PRAGMA wal_checkpoint(TRUNCATE)", nil, nil, nil) == SQLITE_OK else {
            sqlite3_exec(db, "ROLLBACK", nil, nil, nil)
            lastTCCOperationSucceeded = false
            return 0
        }
        // verify
        var residual: Int32 = 0
        for table in ["access", "clientversions"] where sqliteTableExists(db, name: table) {
            for keyword in keywords {
                var stmt: OpaquePointer?
                let sql = "SELECT COUNT(*) FROM \"\(table)\" WHERE CAST(\"client\" AS TEXT) LIKE ? COLLATE NOCASE"
                guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else {
                    lastTCCOperationSucceeded = false
                    return 0
                }
                guard sqlite3_bind_text(stmt, 1, "%\(keyword)%", -1, transient) == SQLITE_OK,
                      sqlite3_step(stmt) == SQLITE_ROW else {
                    sqlite3_finalize(stmt)
                    lastTCCOperationSucceeded = false
                    return 0
                }
                residual += sqlite3_column_int(stmt, 0)
                sqlite3_finalize(stmt)
            }
        }
        lastTCCOperationSucceeded = residual == 0
        lastTCCResetPassed = lastTCCOperationSucceeded
        lastTCCResetPostDeleteRows = lastTCCResetPassed ? Int(residual) : nil
        log("verify tcc: \(residual == 0 ? "PASS (\(total) deleted)" : "FAIL (\(residual) remain)")")
        return rows.count
    }

    @discardableResult
    func restoreTCC(archive: String, keywords: [String]) -> Int {
        if ProfileEngine.tccHandlingDisabled {
            lastTCCOperationSucceeded = true
            log("tcc: handling disabled for now — restore skipped (non-binding)")
            return 0
        }
        lastTCCOperationSucceeded = true
        let path = "\(archive)/tcc.json"
        guard let jd = try? Data(contentsOf: URL(fileURLWithPath: path)),
              let rows = try? JSONSerialization.jsonObject(with: jd) as? [[String: Any]] else {
            lastTCCOperationSucceeded = false
            return 0
        }
        if rows.isEmpty {
            let live = tccCaptureRows(keywords)
            lastTCCOperationSucceeded = lastTCCOperationSucceeded && live.isEmpty
            return 0
        }
        func canonical(_ values: [[String: Any]]) -> [Data]? {
            var encoded: [Data] = []
            for value in values {
                guard let data = canonicalKeychainRow(value) else { return nil }
                encoded.append(data)
            }
            return encoded.sorted { $0.lexicographicallyPrecedes($1) }
        }

        // Primary path: restore inside tccd's own context. This is the same
        // process that owns TCC.db and performs the reset, so it works even
        // though a raw stat/open from Gecko returns EPERM.
        if let remoteRestored = restoreTCCRowsViaTCCDSQL(rows) {
            let actual = tccCaptureRows(keywords)
            let exact = lastTCCOperationSucceeded && canonical(rows) == canonical(actual)
            lastTCCOperationSucceeded = exact
            log("tcc: tccd SQL restored \(remoteRestored)/\(rows.count) row(s), exact verification \(exact ? "PASS" : "FAIL")")
            return exact ? remoteRestored : 0
        }

        // VFS fallback: grant access BEFORE stat/open. TCC.db normally denies
        // raw stat() with EPERM from Gecko's sandbox.
        lastTCCOperationSucceeded = true
        guard vfs_make_accessible(tccPath, true) == 0 else {
            lastTCCOperationSucceeded = false
            log("tcc: VFS write access failed for restore errno=\(errno)")
            return 0
        }
        var st = stat()
        guard stat(tccPath, &st) == 0 else {
            lastTCCOperationSucceeded = false
            log("tcc: TCC.db lookup failed for restore after VFS access errno=\(errno)")
            return 0
        }
        killDaemon("tccd")
        killDaemon("locationd")
        var db: OpaquePointer?
        guard sqlite3_open_v2(tccPath, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX, nil) == SQLITE_OK, db != nil else {
            lastTCCOperationSucceeded = false
            return 0
        }
        sqlite3_busy_timeout(db, 8000)
        defer {
            if db != nil { sqlite3_close(db) }
        }
        guard sqliteQuickCheck(db, label: "tcc restore") else {
            lastTCCOperationSucceeded = false
            return 0
        }
        let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
        guard sqlite3_exec(db, "BEGIN IMMEDIATE", nil, nil, nil) == SQLITE_OK else {
            lastTCCOperationSucceeded = false
            return 0
        }
        var restored = 0
        var failed = false
        var seen = Set<String>()
        for row in rows {
            guard let table = row["_table"] as? String,
                  ["access", "clientversions"].contains(table),
                  let rowid = archivedInt64(row["_rowid"]),
                  seen.insert("\(table):\(rowid)").inserted,
                  let liveColumns = sqliteColumns(db, table: table) else {
                failed = true
                break
            }
            let cols = row.keys.filter { $0 != "_table" && $0 != "_rowid" && $0 != "rowid" }.sorted()
            guard !cols.isEmpty, Set(cols).isSubset(of: liveColumns) else {
                failed = true
                break
            }
            let placeholders = Array(repeating: "?", count: cols.count + 1).joined(separator: ", ")
            let colNames = (["rowid"] + cols).map { "\"\($0)\"" }.joined(separator: ", ")
            let sql = "INSERT INTO \"\(table)\" (\(colNames)) VALUES (\(placeholders))"
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK,
                  let stmt,
                  sqlite3_bind_int64(stmt, 1, rowid) == SQLITE_OK else {
                if stmt != nil { sqlite3_finalize(stmt) }
                failed = true
                break
            }
            for (i, col) in cols.enumerated() {
                let idx = Int32(i + 2)
                // every column binds verbatim from the capture — including
                // sync: rows that were synced restore synced (iCloud
                // propagates), rows that were local stay local
                if !bindArchivedSQLiteValue(row[col], to: stmt, index: idx, transient: transient) {
                    failed = true
                    break
                }
            }
            if !failed, sqlite3_step(stmt) == SQLITE_DONE {
                restored += 1
            } else {
                failed = true
            }
            sqlite3_finalize(stmt)
            if failed { break }
        }
        if failed || restored != rows.count {
            sqlite3_exec(db, "ROLLBACK", nil, nil, nil)
            lastTCCOperationSucceeded = false
            return 0
        }
        guard sqlite3_exec(db, "COMMIT", nil, nil, nil) == SQLITE_OK,
              sqlite3_exec(db, "PRAGMA wal_checkpoint(TRUNCATE)", nil, nil, nil) == SQLITE_OK else {
            sqlite3_exec(db, "ROLLBACK", nil, nil, nil)
            lastTCCOperationSucceeded = false
            return 0
        }
        sqlite3_close(db)
        db = nil
        killDaemon("tccd")
        usleep(100_000)
        let actual = tccCaptureRows(keywords)
        let exact = lastTCCOperationSucceeded && canonical(rows) == canonical(actual)
        lastTCCOperationSucceeded = exact
        log("tcc: restored \(restored)/\(rows.count) row(s), exact verification \(exact ? "PASS" : "FAIL")")
        return exact ? restored : 0
    }

    // MARK: IDFV / IDFA (LSD identifiers store)

    private let lsdCandidates = [
        "/private/var/db/lsd/com.apple.lsdidentifiers.plist",
        "/private/var/mobile/Library/com.apple.lsdidentifiers.plist",
        "/private/var/mobile/Library/Preferences/com.apple.lsdidentifiers.plist",
        "/private/var/containers/Shared/SystemGroup/com.apple.lsdidentifiers.plist",
    ]
    private let lsdSystemGroupIdentifier = "systemgroup.com.apple.lsdidentifiers"

    // iOS 15+: resolve the UUID-backed lsdidentifiers system group through its
    // authoritative MCM registration metadata. If any metadata is unreadable,
    // no registration matches, or a resolved store is unreadable, retain the
    // exhaustive scan. Every readable legacy candidate/alias is also returned.
    private func identifierStorePaths() -> [String]? {
        var out = Set<String>()
        let root = "/private/var/containers/Shared/SystemGroup"

        func pathIsDefinitelyAbsent(_ path: String) -> Bool {
            var status = stat()
            if lstat(path, &status) == 0 { return false }
            return errno == ENOENT || errno == ENOTDIR
        }

        _ = vfs_make_accessible(root, false)
        let directories: [String]
        if let listed = listDir(root) {
            directories = listed.sorted()
        } else if pathIsDefinitelyAbsent(root) {
            directories = []
        } else {
            log("idfv: SystemGroup root exists but cannot be enumerated")
            return nil
        }

        var storeLookupFailed = false

        @discardableResult
        func appendReadableStore(_ path: String, logPrefix: String) -> Bool {
            if out.contains(path) { return true }
            if NSDictionary(contentsOfFile: path) != nil {
                out.insert(path)
                log("idfv:   HIT  \(logPrefix)\(path)")
                return true
            }
            // Optional legacy paths that POSIX proves absent do not need an
            // exploit-backed walk. Permission failures still get VFS access.
            if pathIsDefinitelyAbsent(path) { return false }
            _ = vfs_make_accessible((path as NSString).deletingLastPathComponent, false)
            _ = vfs_make_accessible(path, false)
            guard NSDictionary(contentsOfFile: path) != nil else {
                // An existing candidate that cannot be decoded/read is not the
                // same as an optional path that does not exist. Continuing via
                // another alias would leave an identity store unmodified.
                if !pathIsDefinitelyAbsent(path) {
                    storeLookupFailed = true
                    log("idfv: existing candidate store is unreadable or malformed: \(path)")
                }
                return false
            }
            out.insert(path)
            log("idfv:   HIT  \(logPrefix)\(path)")
            return true
        }

        var metadataComplete = true
        var matchingContainers = 0
        var readableMatches = 0
        for directory in directories {
            let container = "\(root)/\(directory)"
            let identifier: String?
            if directory.lowercased().hasPrefix("systemgroup.") {
                identifier = directory
            } else {
                identifier = readBundleID(container)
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
            log("idfv: direct SystemGroup resolution unavailable (\(reason)); exhaustive fallback across \(directories.count) group dir(s)")
            for directory in directories {
                let path = "\(root)/\(directory)/Library/Caches/com.apple.lsdidentifiers.plist"
                _ = appendReadableStore(path, logPrefix: "fallback ")
            }
        } else {
            log("idfv: direct SystemGroup resolution -> \(readableMatches) readable registered store(s); exhaustive fallback not needed")
        }

        for configuredPath in lsdCandidates {
            for path in pathVariants(for: configuredPath) {
                _ = appendReadableStore(path, logPrefix: "legacy ")
            }
        }
        guard !storeLookupFailed else {
            log("idfv: store discovery failed because an existing candidate was unreadable")
            return nil
        }
        let result = out.sorted()
        log("idfv: store discovery -> \(result.count) readable store(s)")
        return result
    }

    private func mutablePropertyListDictionary(at path: String) -> NSMutableDictionary? {
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: path)),
              let dictionary = try? PropertyListSerialization.propertyList(
                from: data,
                options: .mutableContainersAndLeaves,
                format: nil
              ) as? NSMutableDictionary else { return nil }
        return dictionary
    }

    // Prove the exact primary write path used by gecko_overwritefile without
    // truncating or changing file contents. The VFS calls remain best-effort:
    // they issue sandbox grants and widen inode permissions when name-cache
    // resolution works, but a DataVault/name-cache miss is not a false failure
    // when a native non-truncating writable open proves access directly.
    private func reserveWritableRegularFileAccess(_ path: String) -> Bool {
        let parent = (path as NSString).deletingLastPathComponent
        let parentVFSRC = mgr.vfsready ? vfs_make_accessible(parent, false) : -1
        let fileVFSRC = mgr.vfsready ? vfs_make_accessible(path, true) : -1

        var pathStatus = stat()
        let exactPathIsRegular = lstat(path, &pathStatus) == 0
            && (pathStatus.st_mode & S_IFMT) == S_IFREG

        var nativeWriterReady = false
        var nativeOpenErrno: Int32 = 0
        if mgr.sbxready {
            let fd = open(path, O_WRONLY | O_CLOEXEC | O_NOFOLLOW)
            if fd >= 0 {
                var openedStatus = stat()
                nativeWriterReady = fstat(fd, &openedStatus) == 0
                    && (openedStatus.st_mode & S_IFMT) == S_IFREG
                close(fd)
            } else {
                nativeOpenErrno = errno
            }
        }

        // Match gecko_overwritefile's actual fallback route. A native open must
        // only certify the primary writer while the sandbox escape is active;
        // otherwise require a ready VFS writer and exact successful vnode patch.
        let vfsWriterReady = mgr.vfsready
            && fileVFSRC == 0
            && exactPathIsRegular
        guard nativeWriterReady || vfsWriterReady else {
            log("writable preflight: no usable writer for \(path) errno=\(nativeOpenErrno) (sbx=\(mgr.sbxready) vfs=\(mgr.vfsready) parentVFS=\(parentVFSRC) fileVFS=\(fileVFSRC) regular=\(exactPathIsRegular))")
            return false
        }
        if nativeWriterReady && fileVFSRC != 0 {
            log("writable preflight: native writable-open proof accepted after VFS name-cache miss: \(path)")
        } else if !nativeWriterReady {
            log("writable preflight: VFS writer proof accepted for \(path)")
        }
        return true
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

    // Vendor dicts nest under top-level "LSVendors" on iOS 15+; legacy builds
    // keep them at the top level. Resolve whichever shape the store uses.
    private func vendorMap(from dict: NSDictionary) -> NSDictionary {
        (dict["LSVendors"] as? NSDictionary) ?? dict
    }

    // Capture this target's LSVendorIdentifier entries (vendor keys matched
    // by keyword + LSApplications bundle ids). Session tokens bind to these —
    // a profile without them restores everything but the anchor. IDFA is NOT
    // captured: ATT denied means apps only see zeros, so it stays untouched.
    func captureIdentifiers(_ keywords: [String]) -> [String: String] {
        guard mgr.beginIDFVTransaction() else { return [:] }
        defer { mgr.endIDFVTransaction() }
        return captureIdentifiersTransaction(keywords)
    }

    private func captureIdentifiersTransaction(_ keywords: [String]) -> [String: String] {
        var out: [String: String] = [:]
        guard let stores = identifierStorePaths() else {
            log("idfv: filesystem identifier store discovery failed")
            return out
        }
        guard !stores.isEmpty else {
            log("idfv: no filesystem identifier store available on this iOS build")
            return out
        }

        for path in stores {
            guard let dict = NSDictionary(contentsOfFile: path) else {
                log("idfv: capture failed because store became unreadable at \(path)")
                return [:]
            }
            for (key, val) in vendorMap(from: dict) {
                guard let sub = val as? NSDictionary,
                      let value = sub["LSVendorIdentifier"] as? String,
                      identifierVendorMatches(key: String(describing: key), sub: sub, keywords: keywords) else {
                    continue
                }
                let archiveKey = "vendor:\(key)"
                if let existing = out[archiveKey],
                   existing.caseInsensitiveCompare(value) != .orderedSame {
                    log("idfv: conflicting values for \(archiveKey) across identifier stores")
                    return [:]
                }
                out[archiveKey] = value
            }
        }
        // IDFA deliberately not captured: ATT denied means apps only see zeros —
        // the real value never leaves the device, so leave it as-is.
        let vendorCount = out.keys.filter { $0.hasPrefix("vendor:") }.count
        log("idfv: captured \(vendorCount) target vendor id(s) across \(stores.count) store(s)")
        return out
    }

    private struct IdentifierApplyResult {
        let identifiersOK: Bool
        let gestaltRuntimeReady: Bool
        let additionalDaemons: [String: Bool]
        let requiresReboot: Bool
        let batchRan: Bool
    }

    // Write identifiers back (profile restore) or rotate them fresh (save).
    // Writes the SAME values to EVERY discovered store (Shared/SystemGroup +
    // legacy) — a stale copy left anywhere can resurrect the old identity.
    // Reloads lsd (and optionally MobileGestaltHelper) once, then verifies every
    // store by readback after the shared settling interval.
    @discardableResult
    func applyIdentifiers(_ values: [String: String]) -> Bool {
        return applyIdentifiers(values, expectedGestalt: nil, additionalDaemons: []).identifiersOK
    }

    private func applyIdentifiers(
        _ values: [String: String],
        expectedGestalt: (uuid1: String, uuid2: String)?,
        additionalDaemons: [String] = []
    ) -> IdentifierApplyResult {
        guard mgr.beginIDFVTransaction() else {
            return IdentifierApplyResult(
                identifiersOK: false,
                gestaltRuntimeReady: false,
                additionalDaemons: Dictionary(uniqueKeysWithValues: Set(additionalDaemons).map { ($0, false) }),
                requiresReboot: false,
                batchRan: false
            )
        }
        defer { mgr.endIDFVTransaction() }
        let result = applyIdentifiersTransaction(
            values,
            expectedGestalt: expectedGestalt,
            additionalDaemons: additionalDaemons
        )
        guard !result.batchRan,
              !additionalDaemons.isEmpty || expectedGestalt != nil else {
            return result
        }

        // Profile save/restore has already changed global stores before this
        // function runs. Even if no vendor row could be written, those changes
        // still need the one shared cache-owner barrier.
        let gestaltBeforeReload: Bool
        if let expected = expectedGestalt {
            gestaltBeforeReload = verifyGestalt(expected.uuid1, expected.uuid2)
        } else {
            gestaltBeforeReload = false
        }
        log("idfv: write exited before daemon reload; running the shared protected-daemon batch")
        let reload = mgr.reloadIdentityDaemonsForCache(
            includeMobileGestalt: gestaltBeforeReload,
            additionalDaemons: additionalDaemons
        )
        let gestaltAfterReload: Bool
        if let expected = expectedGestalt {
            gestaltAfterReload = verifyGestalt(expected.uuid1, expected.uuid2)
        } else {
            gestaltAfterReload = false
        }
        return IdentifierApplyResult(
            identifiersOK: false,
            gestaltRuntimeReady: expectedGestalt != nil
                && gestaltBeforeReload
                && reload.mobileGestalt
                && !reload.requiresReboot
                && gestaltAfterReload,
            additionalDaemons: reload.additionalDaemons,
            requiresReboot: reload.requiresReboot,
            batchRan: true
        )
    }

    private func applyIdentifiersTransaction(
        _ values: [String: String],
        expectedGestalt: (uuid1: String, uuid2: String)?,
        additionalDaemons: [String]
    ) -> IdentifierApplyResult {
        let failed = IdentifierApplyResult(
            identifiersOK: false,
            gestaltRuntimeReady: false,
            additionalDaemons: Dictionary(uniqueKeysWithValues: Set(additionalDaemons).map { ($0, false) }),
            requiresReboot: false,
            batchRan: false
        )
        guard !values.isEmpty else {
            log("idfv: refusing to apply an empty identifier set")
            return failed
        }
        let expectedKeys = Set(values.keys.filter { $0.hasPrefix("vendor:") })
        guard !expectedKeys.isEmpty else {
            log("idfv: identifier set contains no vendor entries")
            return failed
        }
        guard let stores = identifierStorePaths() else {
            log("idfv: filesystem identifier store discovery failed")
            return failed
        }
        guard !stores.isEmpty else {
            log("idfv: no filesystem identifier store available on this iOS build")
            return failed
        }
        var allOK = true
        var totalTouched = 0
        var wroteAny = false
        var appliedKeys = Set<String>()
        var expectedKeysByStore: [String: Set<String>] = [:]
        for path in stores {
            _ = vfs_make_accessible((path as NSString).deletingLastPathComponent, false)
            _ = vfs_make_accessible(path, true)
            guard let dict = mutablePropertyListDictionary(at: path) else {
                log("idfv: plist unreadable at \(path) — skipping it")
                allOK = false
                continue
            }
            let vendors = vendorMap(from: dict)
            var expectedStoreKeys = Set<String>()
            for (key, val) in vendors {
                let valueKey = "vendor:\(key)"
                guard values[valueKey] != nil,
                      let sub = val as? NSDictionary,
                      sub["LSVendorIdentifier"] != nil else { continue }
                expectedStoreKeys.insert(valueKey)
            }
            expectedKeysByStore[path] = expectedStoreKeys
            var touchedKeys = Set<String>()
            for (key, val) in vendors {
                guard let sub = val as? NSMutableDictionary else { continue }
                let valueKey = "vendor:\(key)"
                if let want = values[valueKey], sub["LSVendorIdentifier"] != nil {
                    sub["LSVendorIdentifier"] = want
                    touchedKeys.insert(valueKey)
                }
            }
            if touchedKeys != expectedStoreKeys {
                log("idfv: not every expected vendor entry was mutable at \(path)")
                allOK = false
            }
            do {
                let data = try PropertyListSerialization.data(fromPropertyList: dict, format: .binary, options: 0)
                let result = mgr.gecko_overwritefile(target: path, data: data)
                if !result.ok {
                    log("idfv: overwrite failed on \(path): \(result.message)")
                    allOK = false
                    continue
                }
                if !touchedKeys.isEmpty {
                    wroteAny = true
                    appliedKeys.formUnion(touchedKeys)
                }
                totalTouched += touchedKeys.count
            } catch {
                log("idfv: serialize failed: \(error)")
                allOK = false
                continue
            }
        }
        let missingAppliedKeys = expectedKeys.subtracting(appliedKeys)
        if !missingAppliedKeys.isEmpty {
            log("idfv: no writable store contained \(missingAppliedKeys.sorted())")
            allOK = false
        }
        guard wroteAny else { return failed }

        // The optional MobileGestalt values were staged before identifier
        // writes began. Confirm that payload immediately before the one shared
        // daemon reload. If it did not hold, reload lsd alone rather than risk
        // a second privileged injection for a failed secondary write.
        let gestaltBeforeReload: Bool
        if let expected = expectedGestalt {
            gestaltBeforeReload = verifyGestalt(expected.uuid1, expected.uuid2)
            log("verify gestalt before identity reload: \(gestaltBeforeReload ? "PASS" : "FAIL")")
        } else {
            gestaltBeforeReload = false
        }
        let reload = mgr.reloadIdentityDaemonsForCache(
            includeMobileGestalt: gestaltBeforeReload,
            additionalDaemons: additionalDaemons
        )
        if !reload.launchServices {
            log("idfv: lsd cache reload failed")
            allOK = false
        }
        if reload.requiresReboot {
            log("identity cache reload cleanup was unsafe; reboot required")
            allOK = false
        }
        // Verify every exact (store, vendor key) pair written above. A good copy
        // in one cache must not conceal a missing or reverted copy in another.
        for path in stores {
            guard let check = NSDictionary(contentsOfFile: path) else {
                log("idfv: post-reload plist unreadable at \(path)")
                allOK = false
                continue
            }
            let checkVendors = vendorMap(from: check)
            for k in expectedKeysByStore[path] ?? [] {
                guard let want = values[k] else {
                    log("idfv: verify FAIL — saved value missing for \(k)")
                    allOK = false
                    continue
                }
                let key = String(k.dropFirst(7))
                guard let sub = checkVendors[key] as? NSDictionary,
                      sub["LSVendorIdentifier"] != nil else {
                    log("idfv: verify FAIL — \(path) is missing \(key)")
                    allOK = false
                    continue
                }
                let got = sub["LSVendorIdentifier"] as? String
                if got != want {
                    log("idfv: verify FAIL on \(path) \(key) (\(got ?? "nil") != \(want))")
                    allOK = false
                }
            }
        }

        // lsd may asynchronously rebuild this plist after it respawns. Do not
        // report success until every written pair survives a settling interval.
        usleep(1_500_000)
        for path in stores {
            guard let later = NSDictionary(contentsOfFile: path) else {
                log("idfv: settled plist unreadable at \(path)")
                allOK = false
                continue
            }
            let laterVendors = vendorMap(from: later)
            for k in expectedKeysByStore[path] ?? [] {
                guard let want = values[k] else {
                    log("idfv: settled verify FAIL — saved value missing for \(k)")
                    allOK = false
                    continue
                }
                let key = String(k.dropFirst(7))
                guard let sub = laterVendors[key] as? NSDictionary,
                      let got = sub["LSVendorIdentifier"] as? String else {
                    log("idfv: settled verify FAIL — \(path) is missing \(key)")
                    allOK = false
                    continue
                }
                if got != want {
                    log("idfv: settled verify FAIL on \(path) \(key) (\(got) != \(want))")
                    allOK = false
                }
            }
        }
        log("idfv: applied \(totalTouched) vendor id(s) across \(stores.count) store(s) — \(allOK ? "PASS" : "FAIL")")
        var gestaltAfterSettle = false
        if let expected = expectedGestalt {
            gestaltAfterSettle = verifyGestalt(expected.uuid1, expected.uuid2)
            log("verify gestalt after identity reload: \(gestaltAfterSettle ? "PASS (write held)" : "FAIL")")
        }
        let gestaltRuntimeReady = expectedGestalt != nil
            && gestaltBeforeReload
            && reload.mobileGestalt
            && !reload.requiresReboot
            && gestaltAfterSettle
        return IdentifierApplyResult(
            identifiersOK: allOK,
            gestaltRuntimeReady: gestaltRuntimeReady,
            additionalDaemons: reload.additionalDaemons,
            requiresReboot: reload.requiresReboot,
            batchRan: true
        )
    }

    // MARK: MobileGestalt identity

    func readGestaltIDs() -> (uuid1: String, uuid2: String) {
        guard let mg = try? NSMutableDictionary(contentsOf: URL(fileURLWithPath: mgPath), error: ()),
              let cacheExtra = mg["CacheExtra"] as? NSMutableDictionary else { return ("?", "?") }
        let v1 = cacheExtra["4qfpxrvLtWillIHpIsVgMA"] as? String ?? "?"
        let v2 = cacheExtra["qwXfFvH5jPXPxrny0XuGtQ"] as? String ?? "?"
        return (v1, v2)
    }

    // Disk mutation only. Runtime-cache invalidation is owned by the caller so
    // profile flows can batch it with lsd instead of injecting launchd twice.
    private func writeGestalt(_ u1: String, _ u2: String) -> Bool {
        do {
            guard let mg = mutablePropertyListDictionary(at: mgPath) else { return false }
            guard let cacheExtra = mg["CacheExtra"] as? NSMutableDictionary else { return false }
            cacheExtra["4qfpxrvLtWillIHpIsVgMA"] = u1
            cacheExtra["qwXfFvH5jPXPxrny0XuGtQ"] = u2
            cacheExtra["xojWvSTQWT7Icy+xfVzjAQ"] = u2
            let data = try PropertyListSerialization.data(fromPropertyList: mg, format: .binary, options: 0)
            let result = mgr.gecko_overwritefile(target: mgPath, data: data)
            if !result.ok {
                log("gestalt: overwrite failed: \(result.message)")
                return false
            }
        } catch {
            log("gestalt: serialize failed: \(error)")
            return false
        }
        return true
    }

    // Pure disk readback. It never signals a process or rewrites the plist.
    private func verifyGestalt(_ u1: String, _ u2: String) -> Bool {
        let values = readGestaltIDs()
        return values.uuid1 == u1 && values.uuid2 == u2
    }

    @discardableResult
    func spoofGestalt(_ u1: String, _ u2: String) -> Bool {
        guard mgr.beginIDFVTransaction() else { return false }
        defer { mgr.endIDFVTransaction() }
        guard writeGestalt(u1, u2) else { return false }
        guard verifyGestalt(u1, u2) else {
            log("verify gestalt before runtime reload: FAIL")
            return false
        }
        guard mgr.reloadDaemonForCache("MobileGestaltHelper") else {
            log("gestalt: verified runtime cache invalidation FAILED")
            return false
        }
        usleep(150_000)
        let ok = verifyGestalt(u1, u2)
        log("verify gestalt after runtime reload: \(ok ? "PASS" : "FAIL")")
        return ok
    }

    // MARK: Pasteboard (not archivable — cleared on save and switch)

    func clearPasteboard() {
        DispatchQueue.main.sync {
            let pb = UIPasteboard.general
            pb.items = []
            let empty = pb.numberOfItems == 0 && !pb.hasStrings && !pb.hasImages && !pb.hasURLs
            log("verify pasteboard: \(empty ? "PASS (cleared)" : "FAIL")")
        }
    }

    // MARK: - Orchestration

    private struct TargetApplicationBuild: Codable, Equatable {
        let bundleIdentifier: String
        let version: String
        let build: String
    }

    private struct TargetAuthScope: Codable {
        var bundleIdentifiers: [String]
        var keychainGroups: [String]
        var appGroupIdentifiers: [String]
        var entitlementSources: Int
        var applicationBuilds: [TargetApplicationBuild]
        // Optional keeps old archives decodable, but validation rejects a
        // legacy/missing value because their extension scope was never proven.
        var discoveryComplete: Bool?
    }

    // Resolve the target's signed ownership set instead of guessing from app
    // names. Opaque SDK keychain groups are a common location for auth tokens.
    private func discoverAuthScope(_ target: ProfileTargetDef) -> TargetAuthScope {
        var bundleIDs = Set<String>()
        var keychainGroups = Set(target.groups)
        var appGroups = Set<String>()
        var entitlementSources = 0
        var applicationBuilds: [String: TargetApplicationBuild] = [:]
        var ingestedBundlePaths = Set<String>()
        var discoveryComplete = true

        func pathIsDefinitelyAbsent(_ path: String) -> Bool {
            var status = stat()
            if lstat(path, &status) == 0 { return false }
            return errno == ENOENT || errno == ENOTDIR
        }

        func strings(_ value: Any?) -> [String] {
            if let values = value as? [String] { return values }
            if let values = value as? NSArray { return values.compactMap { $0 as? String } }
            if let value = value as? String { return [value] }
            return []
        }

        // Do not mutate vnode ownership/mode unless ordinary access actually
        // fails. Most signed bundle files are already readable after the
        // sandbox escape; the old unconditional patching needlessly changed
        // every Info.plist and attempted to change every executable.
        func readInfo(_ path: String) -> NSDictionary? {
            if let info = NSDictionary(contentsOfFile: path) { return info }
            guard vfs_make_accessible(path, false) == 0 else { return nil }
            return NSDictionary(contentsOfFile: path)
        }

        func readEntitlements(_ executablePath: String) -> [String: Any]? {
            if let raw = gecko_entitlements_for_executable(executablePath),
               let entitlements = raw as? [String: Any] {
                return entitlements
            }
            guard vfs_make_accessible(executablePath, false) == 0,
                  let raw = gecko_entitlements_for_executable(executablePath),
                  let entitlements = raw as? [String: Any] else { return nil }
            return entitlements
        }

        func ingestBundle(at bundlePath: String) {
            guard ingestedBundlePaths.insert(bundlePath).inserted else { return }
            let infoPath = "\(bundlePath)/Info.plist"
            guard let info = readInfo(infoPath),
                  let bundleID = info["CFBundleIdentifier"] as? String else {
                if !pathIsDefinitelyAbsent(bundlePath) {
                    discoveryComplete = false
                    log("scope: existing bundle is unreadable or has invalid Info.plist: \(bundlePath)")
                }
                return
            }
            bundleIDs.insert(bundleID)
            applicationBuilds[bundleID] = TargetApplicationBuild(
                bundleIdentifier: bundleID,
                version: info["CFBundleShortVersionString"] as? String ?? "unknown",
                build: info["CFBundleVersion"] as? String ?? "unknown"
            )

            if let executable = info["CFBundleExecutable"] as? String {
                let executablePath = "\(bundlePath)/\(executable)"
                if let entitlements = readEntitlements(executablePath) {
                    entitlementSources += 1
                    for key in ["keychain-access-groups", "com.apple.security.keychain-access-groups"] {
                        keychainGroups.formUnion(strings(entitlements[key]))
                    }
                    for key in ["application-identifier", "com.apple.application-identifier"] {
                        keychainGroups.formUnion(strings(entitlements[key]))
                    }
                    appGroups.formUnion(strings(entitlements["com.apple.security.application-groups"]))

                    // Some signatures expose only team ID + bundle ID even
                    // though the default access group is team.bundle.
                    if let team = entitlements["com.apple.developer.team-identifier"] as? String,
                       !team.isEmpty {
                        keychainGroups.insert("\(team).\(bundleID)")
                    }
                } else {
                    discoveryComplete = false
                    log("scope: XML entitlements unavailable for \(bundleID)")
                }
            } else {
                discoveryComplete = false
                log("scope: CFBundleExecutable is missing for \(bundleID)")
            }

            // Extensions, Watch apps, and App Clips can own the actual session
            // row or a shared opaque group. Walk every supported nested bundle
            // root; the visited set makes recursive Watch plug-ins safe.
            let nestedRoots: [(directory: String, suffixes: [String])] = [
                ("PlugIns", [".appex"]),
                ("Extensions", [".appex"]),
                ("Watch", [".app"]),
                ("AppClips", [".app"]),
            ]
            // One successful bundle-root listing tells us which optional
            // nesting directories actually exist. This removes four failed
            // VFS/namecache probes for the common app while retaining the old
            // direct-probe fallback when the root itself cannot be listed.
            let bundleEntries = listDir(bundlePath).map { Set($0) }
            for nested in nestedRoots {
                if let bundleEntries, !bundleEntries.contains(nested.directory) {
                    continue
                }
                let root = "\(bundlePath)/\(nested.directory)"
                let listed = listDir(root)
                if listed == nil && !pathIsDefinitelyAbsent(root) {
                    discoveryComplete = false
                    log("scope: nested bundle root exists but cannot be enumerated: \(root)")
                }
                let entries = (listed ?? []).filter { entry in
                    nested.suffixes.contains(where: { entry.hasSuffix($0) })
                }
                for entry in entries {
                    ingestBundle(at: "\(root)/\(entry)")
                }
            }
        }

        let bundleRoots = [
            "/private/var/containers/Bundle/Application",
            "/var/containers/Bundle/Application",
        ]
        func locateMainBundle(requireFilenameMatch: Bool) -> Bool {
            var found = false
            for root in bundleRoots {
                guard let uuids = listDir(root) else {
                    if !pathIsDefinitelyAbsent(root) {
                        discoveryComplete = false
                        log("scope: bundle container root exists but cannot be enumerated: \(root)")
                    }
                    continue
                }
                for uuid in uuids {
                    let parent = "\(root)/\(uuid)"
                    guard let parentEntries = listDir(parent) else {
                        if !pathIsDefinitelyAbsent(parent) {
                            discoveryComplete = false
                            log("scope: bundle container exists but cannot be enumerated: \(parent)")
                        }
                        continue
                    }
                    for entry in parentEntries where entry.hasSuffix(".app") {
                        // App directory names are normally Hinge.app,
                        // Instagram.app, RedditApp.app, etc. Use that cheap
                        // filter first so discovering one target does not burn
                        // VFS slots on every unrelated system application.
                        if requireFilenameMatch {
                            let filename = entry.lowercased()
                            if !target.keywords.contains(where: { filename.contains($0) }) {
                                continue
                            }
                        }
                        let bundlePath = "\(parent)/\(entry)"
                        let infoPath = "\(bundlePath)/Info.plist"
                        guard let info = readInfo(infoPath),
                              let bundleID = info["CFBundleIdentifier"] as? String else {
                            if requireFilenameMatch && !pathIsDefinitelyAbsent(bundlePath) {
                                discoveryComplete = false
                                log("scope: matching bundle candidate is unreadable: \(bundlePath)")
                            }
                            continue
                        }
                        let lower = bundleID.lowercased()
                        if target.keywords.contains(where: { lower.contains($0) }) {
                            ingestBundle(at: bundlePath)
                            found = true
                        }
                    }
                }
                if found { break } // remaining roots are path aliases
            }
            return found
        }
        // Fall back to the old bundle-ID scan only for unusually named apps.
        if !locateMainBundle(requireFilenameMatch: true) {
            _ = locateMainBundle(requireFilenameMatch: false)
        }

        // Runtime fallback for DER-only signatures: csops exposes the kernel's
        // already-decoded XML entitlement blob while the app is still alive.
        for pid in matchingTargetPids(target.keywords) {
            guard let raw = gecko_entitlements_for_pid(pid),
                  let entitlements = raw as? [String: Any] else { continue }
            entitlementSources += 1
            for key in ["keychain-access-groups", "com.apple.security.keychain-access-groups"] {
                keychainGroups.formUnion(strings(entitlements[key]))
            }
            for key in ["application-identifier", "com.apple.application-identifier"] {
                let applicationIdentifiers = strings(entitlements[key])
                keychainGroups.formUnion(applicationIdentifiers)
                for applicationIdentifier in applicationIdentifiers {
                    let parts = applicationIdentifier.split(separator: ".", maxSplits: 1)
                    if parts.count == 2 {
                        let bundleID = String(parts[1])
                        if !bundleID.contains("*") { bundleIDs.insert(bundleID) }
                    }
                }
            }
            appGroups.formUnion(strings(entitlements["com.apple.security.application-groups"]))
        }

        // An App Group is also a valid keychain access group. Keep it in the
        // same ownership set as the explicit keychain and app-ID groups.
        keychainGroups.formUnion(appGroups)

        let scope = TargetAuthScope(
            bundleIdentifiers: bundleIDs.sorted(),
            keychainGroups: keychainGroups.sorted(),
            appGroupIdentifiers: appGroups.sorted(),
            entitlementSources: entitlementSources,
            applicationBuilds: applicationBuilds.values.sorted { $0.bundleIdentifier < $1.bundleIdentifier },
            discoveryComplete: discoveryComplete
        )
        log("scope: bundles=\(scope.bundleIdentifiers.count) keychain-groups=\(scope.keychainGroups.count) app-groups=\(scope.appGroupIdentifiers.count) entitlement-sources=\(scope.entitlementSources) complete=\(scope.discoveryComplete == true)")
        for group in scope.keychainGroups { log("scope kc: \(group)") }
        for group in scope.appGroupIdentifiers { log("scope appgroup: \(group)") }
        return scope
    }

    // Nuke needs the installed build's complete signed ownership scope before
    // terminating its processes; the PID fallback is only available while alive.
    func nukeAuthScope(for target: ProfileTargetDef) -> NukeAuthScope {
        let scope = discoverAuthScope(target)
        return NukeAuthScope(
            bundleIdentifiers: scope.bundleIdentifiers,
            keychainGroups: scope.keychainGroups,
            appGroupIdentifiers: scope.appGroupIdentifiers,
            entitlementSources: scope.entitlementSources,
            discoveryComplete: scope.discoveryComplete == true
        )
    }

    private func writeAuthScope(_ scope: TargetAuthScope, to dir: String) -> Bool {
        do {
            let data = try JSONEncoder().encode(scope)
            try data.write(to: URL(fileURLWithPath: "\(dir)/scope.json"), options: .atomic)
            return true
        } catch {
            log("scope: archive failed: \(error.localizedDescription)")
            return false
        }
    }

    private func authScope(for target: ProfileTargetDef, profileDir: String?) -> TargetAuthScope {
        if let profileDir,
           let data = try? Data(contentsOf: URL(fileURLWithPath: "\(profileDir)/scope.json")),
           let scope = try? JSONDecoder().decode(TargetAuthScope.self, from: data) {
            return scope
        }
        return discoverAuthScope(target)
    }

    private func identityKeywords(for target: ProfileTargetDef, scope: TargetAuthScope) -> [String] {
        var values = Set(target.keywords.map { $0.lowercased() })
        values.formUnion(scope.bundleIdentifiers.map { $0.lowercased() })
        for group in scope.keychainGroups {
            guard let prefix = group.split(separator: ".").first else { continue }
            let team = String(prefix)
            if team.count == 10 && team.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber) }) {
                values.insert(team.lowercased())
            }
        }
        return values.sorted()
    }

    private struct ArchivedContainer {
        let tag: String
        let identifier: String
        let src: String

        var key: String { "\(tag):\(identifier)" }
    }

    private func archivedContainers(in dir: String) -> [ArchivedContainer] {
        var result: [ArchivedContainer] = []
        for tag in ["app", "group"] {
            let root = "\(dir)/containers/\(tag)"
            guard let identifiers = listDir(root) else { continue }
            for identifier in identifiers {
                let src = "\(root)/\(identifier)"
                var st = stat()
                if lstat(src, &st) == 0, (st.st_mode & S_IFMT) == S_IFDIR {
                    result.append(ArchivedContainer(tag: tag, identifier: identifier, src: src))
                }
            }
        }
        return result
    }

    private func archivedJSONRows(at path: String) -> [[String: Any]]? {
        guard fm.fileExists(atPath: path) else { return nil }
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: path)),
              let rows = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] else {
            return nil
        }
        return rows
    }

    private func archivedIdentity(in dir: String) -> ArchivedProfileIdentity? {
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: "\(dir)/identity.json")) else {
            return nil
        }
        return try? JSONDecoder().decode(ArchivedProfileIdentity.self, from: data)
    }

    private func isUsableArchivedIdentityValue(_ value: String) -> Bool {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        return !trimmed.isEmpty && trimmed != "?"
    }

    // User-initiated restore/save must prove that its identity payload can be
    // applied before the current account is touched. Internal rollback still
    // runs semantic validation but may skip live-store applicability so a
    // partial identity failure cannot block keychain/container recovery.
    private func identityArchivePreflightErrors(
        in dir: String,
        requireStoreApplicability: Bool
    ) -> [String] {
        guard let identity = archivedIdentity(in: dir) else {
            return ["profile identity.json is missing, corrupt, or has invalid field types"]
        }

        var errors: [String] = []
        // MobileGestalt's first persisted identity is not guaranteed to use
        // canonical UUID text on every supported build. Mirror the producer
        // and apply path: require typed, nonempty, non-placeholder values.
        if !isUsableArchivedIdentityValue(identity.mgUUID1)
            || !isUsableArchivedIdentityValue(identity.mgUUID2) {
            errors.append("profile MobileGestalt identity contains an empty or placeholder value")
        }
        guard !identity.identifiers.isEmpty else {
            errors.append("profile identifier archive is empty")
            return errors
        }

        let unsupportedKeys = identity.identifiers.keys.filter {
            !$0.hasPrefix("vendor:") || $0.count <= "vendor:".count
        }
        if !unsupportedKeys.isEmpty {
            errors.append("profile identifier archive contains unsupported keys")
        }
        let vendorKeys = Set(identity.identifiers.keys.filter {
            $0.hasPrefix("vendor:") && $0.count > "vendor:".count
        })
        if vendorKeys.isEmpty {
            errors.append("profile identifier archive contains no vendor entries")
        }
        if identity.identifiers.values.contains(where: { !isUsableArchivedIdentityValue($0) }) {
            errors.append("profile identifier archive contains an empty or placeholder value")
        }
        guard errors.isEmpty, requireStoreApplicability else { return errors }

        if RemoteCall.launchdRemoteCallRequiresReboot()
            && !RemoteCall.repairLaunchdResidueIfNeeded() {
            errors.append("launchd identity-daemon reload is quarantined for this boot; reboot required")
        }
        if !mgr.dsready {
            errors.append("kernel access is not ready for identity activation")
        } else {
            let processWalkerReady = procbypid(1) != 0
            let lsdPID = "lsd".withCString { pid_by_name($0) }
            let lsdProcess = lsdPID > 0 ? procbypid(lsdPID) : 0
            let namedLSDProcess = "lsd".withCString { procbyname($0) }
            if !processWalkerReady
                || lsdPID <= 0
                || lsdProcess == 0
                || namedLSDProcess != lsdProcess {
                errors.append("lsd exact process identity is unavailable or inconsistent")
            }
        }

        guard reserveWritableRegularFileAccess(mgPath),
              let gestalt = mutablePropertyListDictionary(at: mgPath),
              let cacheExtra = gestalt["CacheExtra"] as? NSMutableDictionary,
              cacheExtra["4qfpxrvLtWillIHpIsVgMA"] != nil,
              cacheExtra["qwXfFvH5jPXPxrny0XuGtQ"] != nil else {
            errors.append("MobileGestalt cache is not writable with the expected identity schema")
            return errors
        }

        guard let stores = identifierStorePaths() else {
            errors.append("current IDFV identifier-store discovery failed")
            return errors
        }
        guard !stores.isEmpty else {
            errors.append("no current IDFV identifier store is readable")
            return errors
        }

        var applicableKeys = Set<String>()
        var writableKeys = Set<String>()
        var malformedApplicableStores = Set<String>()
        for path in stores {
            guard reserveWritableRegularFileAccess(path),
                  let dictionary = mutablePropertyListDictionary(at: path) else {
                errors.append("current IDFV identifier store is not writable during preflight: \(path)")
                continue
            }
            let vendors = vendorMap(from: dictionary)
            for archiveKey in vendorKeys {
                let vendorKey = String(archiveKey.dropFirst("vendor:".count))
                guard let entry = vendors[vendorKey] else { continue }
                applicableKeys.insert(archiveKey)
                guard let sub = entry as? NSMutableDictionary,
                      sub["LSVendorIdentifier"] != nil else {
                    malformedApplicableStores.insert("\(path):\(vendorKey)")
                    continue
                }
                writableKeys.insert(archiveKey)
            }
        }

        let missingKeys = vendorKeys.subtracting(writableKeys)
        if !missingKeys.isEmpty {
            errors.append("current IDFV stores do not contain archived vendor keys: \(missingKeys.sorted().joined(separator: ", "))")
        }
        let malformedKeys = applicableKeys.subtracting(writableKeys)
        if !malformedKeys.isEmpty || !malformedApplicableStores.isEmpty {
            errors.append("current IDFV vendor entries are not safely mutable in every applicable store")
        }
        if errors.isEmpty {
            log("profile identity preflight: 2 MobileGestalt identity values and \(vendorKeys.count) vendor ID(s) are applicable across \(stores.count) store(s)")
        }
        return errors
    }

    private func archivedSQLiteRowValuesAreValid(_ row: [String: Any]) -> Bool {
        for (column, value) in row
        where column != "_table" && column != "_rowid" && column != "rowid" {
            if normalizedArchivedSQLiteValue(value) == nil { return false }
        }
        return true
    }

    private func archiveDatabaseInputs() -> [ProfileArchiveDatabaseInput] {
        var inputs: [ProfileArchiveDatabaseInput] = []
        if let keychain = prepareKeychainAccess(writable: false) {
            inputs.append(ProfileArchiveDatabaseInput(
                identifier: "keychain",
                url: URL(fileURLWithPath: keychain),
                role: .keychain,
                required: true
            ))
        }
        var tccStatus = stat()
        if stat(tccPath, &tccStatus) == 0, vfs_make_accessible(tccPath, false) == 0 {
            inputs.append(ProfileArchiveDatabaseInput(
                identifier: "tcc",
                url: URL(fileURLWithPath: tccPath),
                role: .system,
                required: false
            ))
        }
        return inputs
    }

    private func manifestErrors(
        target: ProfileTargetDef,
        dir: String,
        validateCurrentDatabases: Bool = true,
        verifyInventory: Bool = true
    ) -> [String] {
        let report = ProfileArchiveManifestStore.validate(
            at: URL(fileURLWithPath: dir, isDirectory: true),
            policy: .strict(expectedTarget: target.label),
            currentDatabaseInputs: validateCurrentDatabases ? archiveDatabaseInputs() : [],
            verifyInventory: verifyInventory
        )
        return report.issues
            .filter {
                $0.severity == .error
                    && (validateCurrentDatabases || $0.code != "database.validationInputMissing")
            }
            .map { issue in
                let location = issue.path.map { " [\($0)]" } ?? ""
                return "manifest \(issue.code)\(location): \(issue.message)"
            }
    }

    private func availableCapacity(at path: String) -> Int64? {
        let url = URL(fileURLWithPath: path, isDirectory: true)
        if let values = try? url.resourceValues(forKeys: [.volumeAvailableCapacityForImportantUsageKey]),
           let value = values.volumeAvailableCapacityForImportantUsage {
            return value
        }
        if let attrs = try? fm.attributesOfFileSystem(forPath: path),
           let value = attrs[.systemFreeSize] as? NSNumber {
            return value.int64Value
        }
        return nil
    }

    private func preflightProfileArchive(
        target: ProfileTargetDef,
        dir: String,
        requireAuthenticatedSession: Bool,
        strictLiveApplicability: Bool,
        validateManifestDatabases: Bool? = nil,
        verifyManifestInventory: Bool = true
    ) -> [String] {
        let validateDatabases = validateManifestDatabases ?? strictLiveApplicability
        var errors = manifestErrors(
            target: target,
            dir: dir,
            validateCurrentDatabases: validateDatabases,
            verifyInventory: verifyManifestInventory
        )
        guard let scopeData = try? Data(contentsOf: URL(fileURLWithPath: "\(dir)/scope.json")),
              let archivedScope = try? JSONDecoder().decode(TargetAuthScope.self, from: scopeData) else {
            errors.append("profile authentication scope is missing or corrupt")
            return errors
        }
        if archivedScope.bundleIdentifiers.isEmpty
            || archivedScope.keychainGroups.isEmpty
            || archivedScope.entitlementSources == 0
            || archivedScope.applicationBuilds.isEmpty
            || archivedScope.discoveryComplete != true {
            errors.append("profile authentication scope is incomplete")
        }
        if strictLiveApplicability {
            let currentScope = discoverAuthScope(target)
            if currentScope.discoveryComplete != true {
                errors.append("installed signed authentication scope could not be enumerated completely")
            }
            if archivedScope.applicationBuilds != currentScope.applicationBuilds {
                errors.append("target application or extension version/build differs from the captured profile")
            }
            if Set(archivedScope.bundleIdentifiers) != Set(currentScope.bundleIdentifiers) {
                errors.append("installed bundle set differs from the captured profile")
            }
            if Set(archivedScope.keychainGroups) != Set(currentScope.keychainGroups) {
                errors.append("signed keychain access-group schema differs from the captured profile")
            }
            if Set(archivedScope.appGroupIdentifiers) != Set(currentScope.appGroupIdentifiers) {
                errors.append("signed application-group schema differs from the captured profile")
            }
        }

        let archived = archivedContainers(in: dir)
        if archived.isEmpty || !archived.contains(where: { $0.tag == "app" }) {
            errors.append("profile has no archived application container")
        }
        if strictLiveApplicability {
            let current = scanContainers(
                target.keywords,
                appIdentifiers: Set(archivedScope.bundleIdentifiers),
                groupIdentifiers: Set(archivedScope.appGroupIdentifiers)
            )
            if !lastContainerScanSucceeded {
                errors.append("current container discovery was incomplete")
            }
            let currentKeys = Set(current.map { "\($0.isGroup ? "group" : "app"):\($0.identifier)" })
            for item in archived where !currentKeys.contains(item.key) {
                errors.append("current container missing for \(item.identifier)")
            }
            for container in current where !registrationMetadataIsValid(
                container.path,
                identifier: container.identifier
            ) {
                errors.append("current container registration metadata is invalid for \(container.identifier)")
            }
        }

        errors.append(contentsOf: identityArchivePreflightErrors(
            in: dir,
            requireStoreApplicability: strictLiveApplicability
        ))

        if let rows = archivedJSONRows(at: "\(dir)/keychain.json") {
            if requireAuthenticatedSession && rows.isEmpty {
                errors.append("profile contains zero keychain credentials")
            }
            var seen = Set<String>()
            for row in rows {
                guard let table = row["_table"] as? String,
                      keychainTables.contains(table),
                      let rowid = archivedInt64(row["_rowid"]),
                      seen.insert("\(table):\(rowid)").inserted,
                      archivedSQLiteRowValuesAreValid(row) else {
                    errors.append("profile keychain rows contain an invalid table, rowid, or duplicate")
                    break
                }
            }
        } else {
            errors.append("profile keychain.json is missing or corrupt")
        }

        if let rows = archivedJSONRows(at: "\(dir)/keychain_aux.json") {
            let allowed = Set(["ckmirror", "currentitems", "synckeys", "incomingqueue", "outgoingqueue"])
            var seen = Set<String>()
            for row in rows {
                guard let table = row["_table"] as? String,
                      allowed.contains(table),
                      let rowid = archivedInt64(row["_rowid"]),
                      seen.insert("\(table):\(rowid)").inserted,
                      archivedSQLiteRowValuesAreValid(row) else {
                    errors.append("profile keychain auxiliary rows are invalid or duplicated")
                    break
                }
            }
        } else {
            errors.append("profile keychain_aux.json is missing or corrupt")
        }

        if let cookies = archivedJSONRows(at: "\(dir)/cookies.json") {
            for row in cookies {
                guard row["domain"] as? String != nil,
                      let raw = row["raw"] as? String,
                      Data(base64Encoded: raw) != nil else {
                    errors.append("profile cookies.json contains a malformed record")
                    break
                }
            }
        } else {
            errors.append("profile cookies.json is missing or corrupt")
        }
        if !ProfileEngine.tccHandlingDisabled {
            if let rows = archivedJSONRows(at: "\(dir)/tcc.json") {
                var seen = Set<String>()
                for row in rows {
                    guard let table = row["_table"] as? String,
                          ["access", "clientversions"].contains(table),
                          let rowid = archivedInt64(row["_rowid"]),
                          seen.insert("\(table):\(rowid)").inserted,
                          archivedSQLiteRowValuesAreValid(row) else {
                        errors.append("profile tcc.json contains an invalid or duplicate row")
                        break
                    }
                }
            } else {
                errors.append("profile tcc.json is missing or corrupt")
            }
        }
        return errors
    }

    // The daemon reload may take long enough for protected background services
    // to respawn and rewrite state after the first restore verification. These
    // helpers are deliberately read-only and run after identity activation.
    private func finalRestoredContainerErrors(
        target: ProfileTargetDef,
        scope: TargetAuthScope,
        archived: [ArchivedContainer],
        manifest: ProfileArchiveManifest
    ) -> [String] {
        var errors: [String] = []
        let current = scanContainers(
            target.keywords,
            appIdentifiers: Set(scope.bundleIdentifiers),
            groupIdentifiers: Set(scope.appGroupIdentifiers)
        )
        if !lastContainerScanSucceeded {
            errors.append("final container discovery was incomplete")
        }
        var currentByKey: [String: MatchedContainer] = [:]
        for container in current {
            let key = "\(container.isGroup ? "group" : "app"):\(container.identifier)"
            if currentByKey[key] != nil {
                errors.append("final container verification found duplicate registration for \(container.identifier)")
            }
            currentByKey[key] = container
        }
        let expectedKeys = Set(archived.map(\.key))
        let actualKeys = Set(currentByKey.keys)
        if expectedKeys != actualKeys {
            let missing = expectedKeys.subtracting(actualKeys).sorted()
            let unexpected = actualKeys.subtracting(expectedKeys).sorted()
            errors.append("final container set mismatch (missing \(missing), unexpected \(unexpected))")
        }

        for item in archived {
            guard let container = currentByKey[item.key] else { continue }
            if !registrationMetadataIsValid(container.path, identifier: container.identifier) {
                errors.append("final container registration metadata is invalid for \(container.identifier)")
            }
            let relative = "containers/\(item.tag)/\(item.identifier)"
            let ignoredRegistrationPaths = Set(essentialNames.map { "\(relative)/\($0)" })
            let issues = ProfileArchiveManifestStore.validateRestoredSubtree(
                manifest: manifest,
                relativePath: relative,
                against: URL(fileURLWithPath: container.path, isDirectory: true),
                ignoredRelativePaths: ignoredRegistrationPaths,
                compareMetadata: false
            ).filter { $0.severity == .error }
            if !issues.isEmpty {
                errors.append(
                    "final container integrity mismatch for \(container.identifier): "
                        + issues.map(\.message).joined(separator: "; ")
                )
            }
        }
        log("final post-identity container verification: \(errors.isEmpty ? "PASS" : "FAIL")")
        return errors
    }

    private func finalRestoredSystemErrors(
        target: ProfileTargetDef,
        dir: String,
        manifest: ProfileArchiveManifest
    ) -> [String] {
        var errors: [String] = []
        let specs = currentSystemRoots()
        if !lastSystemRootDiscoverySucceeded {
            errors.append("final Safari container discovery was incomplete")
        }
        let knownLabels = Set(specs.map(\.label))
        if let archivedLabels = listDir("\(dir)/system") {
            for label in Set(archivedLabels).subtracting(knownLabels).sorted() {
                errors.append("final system restore destination is missing for \(label)")
            }
        }
        for spec in specs {
            let archiveRoot = "\(dir)/system/\(spec.label)"
            var archiveStatus = stat()
            let archivedItems: [String]
            if lstat(archiveRoot, &archiveStatus) == 0 {
                guard let items = listDir(archiveRoot) else {
                    errors.append("final system archive is unreadable for \(spec.label)")
                    continue
                }
                archivedItems = items
            } else if errno == ENOENT || errno == ENOTDIR {
                if spec.registeredContainer {
                    let residual = payloadEntryCount(spec.root)
                    if residual != 0 {
                        errors.append("final unarchived Safari container is not empty for \(spec.label) (\(residual) payload items)")
                    }
                    continue
                }
                // Legacy profiles predate complete shared-root snapshots and
                // have no marker directory for these roots. Their apply path
                // still starts from a global wipe, then restores the legacy
                // scoped payloads through the compatibility handlers.
                continue
            } else {
                errors.append("final system archive lookup failed for \(spec.label)")
                continue
            }

            let root: String
            switch resolveSystemRoot(spec.root) {
            case .absent where archivedItems.isEmpty:
                continue
            case .absent:
                errors.append("final system restore destination is absent for \(spec.label)")
                continue
            case .denied:
                log("final system verification: \(spec.label) DENIED (sandbox) — skipped")
                continue
            case .inaccessible:
                errors.append("final system restore destination is unavailable for \(spec.label)")
                continue
            case .accessible(let resolvedRoot):
                root = resolvedRoot
            }
            guard let liveEntries = listDir(root) else {
                errors.append("final system restore destination became unreadable for \(spec.label)")
                continue
            }
            // Daemon-written shared roots (usernoted/apsd/splashboardd/cookied…)
            // can be rewritten at any moment by the very daemons the identity
            // batch restarts, so exact entry-set/hash matching there races live
            // writers. The restore itself is already complete; reappearance or
            // in-place rewrites are churn, not profile drift.
            if let daemon = spec.daemon, !spec.registeredContainer {
                log("final system verification: \(spec.label) churn-owned (\(daemon)) — \(liveEntries.count) live entr\(liveEntries.count == 1 ? "y" : "ies") accepted without exact match")
                continue
            }
            let expectedNames = Set(archivedItems)
            // Complete shared roots are archived, so compare the complete live
            // set. Registered Safari containers retain only their MCM metadata
            // outside the profile payload.
            let actualNames = Set(liveEntries.filter {
                !spec.registeredContainer || !essentialNames.contains($0)
            })
            if expectedNames != actualNames {
                errors.append("final system entry set mismatch for \(spec.label)")
            }
            for item in archivedItems {
                let relative = "system/\(spec.label)/\(item)"
                let issues = ProfileArchiveManifestStore.validateRestoredSubtree(
                    manifest: manifest,
                    relativePath: relative,
                    against: URL(fileURLWithPath: "\(root)/\(item)"),
                    compareMetadata: false
                ).filter { $0.severity == .error }
                if !issues.isEmpty {
                    errors.append(
                        "final system integrity mismatch for \(spec.label)/\(item): "
                            + issues.map(\.message).joined(separator: "; ")
                    )
                }
            }
        }
        log("final post-identity system verification: \(errors.isEmpty ? "PASS" : "FAIL")")
        return errors
    }

    private func archivedCookiesMatchCurrentState(
        dir: String,
        keywords: [String]
    ) -> Bool {
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: "\(dir)/cookies.json")),
              let payload = try? JSONSerialization.jsonObject(with: data) as? [[String: String]] else {
            log("final post-identity cookie verification: FAIL (archive unreadable)")
            return false
        }
        var expected: [[UInt8]] = []
        for row in payload {
            guard let domain = row["domain"],
                  let encoded = row["raw"],
                  !domain.isEmpty,
                  let raw = Data(base64Encoded: encoded) else {
                log("final post-identity cookie verification: FAIL (archive malformed)")
                return false
            }
            expected.append([UInt8](raw))
        }

        _ = vfs_make_accessible(cookiesDir, false)
        _ = vfs_make_accessible(cookiesPath, false)
        var liveStatus = stat()
        let actual: [[UInt8]]
        if lstat(cookiesPath, &liveStatus) == 0 {
            guard let liveData = fm.contents(atPath: cookiesPath),
                  let jar = ProfileCookieJar(data: liveData) else {
                log("final post-identity cookie verification: FAIL (live jar unreadable)")
                return false
            }
            actual = jar.records.filter { record in
                let domain = record.domain.lowercased()
                return keywords.contains(where: { domain.contains($0) })
            }.map(\.raw)
        } else if errno == ENOENT || errno == ENOTDIR {
            actual = []
        } else {
            log("final post-identity cookie verification: FAIL (live jar lookup failed)")
            return false
        }

        func counts(_ records: [[UInt8]]) -> [Data: Int] {
            var result: [Data: Int] = [:]
            for record in records { result[Data(record), default: 0] += 1 }
            return result
        }
        let exact = counts(expected) == counts(actual)
        log("final post-identity cookie verification: \(exact ? "PASS" : "FAIL") (\(actual.count)/\(expected.count) exact target records)")
        return exact
    }

    private func archivedTCCMatchesCurrentState(
        dir: String,
        keywords: [String]
    ) -> Bool {
        guard let expected = archivedJSONRows(at: "\(dir)/tcc.json") else {
            log("final post-identity TCC verification: FAIL (archive unreadable)")
            return false
        }
        let actual = tccCaptureRows(keywords)
        guard lastTCCOperationSucceeded else {
            log("final post-identity TCC verification: FAIL (live snapshot failed)")
            return false
        }
        func canonical(_ rows: [[String: Any]]) -> [Data]? {
            var encoded: [Data] = []
            for row in rows {
                guard let data = canonicalKeychainRow(row) else { return nil }
                encoded.append(data)
            }
            return encoded.sorted { $0.lexicographicallyPrecedes($1) }
        }
        let exact = canonical(expected) == canonical(actual)
        log("final post-identity TCC verification: \(exact ? "PASS" : "FAIL") (\(actual.count)/\(expected.count) exact rows)")
        return exact
    }

    private func resetSystemStateIsEmpty(_ keywords: [String]) -> Bool {
        _ = keywords
        var residual = 0
        var churnResidual = 0
        var readable = true
        let specs = currentSystemRoots()
        if !lastSystemRootDiscoverySucceeded {
            readable = false
            log("final post-identity reset verification: Safari container discovery was incomplete")
        }
        for spec in specs {
            switch resolveSystemRoot(spec.root) {
            case .absent:
                continue
            case .denied:
                log("final post-identity reset verification: \(spec.label) DENIED (sandbox) — skipped")
                continue
            case .inaccessible:
                readable = false
                log("final post-identity reset verification: \(spec.label) is inaccessible")
            case .accessible(let root):
                if spec.registeredContainer {
                    let count = payloadEntryCount(root)
                    if count == Int.max {
                        readable = false
                        log("final post-identity reset verification: \(spec.label) became unreadable")
                    } else if count > 0, let daemon = spec.daemon {
                        // The explicit reset phase already proved every
                        // registered Safari/WebKit container empty. cookied and
                        // its WebKit children recreate cache/state files when
                        // the identity batch restarts them. Those system-owned
                        // entries belong to the new identity generation, not
                        // the saved target app, so classify them as churn just
                        // like the fixed daemon-owned roots below.
                        churnResidual += count
                        log("final post-identity reset verification: \(spec.label) reappeared (\(count) entr\(count == 1 ? "y" : "ies")) — \(daemon) churn, ignored")
                    } else {
                        residual += count
                    }
                } else if let daemon = spec.daemon {
                    // Entries that reappear in a daemon-written shared root are
                    // churn from the very writers the identity batch restarts
                    // (usernoted/apsd/splashboardd/cookied…), not leftover
                    // account state — logged, never a reset failure. The reset
                    // phase itself already verified these roots empty before
                    // the batch ran.
                    if let entries = listDir(root), !entries.isEmpty {
                        churnResidual += entries.count
                        log("final post-identity reset verification: \(spec.label) reappeared (\(entries.count) entr\(entries.count == 1 ? "y" : "ies")) — \(daemon) churn, ignored")
                    }
                } else {
                    guard let entries = listDir(root) else {
                        readable = false
                        log("final post-identity reset verification: \(spec.label) became unreadable")
                        continue
                    }
                    residual += entries.count
                }
            }
        }
        let empty = readable && residual == 0
        log("[GE-SYS-003] final post-identity system reset verification: \(empty ? "PASS" : "FAIL") (\(residual) residual shared-state entries\(churnResidual > 0 ? ", \(churnResidual) churn reappearance(s) ignored" : ""))")
        return empty
    }

    private func resetCookieStateIsEmpty(_ keywords: [String]) -> Bool {
        _ = vfs_make_accessible(cookiesDir, false)
        _ = vfs_make_accessible(cookiesPath, false)
        var status = stat()
        if lstat(cookiesPath, &status) != 0 {
            let absent = errno == ENOENT || errno == ENOTDIR
            log("final post-identity cookie reset verification: \(absent ? "PASS (jar absent)" : "FAIL (lookup failed)")")
            return absent
        }
        guard let data = fm.contents(atPath: cookiesPath),
              let jar = ProfileCookieJar(data: data) else {
            log("final post-identity cookie reset verification: FAIL (jar unreadable)")
            return false
        }
        let residual = jar.records.filter { record in
            let domain = record.domain.lowercased()
            return keywords.contains(where: { domain.contains($0) })
        }.count
        log("final post-identity cookie reset verification: \(residual == 0 ? "PASS" : "FAIL") (\(residual) residual target records)")
        return residual == 0
    }

    private func resetTCCStateIsEmpty(_ keywords: [String]) -> Bool {
        if lastTCCResetPassed {
            let proof = lastTCCResetPostDeleteRows.map {
                "immediate post-DELETE snapshot confirmed \($0) rows"
            } ?? "tccd DELETE returned rc0; immediate re-read was unavailable"
            log("[GE-TCC-004] final post-identity TCC reset verification: PASS (0 residual rows; \(proof); post-restart RemoteCall verification skipped while fresh tccd settles)")
            return true
        }
        let rows = tccCaptureRows(keywords)
        let empty = lastTCCOperationSucceeded && rows.isEmpty
        if lastTCCOperationSucceeded && !empty {
            log("[GE-TCC-004] final post-identity TCC reset verification: FAIL (\(rows.count) residual rows)")
        } else if !lastTCCOperationSucceeded {
            log("[GE-TCC-004] final post-identity TCC reset verification: FAIL (tccd snapshot unavailable and no pre-restart proof)")
        } else {
            log("final post-identity TCC reset verification: PASS (0 residual rows)")
        }
        return empty
    }

    private func archivedSystemEntryCount(in dir: String) -> Int? {
        guard let labels = listDir("\(dir)/system") else { return nil }
        var total = 0
        for label in labels {
            guard let entries = listDir("\(dir)/system/\(label)") else { return nil }
            total += entries.count
        }
        return total
    }

    // Capture everything the nuke removes into `dir` WITHOUT deleting the
    // live state (save's first half). Returns the outcome plus the matched
    // containers for the deletion half.
    // The public save/checkpoint/switch entry point owns privileged-access
    // cleanup. Keeping that lifetime outside this helper is essential: save
    // and switch must reuse the exact keychain DB/WAL reservation that was
    // proven readable here instead of attempting a second VFS lookup after
    // securityd and other protected-path activity.
    @discardableResult
    private func captureState(
        target: ProfileTargetDef,
        dir: String,
        requireAuthenticatedSession: Bool = true,
        reserveWritableKeychainAccess: Bool = false
    ) -> (outcome: ProfileSaveOutcome, matched: [MatchedContainer]) {
        let operationStarted = ProcessInfo.processInfo.systemUptime
        var out = ProfileSaveOutcome()
        defer {
            for error in out.errors {
                log("[\(GeckoProfileErrorCode.code(for: error))] capture error: \(error)")
            }
            let elapsed = ProcessInfo.processInfo.systemUptime - operationStarted
            log(String(format: "timing: capture %.3fs", elapsed))
        }
        do {
            try fm.createDirectory(atPath: dir, withIntermediateDirectories: true)
        } catch {
            out.errors.append("profile directory create failed: \(error.localizedDescription)")
            return (out, [])
        }
        log("=== capture '\(target.label)' → \(dir) ===")

        // fd headroom for the parallel copy storm: iOS apps start with a
        // low NOFILE soft limit, and dozens of concurrent copyItem + dir
        // listings can slam into it. Raised to the hard limit, restored after.
        var nofile = rlimit()
        getrlimit(RLIMIT_NOFILE, &nofile)
        let prevNofile = nofile.rlim_cur
        nofile.rlim_cur = nofile.rlim_max
        setrlimit(RLIMIT_NOFILE, &nofile)
        defer {
            var back = rlimit(rlim_cur: prevNofile, rlim_max: nofile.rlim_max)
            setrlimit(RLIMIT_NOFILE, &back)
        }

        // Claim the database/WAL/SHM slots before entitlement discovery.
        // captureKeychainRows revalidates them immediately before querying.
        if prepareKeychainAccess(writable: reserveWritableKeychainAccess) == nil {
            let detail = lastKeychainAccessFailure.map { ": \($0)" } ?? ""
            out.errors.append("keychain database or live WAL is inaccessible\(detail)")
        }
        let scope = discoverAuthScope(target)
        out.resolvedKeychainGroups = scope.keychainGroups.count
        out.resolvedAppGroups = scope.appGroupIdentifiers.count
        if scope.bundleIdentifiers.isEmpty {
            out.errors.append("target application bundle not found")
        }
        if scope.entitlementSources == 0 {
            out.errors.append("target signed entitlements could not be read")
        }
        if scope.discoveryComplete != true {
            out.errors.append("target bundle and extension scope could not be enumerated completely")
        }
        if scope.keychainGroups.isEmpty {
            out.errors.append("target keychain access groups could not be resolved")
        }
        if !writeAuthScope(scope, to: dir) {
            out.errors.append("authentication scope archive failed")
        }

        // app must be dead before capture — a live app rewrites mid-flight
        guard quiesceTarget(target.keywords) else {
            out.errors.append("target app would not stay terminated")
            return (out, [])
        }
        let stopCaptureTargetSentinel = startTargetSentinel(target.keywords)
        var captureTargetSentinelStopped = false
        defer {
            if !captureTargetSentinelStopped { _ = stopCaptureTargetSentinel() }
        }
        // Stop background URLSession and cloud workers too. They can finish an
        // auth refresh after the app process is gone, leaving the server on a
        // newer token than the snapshot being checked in.
        killChurnDaemons()
        let stopCaptureChurnSentinel = startChurnSentinel()
        var captureChurnSentinelStopped = false
        defer {
            if !captureChurnSentinelStopped { stopCaptureChurnSentinel() }
        }
        killDaemon("cfprefsd")
        // Capture persistent identity without opening a standalone launchd
        // session. Save/restore stage both identity stores first and perform one
        // later batched lsd + MobileGestalt reload; checkpoint remains read-only.

        // identity first (before anything spoofs it)
        let ids = readGestaltIDs()
        out.mgUUID1 = ids.uuid1
        out.mgUUID2 = ids.uuid2
        if ids.uuid1 == "?" || ids.uuid2 == "?" {
            out.errors.append("MobileGestalt identity unreadable")
        }
        var identityDoc: [String: Any] = ["mgUUID1": ids.uuid1, "mgUUID2": ids.uuid2]
        let capturedIdentifiers = captureIdentifiers(target.keywords)
        identityDoc["identifiers"] = capturedIdentifiers
        if capturedIdentifiers.isEmpty {
            out.errors.append("idfv/idfa capture returned empty — profile won't restore the session anchor")
        }
        do {
            let jd = try JSONSerialization.data(withJSONObject: identityDoc)
            try jd.write(to: URL(fileURLWithPath: "\(dir)/identity.json"), options: .atomic)
        } catch {
            out.errors.append("identity archive failed: \(error.localizedDescription)")
        }

        // Validate the complete identity payload and every live destination
        // before the expensive container/keychain copy. The final manifest
        // preflight repeats archive semantics, but the VFS/native access
        // reservations established here remain active for the public workflow.
        let earlyIdentityErrors = identityArchivePreflightErrors(
            in: dir,
            requireStoreApplicability: true
        )
        if !earlyIdentityErrors.isEmpty {
            out.errors.append(contentsOf: earlyIdentityErrors)
            log("capture: identity applicability preflight failed before payload copy")
            return (out, [])
        }

        // containers (app + app groups), keyed by identifier for reinstall-safety
        let matched = scanContainers(
            target.keywords,
            appIdentifiers: Set(scope.bundleIdentifiers),
            groupIdentifiers: Set(scope.appGroupIdentifiers)
        )
        if !lastContainerScanSucceeded {
            out.errors.append("container discovery was incomplete")
        }
        out.containersCaptured = matched.count
        if let first = matched.first(where: { !$0.isGroup }) {
            out.bundleID = first.identifier
        } else {
            out.errors.append("no application container found")
        }
        for mc in matched {
            if !registrationMetadataIsValid(mc.path, identifier: mc.identifier) {
                out.errors.append("container registration metadata is invalid for \(mc.identifier)")
            }
            let tag = mc.isGroup ? "group" : "app"
            let dst = "\(dir)/containers/\(tag)/\(mc.identifier)"
            let copied = copyTree(src: mc.path, dst: dst)
            var dstSt = stat()
            let dstExists = lstat(dst, &dstSt) == 0
            if !dstExists || !lastCopyFailed.isEmpty {
                out.errors.append("container capture incomplete for \(mc.identifier) (\(lastCopyFailed.count) unresolved paths)")
            }
            log("containers: captured \(mc.identifier) (\(copied) copy unit(s); exact item count follows from manifest)")
        }

        // a woken target rewrites its container mid-capture — kill again
        let rekilled = killTargetProcs(target.keywords)
        if rekilled > 0 {
            out.errors.append("target relaunched during capture")
            log("capture: target relaunched mid-capture - rejected archive")
        }

        // Request a daemon flush before the two SQLite snapshots. On builds
        // where securityd is hidden from process enumeration, consistency is
        // provided by each SQLite read transaction and verified after restore.
        killDaemon("securityd")
        let keychainSnapshot = captureKeychainSnapshot(
            target.keywords,
            groups: scope.keychainGroups,
            quiesceSecurityd: false
        )
        let rows = keychainSnapshot.main
        let auxiliaryRows = keychainSnapshot.auxiliary
        out.keychainCaptured = rows.count
        if !lastKeychainCaptureSucceeded {
            out.errors.append("keychain capture failed")
        }
        // A zero-row snapshot cannot restore an authenticated app session.
        // Treat it as a failed archive even when every SQL query completed:
        // the old empty-set check reported PASS, wiped the live containers,
        // and created a profile that could only restore logged-out cache data.
        if requireAuthenticatedSession && rows.isEmpty {
            out.errors.append("no keychain credentials were captured; open the app online and confirm the account is logged in before saving")
            log("kc: capture rejected - zero credential rows; live state must not be reset")
        }
        if rows.contains(where: {
            $0["_table"] as? String == nil || archivedInt64($0["_rowid"]) == nil
        }) {
            out.errors.append("keychain capture lost persistent row identity")
        }
        if !writeJSONArray(rows, to: "\(dir)/keychain.json") {
            out.errors.append("keychain archive failed")
        }
        out.keychainAuxCaptured = auxiliaryRows.count
        if !lastKeychainAuxCaptureSucceeded {
            out.errors.append("keychain synchronization-state capture failed")
        }
        if !writeJSONArray(auxiliaryRows, to: "\(dir)/keychain_aux.json") {
            out.errors.append("keychain synchronization-state archive failed")
        }

        // APNs per-topic token rows (com.apple.apsd genp). Written before
        // the manifest so the inventory covers it; zero rows is valid (device
        // may not have registered yet) — the restore then degrades to the
        // purge-only semantics of a fresh registration.
        killDaemon("apsd")
        let apnRows = captureAPNRows()
        out.apnCaptured = apnRows.count
        if !lastAPNCaptureSucceeded {
            out.errors.append("APN token capture failed")
        }
        if !writeJSONArray(apnRows, to: "\(dir)/apn.json") {
            out.errors.append("APN token archive failed")
        }

        // Capture ancillary state without mutating the live device. Deletion is
        // a separate phase and happens only after the archive verifies.
        out.systemCaptured = captureAndWipeSystemDirs(
            target.keywords, archive: "\(dir)/system", removeAfterCapture: false
        )
        out.cookiesCaptured = captureAndDropCookies(
            target.keywords, archive: dir, dropAfterCapture: false
        )
        out.tccCaptured = captureAndResetTCC(
            target.keywords, archive: dir, resetAfterCapture: false
        )
        if !lastSystemOperationSucceeded { out.errors.append("system state capture failed") }
        if !lastCookieOperationSucceeded { out.errors.append("cookie capture failed") }
        if !ProfileEngine.tccHandlingDisabled {
            if !lastTCCOperationSucceeded { out.errors.append("TCC capture failed") }
            if !fm.fileExists(atPath: "\(dir)/tcc.json") { out.errors.append("TCC archive was not written") }
        }
        if !fm.fileExists(atPath: "\(dir)/cookies.json") { out.errors.append("cookie archive was not written") }
        if let archivedSystemCount = archivedSystemEntryCount(in: dir) {
            if archivedSystemCount < out.systemCaptured {
                out.errors.append("system state archive incomplete")
            }
        } else {
            out.errors.append("system state archive is unreadable")
        }

        // Install fingerprint: recorded before the manifest so timestamps.json
        // and the iTunesMetadata copies hash into the archive.
        let fingerprintCapture = captureInstallFingerprint(
            dir: dir,
            matched: matched,
            bundleIdentifiers: Set(scope.bundleIdentifiers)
        )
        if !fingerprintCapture.ok {
            out.errors.append("install fingerprint capture failed")
        }

        let databaseInputs = archiveDatabaseInputs()
        var createdManifest: ProfileArchiveManifest?
        let manifestStarted = ProcessInfo.processInfo.systemUptime
        if !databaseInputs.contains(where: { $0.identifier == "keychain" }) {
            out.errors.append("keychain schema could not be fingerprinted")
        } else {
            do {
                createdManifest = try ProfileArchiveManifestStore.create(
                    at: URL(fileURLWithPath: dir, isDirectory: true),
                    target: target.label,
                    databaseInputs: databaseInputs
                )
                if let createdManifest {
                    out.containerItems = manifestedContainerItemCount(createdManifest)
                }
            } catch {
                out.errors.append("manifest creation failed: \(error.localizedDescription)")
            }
        }
        log(String(
            format: "timing: archive hash + stability %.3fs",
            ProcessInfo.processInfo.systemUptime - manifestStarted
        ))
        if fm.fileExists(atPath: "\(dir)/\(ProfileArchiveManifestStore.fileName)") {
            // create() already hashed every archived byte and completed an
            // exact metadata stability walk. Repeating the byte inventory here
            // adds no coverage; retain all semantic, schema and payload checks.
            out.errors.append(contentsOf: preflightProfileArchive(
                target: target,
                dir: dir,
                requireAuthenticatedSession: requireAuthenticatedSession,
                strictLiveApplicability: true,
                validateManifestDatabases: false,
                verifyManifestInventory: false
            ))
        } else {
            out.errors.append("manifest was not written")
        }
        if killTargetProcs(target.keywords) > 0 {
            out.errors.append("target relaunched before capture completed")
        }
        let captureRelaunches = stopCaptureTargetSentinel()
        captureTargetSentinelStopped = true
        stopCaptureChurnSentinel()
        captureChurnSentinelStopped = true
        if captureRelaunches > 0 {
            out.errors.append("target relaunched \(captureRelaunches) time(s) during capture")
            log("capture: target sentinel rejected archive after \(captureRelaunches) relaunch(es)")
        }

        out.archiveVerified = out.containersCaptured > 0 && out.errors.isEmpty
        out.verified = out.archiveVerified
        log("=== capture done (containers=\(out.containersCaptured) kc=\(out.keychainCaptured) verified=\(out.verified)) ===")
        return (out, matched)
    }

    // SAVE = capture everything the nuke removes into `dir`, then remove it.
    // Device leaves clean with a fresh identity; the profile holds the old one.
    func saveProfile(target: ProfileTargetDef, dir: String) -> ProfileSaveOutcome {
        let operationStarted = ProcessInfo.processInfo.systemUptime
        defer {
            let elapsed = ProcessInfo.processInfo.systemUptime - operationStarted
            log(String(format: "timing: save transaction %.3fs", elapsed))
        }
        guard !RemoteCall.launchdRemoteCallRequiresReboot()
            || RemoteCall.repairLaunchdResidueIfNeeded() else {
            var out = ProfileSaveOutcome()
            out.requiresReboot = true
            out.errors.append("A previous launchd identity-daemon reload could not be cleaned up safely. Reboot before saving a profile.")
            log("profile save rejected: launchd RemoteCall is quarantined for this boot")
            return out
        }
        guard mgr.beginIDFVTransaction() else {
            var out = ProfileSaveOutcome()
            out.errors.append("IDFV respring already committed before profile save")
            return out
        }
        defer { mgr.endIDFVTransaction() }
        defer {
            clearPreparedKeychainAccess()
            vfs_restore_permissions()
        }
        // Own one continuous barrier across capture, the capture->reset handoff,
        // destructive reset, and any automatic rollback. captureState and
        // applyProfile retain their inner sentinels as overlapping protection.
        guard quiesceTarget(target.keywords) else {
            var out = ProfileSaveOutcome()
            out.errors.append("target app would not stay terminated before profile capture")
            return out
        }
        let saveOuterTargetSentinel = startTargetSentinelMonitor(target.keywords)
        killChurnDaemons()
        let stopSaveOuterChurn = startChurnSentinel()
        var saveOuterTargetStopped = false
        var saveOuterChurnStopped = false
        defer {
            if !saveOuterChurnStopped { stopSaveOuterChurn() }
            if !saveOuterTargetStopped { _ = saveOuterTargetSentinel.stop() }
        }
        var (out, matched) = captureState(
            target: target,
            dir: dir,
            reserveWritableKeychainAccess: true
        )
        guard out.archiveVerified else {
            let outerRelaunches = saveOuterTargetSentinel.killCount()
            if outerRelaunches > 0 {
                out.errors.append("target relaunched \(outerRelaunches) time(s) during outer capture transaction")
            }
            log("=== save aborted: archive did not verify; live state left intact ===")
            return out
        }
        let preResetOuterRelaunches = saveOuterTargetSentinel.killCount()
        guard preResetOuterRelaunches == 0 else {
            out.archiveVerified = false
            out.verified = false
            out.errors.append("target relaunched during the capture-to-reset handoff; stale archive was not applied")
            log("=== save aborted: outer sentinel observed a relaunch before reset ===")
            return out
        }
        let scope = authScope(for: target, profileDir: dir)
        out.resolvedKeychainGroups = scope.keychainGroups.count
        out.resolvedAppGroups = scope.appGroupIdentifiers.count
        guard let capturedIdentity = archivedIdentity(in: dir),
              !capturedIdentity.identifiers.isEmpty else {
            out.archiveVerified = false
            out.verified = false
            out.errors.append("verified profile identity could not be reopened before reset")
            log("=== save aborted: captured identity became unreadable; live state left intact ===")
            return out
        }

        // captureState stopped its inner sentinel after finalizing the archive;
        // the caller-owned outer sentinel stayed active across that handoff.
        // Reconfirm quiescence immediately before the destructive reset.
        let finalSaveQuiescence = quiesceTargetObservingKills(target.keywords)
        guard finalSaveQuiescence.quiet, finalSaveQuiescence.killed == 0 else {
            if finalSaveQuiescence.killed > 0 {
                out.archiveVerified = false
                out.errors.append("target relaunched before destructive reset; stale archive was not applied")
            } else {
                out.errors.append("target app would not stay terminated before reset")
            }
            out.verified = false
            return out
        }
        let resetTargetSentinel = startTargetSentinelMonitor(target.keywords)
        var resetTargetSentinelStopped = false
        defer {
            if !resetTargetSentinelStopped { _ = resetTargetSentinel.stop() }
        }
        // Scope/identity reopening and the final quiesce happen after the first
        // outer-sentinel sample.  A relaunch in that handoff makes the capture
        // stale, so reject it at the last read-only boundary before the sweep.
        let finalPreMutationOuterRelaunches = saveOuterTargetSentinel.killCount()
        let finalPreMutationInnerRelaunches = resetTargetSentinel.killCount()
        guard finalPreMutationOuterRelaunches == 0,
              finalPreMutationInnerRelaunches == 0 else {
            out.archiveVerified = false
            out.verified = false
            out.errors.append("target relaunched before destructive reset; stale archive was not applied")
            log("=== save aborted: outer sentinel observed a relaunch at the final pre-mutation boundary ===")
            return out
        }
        // now the deletion half: full keychain sweep + container wipes
        out.keychainDeleted = sweepKeychain(target.keywords, groups: scope.keychainGroups, tombstones: false)
        if !lastKeychainSweepSucceeded {
            let detail = lastKeychainSweepFailure.map { ": \($0)" } ?? ""
            out.errors.append("keychain sweep failed and was rolled back\(detail)")
            out.verified = false
            log("=== save aborted: keychain transaction failed before container cleanup ===")
            return out
        }
        // APN token rows are outside the target's keyword/group scope — sweep
        // them explicitly so the saved profile leaves the device fresh and the
        // next registration mints fresh tokens.
        _ = sweepAPNRows()
        if !lastAPNSweepSucceeded {
            out.errors.append("APN token sweep failed")
        }
        out.liveStateModified = true
        killDaemon("containermanagerd")
        killChurnDaemons()
        let stopChurnSentinel = startChurnSentinel()
        var resetChurnSentinelStopped = false
        defer {
            if !resetChurnSentinelStopped { stopChurnSentinel() }
        }
        var wiped = 0
        for mc in matched { wiped += wipeContainer(mc.path) }
        killDaemon("cfprefsd")
        log("containers: wiped \(wiped) item(s) from \(matched.count) container(s)")
        _ = captureAndWipeSystemDirs(target.keywords, archive: nil)
        let systemDeleteOK = lastSystemOperationSucceeded
        _ = captureAndDropCookies(target.keywords, archive: nil)
        let cookieDeleteOK = lastCookieOperationSucceeded
        _ = captureAndResetTCC(target.keywords, archive: nil)
        let tccDeleteOK = lastTCCOperationSucceeded
        if !systemDeleteOK { out.errors.append("system state deletion failed") }
        if !cookieDeleteOK { out.errors.append("cookie deletion failed") }
        if !tccDeleteOK { out.errors.append("TCC deletion failed") }
        // Install fingerprint: parity with the nuke's leave-clean rotation —
        // surviving surfaces stamped fresh, iTunesMetadata removed from the
        // bundle container.
        let fingerprintRotation = rotateLiveInstallFingerprint(
            matched: matched,
            bundleIdentifiers: Set(scope.bundleIdentifiers)
        )
        if fingerprintRotation.failed > 0 {
            out.errors.append("install fingerprint reset left \(fingerprintRotation.failed) failure(s)")
        }
        // Rotate the LSD identifiers too. Stage MobileGestalt first, then stop
        // both runtime cache owners with one checked manager operation after
        // every plist write is complete.
        let archivedIdentifiers = capturedIdentity.identifiers
        var spoofOK = false
        if archivedIdentifiers.isEmpty {
            log("idfv/idfa: rotation failed because the verified archive was empty")
            out.errors.append("idfv/idfa rotation source archive was empty")
        } else {
            let freshGestalt = (
                uuid1: UUID().uuidString,
                uuid2: UUID().uuidString
            )
            let gestaltWriteOK = writeGestalt(
                freshGestalt.uuid1,
                freshGestalt.uuid2
            )
            if !gestaltWriteOK {
                out.errors.append("gestalt spoof write failed")
            }
            var freshIdentifiers: [String: String] = [:]
            for key in archivedIdentifiers.keys { freshIdentifiers[key] = UUID().uuidString }
            let identityApply = applyIdentifiers(
                freshIdentifiers,
                expectedGestalt: gestaltWriteOK ? freshGestalt : nil,
                additionalDaemons: protectedCacheDaemons
            )
            if !identityApply.identifiersOK {
                out.errors.append("idfv/idfa rotation failed")
            }
            spoofOK = gestaltWriteOK && identityApply.gestaltRuntimeReady
            if gestaltWriteOK && !identityApply.gestaltRuntimeReady {
                out.errors.append("gestalt runtime cache invalidation failed")
            }
            if identityApply.requiresReboot {
                out.requiresReboot = true
                out.errors.append("identity daemon reload requires a reboot")
            }
            let failedDaemons = identityApply.additionalDaemons
                .filter { !$0.value }
                .map { $0.key }
                .sorted()
            if !failedDaemons.isEmpty {
                out.errors.append("protected daemon invalidation failed: \(failedDaemons.joined(separator: ", "))")
            }
        }

        var finalLeftover = 0
        for mc in matched {
            let count = payloadEntryCount(mc.path)
            finalLeftover += count == Int.max ? 1 : count
        }
        log("final post-identity container reset verification: \(finalLeftover == 0 ? "PASS" : "FAIL") (\(finalLeftover) residual payload items)")
        if finalLeftover != 0 {
            out.errors.append("container reset left or recreated \(finalLeftover) payload item(s)")
        }
        let finalSystemResetOK = resetSystemStateIsEmpty(target.keywords)
        if !finalSystemResetOK {
            out.errors.append("system state reappeared after identity activation")
        }
        let finalCookieResetOK = resetCookieStateIsEmpty(target.keywords)
        if !finalCookieResetOK {
            out.errors.append("cookie state reappeared after identity activation")
        }
        let finalTCCResetOK: Bool
        if ProfileEngine.tccHandlingDisabled {
            log("final post-identity TCC reset verification skipped (handling disabled)")
            finalTCCResetOK = true
        } else {
            finalTCCResetOK = resetTCCStateIsEmpty(target.keywords)
        }
        if !finalTCCResetOK {
            out.errors.append("TCC state reappeared after identity activation")
        }

        let residual = keychainResidual(target.keywords, groups: scope.keychainGroups)
        log("verify keychain: \(residual == 0 ? "PASS (0 residual)" : "FAIL (\(residual))")")
        if residual != 0 {
            out.errors.append(
                residual < 0
                    ? "keychain reset residual could not be verified"
                    : "keychain reset left \(residual) scoped row(s)"
            )
        }
        var resetRelaunches = resetTargetSentinel.killCount()
        let targetStayedDead = resetRelaunches == 0
        if !targetStayedDead {
            out.errors.append("target relaunched \(resetRelaunches) time(s) during reset")
        }
        log("verify target stayed dead during reset: \(targetStayedDead ? "PASS" : "FAIL (\(resetRelaunches) relaunch(es) killed)")")
        out.verified = out.archiveVerified
            && lastKeychainSweepSucceeded
            && finalLeftover == 0
            && residual == 0
            && targetStayedDead
            && systemDeleteOK
            && cookieDeleteOK
            && tccDeleteOK
            && finalSystemResetOK
            && finalCookieResetOK
            && finalTCCResetOK
            && spoofOK
            && out.errors.isEmpty
        var rollbackTargetSentinel: TargetSentinelHandle?
        var stopRollbackChurnSentinel: (() -> Void)?
        var mutationSawTargetRelaunch = resetRelaunches > 0
            || saveOuterTargetSentinel.killCount() > 0
        defer {
            stopRollbackChurnSentinel?()
            if let rollbackTargetSentinel { _ = rollbackTargetSentinel.stop() }
        }
        if out.verified {
            stopChurnSentinel()
            resetChurnSentinelStopped = true
            resetRelaunches = resetTargetSentinel.stop()
            resetTargetSentinelStopped = true
            stopSaveOuterChurn()
            saveOuterChurnStopped = true
            let saveOuterRelaunches = saveOuterTargetSentinel.stop()
            saveOuterTargetStopped = true
            mutationSawTargetRelaunch = mutationSawTargetRelaunch
                || resetRelaunches > 0
                || saveOuterRelaunches > 0
            if resetRelaunches == 0 && saveOuterRelaunches == 0 {
                clearPasteboard()
                log("=== save done (verified=true) ===")
                return out
            }
            out.verified = false
            out.errors.append("target relaunched while reset verification was finishing (inner=\(resetRelaunches), outer=\(saveOuterRelaunches))")
            // The verified-success path had to stop its sentinels to obtain an
            // exact final relaunch count. Re-establish both barriers before the
            // fallback archive is even preflighted.
            rollbackTargetSentinel = startTargetSentinelMonitor(target.keywords)
            stopRollbackChurnSentinel = startChurnSentinel()
        }

        // The archive is already the exact pre-reset state, so it is also the
        // rollback source. A failed destructive reset must never strand the
        // device between accounts: restore the snapshot immediately and keep
        // the verified archive available as the newly saved profile.
        out.rollbackAttempted = true
        log("save transaction: reset verification failed; restoring captured state")
        let activeRollbackSentinel = rollbackTargetSentinel ?? resetTargetSentinel
        let rollbackRelaunchBaseline = activeRollbackSentinel.killCount()
        let saveOuterRollbackBaseline = saveOuterTargetStopped
            ? nil
            : saveOuterTargetSentinel.killCount()
        mutationSawTargetRelaunch = mutationSawTargetRelaunch
            || rollbackRelaunchBaseline > 0
            || (saveOuterRollbackBaseline ?? 0) > 0
        let rollback = applyProfile(
            target: target,
            dir: dir,
            requireAuthenticatedSession: true,
            strictLiveApplicability: false
        )
        out.rollbackErrors = rollback.errors
        out.requiresReboot = out.requiresReboot || rollback.requiresReboot
        if let stopRollback = stopRollbackChurnSentinel {
            stopRollback()
            stopRollbackChurnSentinel = nil
        } else if !resetChurnSentinelStopped {
            stopChurnSentinel()
            resetChurnSentinelStopped = true
        }
        let rollbackOuterFinalKills: Int
        if let rollbackGuard = rollbackTargetSentinel {
            rollbackOuterFinalKills = rollbackGuard.stop()
            rollbackTargetSentinel = nil
        } else if !resetTargetSentinelStopped {
            rollbackOuterFinalKills = resetTargetSentinel.stop()
            resetTargetSentinelStopped = true
        } else {
            rollbackOuterFinalKills = activeRollbackSentinel.killCount()
        }
        let rollbackOuterRelaunches = rollbackOuterFinalKills - rollbackRelaunchBaseline
        if !saveOuterChurnStopped {
            stopSaveOuterChurn()
            saveOuterChurnStopped = true
        }
        var saveOuterRollbackRelaunches = 0
        if let saveOuterRollbackBaseline, !saveOuterTargetStopped {
            let finalKills = saveOuterTargetSentinel.stop()
            saveOuterTargetStopped = true
            saveOuterRollbackRelaunches = finalKills - saveOuterRollbackBaseline
        }
        if rollbackOuterRelaunches > 0 {
            out.rollbackErrors.append("target relaunched during outer rollback transaction")
        }
        if saveOuterRollbackRelaunches > 0 {
            out.rollbackErrors.append("target relaunched during continuous save rollback transaction")
        }
        if mutationSawTargetRelaunch {
            out.rollbackErrors.append("target relaunched before rollback began; exact transaction recovery cannot be certified")
        }
        out.rollbackSucceeded = rollback.verified
            && rollbackOuterRelaunches == 0
            && saveOuterRollbackRelaunches == 0
            && !mutationSawTargetRelaunch
        if out.rollbackSucceeded {
            log("save transaction: reset failed; original live state restored exactly")
        } else {
            if out.rollbackErrors.isEmpty {
                out.rollbackErrors.append("rollback verification failed")
            }
            log("save transaction: reset and automatic rollback both failed; profile archive preserved")
        }
        log("=== save done (verified=false rollback=\(out.rollbackSucceeded)) ===")
        return out
    }

    // CHECKPOINT = capture the current live state into a temporary sibling,
    // verify the complete archive, then replace the existing profile using
    // same-volume renames. The previous snapshot remains recoverable until
    // the new one is in place; a failed capture never damages it.
    func checkpointProfile(target: ProfileTargetDef, dir: String) -> ProfileSaveOutcome {
        guard !RemoteCall.launchdRemoteCallRequiresReboot()
            || RemoteCall.repairLaunchdResidueIfNeeded() else {
            var out = ProfileSaveOutcome()
            out.requiresReboot = true
            out.errors.append("A previous launchd identity-daemon reload could not be cleaned up safely. Reboot before checkpointing a profile.")
            log("profile checkpoint rejected: launchd RemoteCall is quarantined for this boot")
            return out
        }
        guard mgr.beginIDFVTransaction() else {
            var out = ProfileSaveOutcome()
            out.errors.append("IDFV respring already committed before profile checkpoint")
            return out
        }
        defer { mgr.endIDFVTransaction() }
        defer {
            clearPreparedKeychainAccess()
            vfs_restore_permissions()
        }
        let suffix = UUID().uuidString
        let stagedDir = "\(dir).checkpoint-\(suffix)"
        let backupDir = "\(dir).backup-\(suffix)"

        log("=== checkpoint '\(target.label)' -> profile at \(dir) ===")
        var (out, _) = captureState(target: target, dir: stagedDir)
        guard out.archiveVerified else {
            try? fm.removeItem(atPath: stagedDir)
            out.verified = false
            log("=== checkpoint aborted: staged archive did not verify; previous snapshot preserved ===")
            return out
        }

        guard fm.fileExists(atPath: dir) else {
            try? fm.removeItem(atPath: stagedDir)
            out.archiveVerified = false
            out.verified = false
            out.errors.append("existing profile archive is missing")
            log("=== checkpoint aborted: existing profile archive is missing ===")
            return out
        }

        do {
            try fm.moveItem(atPath: dir, toPath: backupDir)
        } catch {
            try? fm.removeItem(atPath: stagedDir)
            out.archiveVerified = false
            out.verified = false
            out.errors.append("checkpoint could not preserve previous snapshot: \(error.localizedDescription)")
            log("=== checkpoint aborted: previous snapshot could not be moved ===")
            return out
        }

        do {
            try fm.moveItem(atPath: stagedDir, toPath: dir)
        } catch {
            var rollbackError: Error?
            do {
                try fm.moveItem(atPath: backupDir, toPath: dir)
            } catch {
                rollbackError = error
            }
            try? fm.removeItem(atPath: stagedDir)
            out.archiveVerified = false
            out.verified = false
            out.errors.append("checkpoint install failed: \(error.localizedDescription)")
            if let rollbackError {
                out.errors.append("previous snapshot rollback failed; recovery archive is \(backupDir): \(rollbackError.localizedDescription)")
            }
            log("=== checkpoint failed during install; rollback \(rollbackError == nil ? "PASS" : "FAILED") ===")
            return out
        }

        do {
            try fm.removeItem(atPath: backupDir)
        } catch {
            // The verified replacement is already installed. Keeping an old
            // backup is safer than reporting a cleanup-only failure.
            log("checkpoint: old backup cleanup deferred at \(backupDir): \(error.localizedDescription)")
        }
        out.verified = true
        log("=== checkpoint done (kc=\(out.keychainCaptured) items=\(out.containerItems) verified=true) ===")
        return out
    }

    // Install a freshly verified capture over an existing profile with
    // same-volume renames. The old archive remains available until the new
    // one is in place, so this also replaces the separate pre-switch
    // checkpoint without weakening rollback safety.
    private func installCapturedProfileArchive(
        stagedDir: String,
        destinationDir: String
    ) -> String? {
        let backupDir = "\(destinationDir).switch-backup-\(UUID().uuidString)"
        let hadDestination = fm.fileExists(atPath: destinationDir)
        if hadDestination {
            do {
                try fm.moveItem(atPath: destinationDir, toPath: backupDir)
            } catch {
                return "active profile check-in could not preserve its previous snapshot: \(error.localizedDescription)"
            }
        }

        do {
            try fm.moveItem(atPath: stagedDir, toPath: destinationDir)
        } catch {
            if hadDestination {
                do {
                    try fm.moveItem(atPath: backupDir, toPath: destinationDir)
                } catch {
                    return "active profile check-in install failed (\(error.localizedDescription)); previous snapshot recovery also failed at \(backupDir)"
                }
            }
            return "active profile check-in install failed: \(error.localizedDescription)"
        }

        if hadDestination {
            do {
                try fm.removeItem(atPath: backupDir)
            } catch {
                // The verified replacement is installed and is the rollback
                // source. A stale backup is a cleanup issue, not a reason to
                // mutate live state or repeat the capture.
                log("switch check-in: old backup cleanup deferred at \(backupDir): \(error.localizedDescription)")
            }
        }
        return nil
    }

    // SWITCH = nuke current WITHOUT saving, then restore the profile at `dir`.
    private func applyProfile(
        target: ProfileTargetDef,
        dir: String,
        requireAuthenticatedSession: Bool,
        strictLiveApplicability: Bool,
        preMutationFreshnessCheck: (() -> Bool)? = nil
    ) -> ProfileSwitchOutcome {
        let operationStarted = ProcessInfo.processInfo.systemUptime
        defer {
            let elapsed = ProcessInfo.processInfo.systemUptime - operationStarted
            log(String(format: "timing: apply %.3fs", elapsed))
        }
        var out = ProfileSwitchOutcome()
        let preflightStarted = ProcessInfo.processInfo.systemUptime
        let strictPreflight = preflightProfileArchive(
            target: target,
            dir: dir,
            requireAuthenticatedSession: requireAuthenticatedSession,
            strictLiveApplicability: strictLiveApplicability
        )
        log(String(
            format: "timing: destination preflight %.3fs",
            ProcessInfo.processInfo.systemUptime - preflightStarted
        ))
        if !strictPreflight.isEmpty {
            out.errors.append(contentsOf: strictPreflight)
            log("switch aborted by manifest preflight: \(strictPreflight.joined(separator: "; "))")
            return out
        }
        let archiveManifest: ProfileArchiveManifest
        do {
            archiveManifest = try ProfileArchiveManifestStore.load(
                at: URL(fileURLWithPath: dir, isDirectory: true)
            )
            out.containerItems = manifestedContainerItemCount(archiveManifest)
        } catch {
            out.errors.append("validated profile manifest could not be reopened: \(error.localizedDescription)")
            return out
        }
        var liveApplicabilityErrors: [String] = []
        log("=== switch '\(target.label)' → profile at \(dir) ===")

        // fd headroom for the parallel phases (same treatment as saveProfile)
        var nofile = rlimit()
        getrlimit(RLIMIT_NOFILE, &nofile)
        let prevNofile = nofile.rlim_cur
        nofile.rlim_cur = nofile.rlim_max
        setrlimit(RLIMIT_NOFILE, &nofile)
        defer {
            var back = rlimit(rlim_cur: prevNofile, rlim_max: nofile.rlim_max)
            setrlimit(RLIMIT_NOFILE, &back)
        }

        // Reserve the live keychain sidecars before container discovery can
        // consume the small VFS permission-slot pool. A failed reservation is
        // a preflight failure: never nuke the current account in this state.
        if prepareKeychainAccess(writable: true) == nil {
            liveApplicabilityErrors.append("keychain database or live WAL is inaccessible")
        }

        // Preflight the complete archive before touching the current account.
        // A missing/corrupt profile used to nuke first and then "verify" a
        // restore of nothing.
        let scopeData = try? Data(contentsOf: URL(fileURLWithPath: "\(dir)/scope.json"))
        let archivedScopeValid = scopeData.flatMap { try? JSONDecoder().decode(TargetAuthScope.self, from: $0) } != nil
        if !archivedScopeValid {
            out.errors.append("legacy profile has no signed authentication scope; save it again while logged in")
        }
        let scope = authScope(for: target, profileDir: dir)
        out.resolvedKeychainGroups = scope.keychainGroups.count
        out.resolvedAppGroups = scope.appGroupIdentifiers.count
        if scope.bundleIdentifiers.isEmpty || scope.entitlementSources == 0 || scope.keychainGroups.isEmpty
            || scope.discoveryComplete != true {
            out.errors.append("profile authentication scope is missing or invalid")
        }
        let archived = archivedContainers(in: dir)
        if archived.isEmpty || !archived.contains(where: { $0.tag == "app" }) {
            out.errors.append("profile has no archived application container")
        }
        let matched = scanContainers(
            target.keywords,
            appIdentifiers: Set(scope.bundleIdentifiers),
            groupIdentifiers: Set(scope.appGroupIdentifiers)
        )
        if !lastContainerScanSucceeded {
            liveApplicabilityErrors.append("current container discovery was incomplete")
        }
        var currentByKey: [String: MatchedContainer] = [:]
        for mc in matched {
            let tag = mc.isGroup ? "group" : "app"
            currentByKey["\(tag):\(mc.identifier)"] = mc
        }
        for item in archived where currentByKey[item.key] == nil {
            liveApplicabilityErrors.append("current container missing for \(item.identifier)")
        }

        let identity = archivedIdentity(in: dir)
        if identity == nil {
            out.errors.append("profile identity.json is missing or invalid")
        }

        let archivedKeychainRows: [[String: Any]]
        if let rows = archivedJSONRows(at: "\(dir)/keychain.json") {
            archivedKeychainRows = rows
            if requireAuthenticatedSession && rows.isEmpty {
                out.errors.append("profile contains zero keychain credentials and cannot restore an authenticated session")
            }
            if rows.contains(where: {
                $0["_table"] as? String == nil || archivedInt64($0["_rowid"]) == nil
            }) {
                out.errors.append("profile keychain snapshot predates exact-row restore; save it again while logged in")
            }
        } else {
            archivedKeychainRows = []
            out.errors.append("profile keychain.json is corrupt")
        }
        let archivedAuxiliaryRows: [[String: Any]]
        if let rows = archivedJSONRows(at: "\(dir)/keychain_aux.json") {
            archivedAuxiliaryRows = rows
        } else {
            archivedAuxiliaryRows = []
            out.errors.append("profile keychain_aux.json is corrupt")
        }
        let expectedSystem: Int
        if let count = archivedSystemEntryCount(in: dir) {
            expectedSystem = count
        } else {
            expectedSystem = 0
            out.errors.append("profile system archive is unreadable")
        }
        let cookieRows = archivedJSONRows(at: "\(dir)/cookies.json")
        // TCC handling is disabled: a missing tcc.json is expected for new
        // archives; legacy rows are tolerated but never restored.
        let tccRows: [[String: Any]]? = ProfileEngine.tccHandlingDisabled
            ? (archivedJSONRows(at: "\(dir)/tcc.json") ?? [])
            : archivedJSONRows(at: "\(dir)/tcc.json")
        if cookieRows == nil { out.errors.append("profile cookies.json is corrupt") }
        if !ProfileEngine.tccHandlingDisabled, tccRows == nil {
            out.errors.append("profile tcc.json is corrupt")
        }
        let expectedCookies = cookieRows?.count ?? 0
        let expectedTCC = tccRows?.count ?? 0

        // APN token rows are optional for legacy profiles: absent file means
        // the switch degrades to purge-only (fresh registration, no link).
        let archivedAPNRows: [[String: Any]]
        if fm.fileExists(atPath: "\(dir)/apn.json") {
            if let rows = archivedJSONRows(at: "\(dir)/apn.json") {
                archivedAPNRows = rows
            } else {
                archivedAPNRows = []
                out.errors.append("profile apn.json is corrupt")
            }
        } else {
            archivedAPNRows = []
            log("apn: legacy profile without archived token rows; activation degrades to purge-only")
        }

        guard out.errors.isEmpty else {
            log("=== switch aborted by profile preflight: \(out.errors.joined(separator: "; ")) ===")
            return out
        }
        if !liveApplicabilityErrors.isEmpty {
            out.errors.append(contentsOf: liveApplicabilityErrors)
            if strictLiveApplicability {
                log("=== switch aborted by live applicability preflight: \(liveApplicabilityErrors.joined(separator: "; ")) ===")
                return out
            }
            log("rollback: live destination preflight is degraded; continuing per-surface restore: \(liveApplicabilityErrors.joined(separator: "; "))")
        }

        // ---- nuke half (no capture) ----
        if let preMutationFreshnessCheck, !preMutationFreshnessCheck() {
            out.errors.append("target relaunched after rollback capture; destructive profile apply was not started")
            log("switch aborted: caller freshness guard failed before final quiescence")
            return out
        }
        let applyQuiescence = quiesceTargetObservingKills(target.keywords)
        guard applyQuiescence.quiet else {
            out.errors.append("target app would not stay terminated")
            return out
        }
        if applyQuiescence.killed > 0 {
            out.targetRelaunches += applyQuiescence.killed
            if preMutationFreshnessCheck != nil {
                out.errors.append("target relaunched after rollback capture; destructive profile apply was not started")
                log("switch aborted: final quiescence killed a target process after rollback capture")
                return out
            }
            // Rollback must still attempt every recoverable surface, but a
            // target that ran after failure may already have changed external
            // session state. Preserve the recovery archive by failing exact
            // rollback verification instead of silently certifying success.
            out.errors.append("target relaunched before rollback restore; recovery continued but cannot be verified exact")
            log("rollback: final quiescence killed \(applyQuiescence.killed) target process(es); continuing recovery without exact-success certification")
        }
        let targetSentinel = startTargetSentinelMonitor(target.keywords)
        var targetSentinelStopped = false
        defer {
            if !targetSentinelStopped { _ = targetSentinel.stop() }
        }
        // A caller-owned transaction sentinel may predate this helper's
        // potentially expensive archive/live preflight.  Let strict callers
        // reject a stale rollback capture at the last read-only boundary;
        // internal rollback deliberately omits this gate so partial recovery
        // of every still-writable surface remains possible.
        if let preMutationFreshnessCheck,
           (!preMutationFreshnessCheck() || targetSentinel.killCount() > 0) {
            out.errors.append("target relaunched after rollback capture; destructive profile apply was not started")
            log("switch aborted: caller freshness guard failed at the mutation boundary")
            return out
        }
        _ = sweepKeychain(target.keywords, groups: scope.keychainGroups, tombstones: false)
        if !lastKeychainSweepSucceeded {
            let detail = lastKeychainSweepFailure.map { ": \($0)" } ?? ""
            out.errors.append("keychain sweep failed and was rolled back\(detail)")
            if strictLiveApplicability { return out }
            log("rollback: keychain sweep failed; continuing container/system/cookie/TCC recovery")
        }
        // APN token rows: purge current so the restore below applies the
        // profile's own rows (every activation = purge current + restore own).
        _ = sweepAPNRows()
        if !lastAPNSweepSucceeded {
            out.errors.append("APN token sweep failed")
            if strictLiveApplicability { return out }
            log("rollback: APN token sweep failed; continuing recovery")
        }
        out.liveStateModified = true
        killDaemon("containermanagerd")
        killChurnDaemons()
        let stopChurnSentinel = startChurnSentinel()
        var restoreChurnSentinelStopped = false
        defer {
            if !restoreChurnSentinelStopped { stopChurnSentinel() }
        }
        var wiped = 0
        for mc in matched { wiped += wipeContainer(mc.path) }
        killDaemon("cfprefsd")
        log("switch nuke: wiped \(wiped) item(s) from \(matched.count) container(s)")
        var wipeResidual = 0
        for mc in matched {
            let n = payloadEntryCount(mc.path)
            wipeResidual += n == Int.max ? 1 : n
        }
        let containerWipeOK = wipeResidual == 0
        log("verify switch-nuke containers: \(containerWipeOK ? "PASS (0 payload items)" : "FAIL (\(wipeResidual) payload items remain)")")
        if !containerWipeOK {
            out.errors.append("container wipe left \(wipeResidual) payload item(s)")
        }
        _ = captureAndWipeSystemDirs(target.keywords, archive: nil)
        let systemDeleteOK = lastSystemOperationSucceeded
        _ = captureAndDropCookies(target.keywords, archive: nil)
        let cookieDeleteOK = lastCookieOperationSucceeded
        _ = captureAndResetTCC(target.keywords, archive: nil)
        let tccDeleteOK = lastTCCOperationSucceeded
        if !systemDeleteOK { out.errors.append("system state deletion failed") }
        if !cookieDeleteOK { out.errors.append("cookie deletion failed") }
        if !tccDeleteOK { out.errors.append("TCC deletion failed") }
        let residual = keychainResidual(target.keywords, groups: scope.keychainGroups)
        log("verify switch-nuke keychain: \(residual == 0 ? "PASS" : "FAIL (\(residual))")")
        if residual != 0 {
            out.errors.append(
                residual < 0
                    ? "keychain cleanup residual could not be verified"
                    : "keychain cleanup left \(residual) scoped row(s)"
            )
        }

        // ---- restore half ----
        // Restore main credentials and sync mirror/queue rows under one
        // SQLite transaction. A failure in either half rolls back both.
        let restoredKeychain = restoreKeychainSnapshot(
            mainRows: archivedKeychainRows,
            auxiliaryRows: archivedAuxiliaryRows
        )
        out.keychainRestored = restoredKeychain.main
        out.keychainAuxRestored = restoredKeychain.auxiliary

        // APN token rows: the purge already ran in the nuke half; restoring
        // the archived set returns this profile's own tokens to the live DB so
        // the next registration serves them (per-account token stability).
        out.apnRestored = restoreAPNRows(archivedAPNRows, reloadRegistry: false)
        out.apnRegistryReloaded = false
        if !lastAPNRestoreSucceeded {
            out.errors.append("APN token restore did not verify (UUID readback mismatch)")
        }

        // containers: write into the CURRENT container for each identifier
        // (UUIDs change across reinstalls; the metadata identifier is stable).
        // Native-first, mirroring the save: the just-wiped container is nearly
        // empty and mobile-owned, so writes just work — no pre-open storm.
        var containerRestoreOK = true
        for item in archived {
            guard let mc = currentByKey[item.key] else {
                containerRestoreOK = false
                continue
            }
            let src = item.src
            var n = copyContainerPayload(src: src, dst: mc.path)
            // dst-side refusals: open ONLY the failed items' parent dirs
            // (never the whole container), then retry the missing items.
            // Unreadable stragglers get a full mode/flags/size post-mortem;
            // every archived item remains required, including caches.
            if !lastCopyFailed.isEmpty {
                log("containers: \(lastCopyFailed.count) dst-side refusal(s) — opening parent dir(s), retrying")
                let parents = Set(lastCopyFailed.map { (mc.path + String($0.path.dropFirst(src.count)) as NSString).deletingLastPathComponent })
                for p in parents { _ = openTree(p) }
                for f in lastCopyFailed {
                    let rel = String(f.path.dropFirst(src.count))
                    let d = mc.path + rel
                    try? fm.createDirectory(atPath: (d as NSString).deletingLastPathComponent, withIntermediateDirectories: true)
                    var existing = stat()
                    if lstat(d, &existing) == 0 { _ = removeItem(d) }
                    let restored = copyTreeEscalated(src: f.path, dst: d)
                    var restoredStatus = stat()
                    if lstat(d, &restoredStatus) == 0 {
                        n += restored
                    } else {
                        containerRestoreOK = false
                        out.errors.append("restore write failed for \(mc.identifier)\(rel)")
                        var fst = stat()
                        if lstat(f.path, &fst) == 0 {
                            log("containers: restore FAILED \(rel) [mode=\(String(fst.st_mode, radix: 8)) flags=0x\(String(fst.st_flags, radix: 16)) size=\(fst.st_size)]")
                        } else {
                            log("containers: restore FAILED \(rel) [src gone]")
                        }
                    }
                }
            }
            log("containers: restored \(n) copy unit(s) into \(mc.identifier); final manifest verification pending")
            // Registration metadata belongs to the current allocation and is
            // verified separately. The complete payload is SHA-verified once,
            // after identity activation, so daemon rewrites are covered too.
            var registrationOK = registrationMetadataIsValid(mc.path, identifier: mc.identifier)
            log("verify restore \(mc.identifier): metadata \(registrationOK ? "intact" : "INVALID")")
            if !registrationOK {
                // Rebase archived metadata onto the current container UUID;
                // never copy an old allocation UUID verbatim after reinstall.
                let profileMeta = "\(src)/.com.apple.mobile_container_manager.metadata.plist"
                if fm.fileExists(atPath: profileMeta),
                   writeRegistrationMetadata(from: profileMeta, to: mc.path, identifier: mc.identifier) {
                    log("verify restore \(mc.identifier): metadata rebased from profile")
                } else if repairRegistrationMetadata(mc.path, identifier: mc.identifier) {
                    log("verify restore \(mc.identifier): metadata synthesized from donor container")
                } else {
                    log("verify restore \(mc.identifier): metadata MISSING, no donor — MCM may regenerate on launch")
                }
                registrationOK = registrationMetadataIsValid(mc.path, identifier: mc.identifier)
                if !registrationOK {
                    containerRestoreOK = false
                    out.errors.append("registration metadata invalid for \(mc.identifier)")
                    log("verify restore \(mc.identifier): metadata repair failed")
                }
            }
        }

        // system dirs + cookies + tcc
        out.systemRestored = restoreSystemDirs(archive: "\(dir)/system")
        let systemIntegrityOK = lastSystemOperationSucceeded
        let hasFullCookieSnapshot = archiveManifest.entries.contains {
            $0.relativePath == "system/safari-cookies"
                || $0.relativePath.hasPrefix("system/safari-cookies/")
        }
        let cookieRestoreOK: Bool
        if hasFullCookieSnapshot {
            // Cookies.binarycookies was restored byte-for-byte as part of the
            // complete shared Cookies root. Rebuilding it from JSON would alter
            // the file and defeat exact manifest verification.
            out.cookiesRestored = expectedCookies
            lastCookieOperationSucceeded = true
            cookieRestoreOK = true
        } else {
            // Compatibility path for profiles captured before full shared-web
            // snapshots were introduced.
            out.cookiesRestored = restoreCookies(archive: dir, keywords: target.keywords)
            cookieRestoreOK = lastCookieOperationSucceeded
        }
        out.tccRestored = restoreTCC(archive: dir, keywords: target.keywords)
        let tccRestoreOK = lastTCCOperationSucceeded
        let systemOK = systemIntegrityOK && out.systemRestored == expectedSystem
        let cookiesOK = cookieRestoreOK && out.cookiesRestored == expectedCookies
        let tccOK = ProfileEngine.tccHandlingDisabled
            || (tccRestoreOK && out.tccRestored == expectedTCC)
        if !systemOK { out.errors.append("system state restore incomplete (\(out.systemRestored)/\(expectedSystem))") }
        if !cookiesOK { out.errors.append("cookie restore incomplete (\(out.cookiesRestored)/\(expectedCookies))") }
        if !tccOK { out.errors.append("TCC restore incomplete (\(out.tccRestored)/\(expectedTCC))") }

        // Install fingerprint replay: exact recorded dates for every surviving
        // surface + iTunesMetadata symmetry. Runs after every content write
        // (container copy, registration rebasing, system restore) so nothing
        // later rewrites the stamps; identity activation touches only MG/lsd.
        let fingerprintRestore = restoreInstallFingerprint(
            dir: dir,
            currentByKey: currentByKey,
            bundleIdentifiers: Set(scope.bundleIdentifiers)
        )
        if fingerprintRestore.failed > 0 {
            out.errors.append("install fingerprint restore left \(fingerprintRestore.failed) failure(s)")
        }

        // Stage the archived MobileGestalt payload before touching identifier
        // stores. applyIdentifiers then reloads lsd and the helper together and
        // reports their verification independently.
        var stagedGestalt: (uuid1: String, uuid2: String)?
        if let identity {
            if writeGestalt(identity.mgUUID1, identity.mgUUID2) {
                stagedGestalt = (uuid1: identity.mgUUID1, uuid2: identity.mgUUID2)
            } else {
                out.errors.append("MobileGestalt restore write failed")
            }
        } else {
            out.errors.append("profile MobileGestalt archive is empty or invalid")
        }

        if let savedIdentifiers = identity?.identifiers, !savedIdentifiers.isEmpty {
            let identityApply = applyIdentifiers(
                savedIdentifiers,
                expectedGestalt: stagedGestalt,
                additionalDaemons: protectedCacheDaemons
            )
            if !identityApply.identifiersOK {
                out.errors.append("idfv/idfa restore failed")
            }
            out.mgOK = stagedGestalt != nil && identityApply.gestaltRuntimeReady
            if stagedGestalt != nil && !identityApply.gestaltRuntimeReady {
                out.errors.append("MobileGestalt runtime cache invalidation failed during restore")
            }
            if identityApply.requiresReboot {
                out.requiresReboot = true
                out.errors.append("identity daemon reload requires a reboot")
            }
            out.apnRegistryReloaded = identityApply.additionalDaemons["apsd"] == true
            lastAPNRegistryReloaded = out.apnRegistryReloaded
            let failedDaemons = identityApply.additionalDaemons
                .filter { !$0.value }
                .map { $0.key }
                .sorted()
            if !failedDaemons.isEmpty {
                out.errors.append("protected daemon invalidation failed during restore: \(failedDaemons.joined(separator: ", "))")
            }
            if !out.apnRegistryReloaded {
                log("apn: registry reload failed in the shared daemon batch; restored rows remain verified in DB")
            }
        } else {
            out.errors.append("profile identifier archive is empty or invalid")
        }
        if stagedGestalt != nil && !out.mgOK {
            let error = "MobileGestalt runtime cache invalidation failed during restore"
            if !out.errors.contains(error) { out.errors.append(error) }
            log("gestalt: staged restore did not reach a verified runtime reload")
        }

        // The shared identity/protected-daemon batch above exit-proved the old
        // cfprefsd and securityd instances after every restore write committed.
        // Do not start a second launchd session or signal their fresh clean
        // replacements here.

        // Force the keychain service through an actual SecItem request, then
        // verify after that synchronous adoption point. The old verifier read
        // only while the daemon was quiesced and could report a false PASS.
        let securitydReady = settleSecurityd()
        if !securitydReady {
            out.errors.append("keychain service was unavailable after restore")
        }
        let firstSnapshot = captureKeychainSnapshot(
            target.keywords,
            groups: scope.keychainGroups,
            quiesceSecurityd: false
        )
        let firstRows = firstSnapshot.main
        let firstAuxiliaryRows = firstSnapshot.auxiliary
        let firstCaptureOK = lastKeychainCaptureSucceeded
            && lastKeychainAuxCaptureSucceeded
        let firstExact = firstCaptureOK
            && keychainRowsMatchExactly(expected: archivedKeychainRows, actual: firstRows)
            && keychainRowsMatchExactly(expected: archivedAuxiliaryRows, actual: firstAuxiliaryRows)
        usleep(750_000)
        let restoredSnapshot = captureKeychainSnapshot(
            target.keywords,
            groups: scope.keychainGroups,
            quiesceSecurityd: false
        )
        let restoredRows = restoredSnapshot.main
        let restoredAuxiliaryRows = restoredSnapshot.auxiliary
        let secondCaptureOK = lastKeychainCaptureSucceeded
            && lastKeychainAuxCaptureSucceeded
        let present = restoredRows.count
        let keychainAfterAdoptionOK = secondCaptureOK
            && out.keychainRestored == archivedKeychainRows.count
            && lastKeychainAuxRestoreSucceeded
            && out.keychainAuxRestored == archivedAuxiliaryRows.count
            && firstExact
            && keychainRowsMatchExactly(expected: archivedKeychainRows, actual: restoredRows)
            && keychainRowsMatchExactly(expected: archivedAuxiliaryRows, actual: restoredAuxiliaryRows)
        log("verify keychain exact rows after securityd adoption: \(keychainAfterAdoptionOK ? "PASS (stable across two reads)" : "FAIL")")

        let finalIntegrityStarted = ProcessInfo.processInfo.systemUptime
        let finalContainerErrors = finalRestoredContainerErrors(
            target: target,
            scope: scope,
            archived: archived,
            manifest: archiveManifest
        )
        let finalContainersOK = finalContainerErrors.isEmpty
        out.errors.append(contentsOf: finalContainerErrors)
        let finalSystemErrors = finalRestoredSystemErrors(
            target: target,
            dir: dir,
            manifest: archiveManifest
        )
        let finalSystemOK = finalSystemErrors.isEmpty
        out.errors.append(contentsOf: finalSystemErrors)
        log(String(
            format: "timing: final container + system hash %.3fs",
            ProcessInfo.processInfo.systemUptime - finalIntegrityStarted
        ))
        let finalCookiesOK = archivedCookiesMatchCurrentState(
            dir: dir,
            keywords: target.keywords
        )
        if !finalCookiesOK {
            out.errors.append("cookie state changed after identity activation")
        }
        let finalTCCOK: Bool
        if ProfileEngine.tccHandlingDisabled {
            log("final post-identity TCC verification skipped (handling disabled)")
            finalTCCOK = true
        } else {
            finalTCCOK = archivedTCCMatchesCurrentState(
                dir: dir,
                keywords: target.keywords
            )
        }
        if !finalTCCOK {
            out.errors.append("TCC state changed after identity activation")
        }

        // The manifest walks above can be comparatively expensive. One final
        // read closes that window while retaining the two-read adoption proof.
        let finalKeychainSnapshot = captureKeychainSnapshot(
            target.keywords,
            groups: scope.keychainGroups,
            quiesceSecurityd: false
        )
        let finalKeychainOK = lastKeychainCaptureSucceeded
            && lastKeychainAuxCaptureSucceeded
            && keychainRowsMatchExactly(expected: archivedKeychainRows, actual: finalKeychainSnapshot.main)
            && keychainRowsMatchExactly(expected: archivedAuxiliaryRows, actual: finalKeychainSnapshot.auxiliary)
        let keychainOK = keychainAfterAdoptionOK && finalKeychainOK
        log("final post-surface keychain verification: \(finalKeychainOK ? "PASS" : "FAIL")")
        if !keychainOK {
            out.errors.append("keychain restore did not preserve exact rows (\(finalKeychainSnapshot.main.count)/\(archivedKeychainRows.count))")
        }
        stopChurnSentinel()
        restoreChurnSentinelStopped = true
        let targetRelaunches = targetSentinel.stop()
        targetSentinelStopped = true
        out.targetRelaunches += targetRelaunches
        let targetStayedDead = targetRelaunches == 0
        log("verify target stayed dead during restore: \(targetStayedDead ? "PASS" : "FAIL (\(targetRelaunches) relaunch(es) killed)")")
        if !targetStayedDead {
            out.errors.append("target relaunched during restore; retry after respring")
        }
        out.verified = residual == 0
            && containerWipeOK
            && containerRestoreOK
            && keychainOK
            && securitydReady
            && targetStayedDead
            && systemOK
            && cookiesOK
            && tccOK
            && finalContainersOK
            && finalSystemOK
            && finalCookiesOK
            && finalTCCOK
            && out.mgOK
            && out.errors.isEmpty
        if !out.errors.isEmpty {
            log("switch errors: \(out.errors.joined(separator: "; "))")
        }
        log("=== switch done (kc=\(present) items=\(out.containerItems) sys=\(out.systemRestored) tcc=\(out.tccRestored) cookies=\(out.cookiesRestored) mg=\(out.mgOK ? "ok" : "fail") verified=\(out.verified)) ===")
        return out
    }

    // SWITCH = capture the current live state once, optionally install that
    // verified capture as the active profile's check-in, apply the destination,
    // and restore the same capture if mutation-phase verification fails.
    func switchToProfile(
        target: ProfileTargetDef,
        dir: String,
        checkInDir: String? = nil
    ) -> ProfileSwitchOutcome {
        let operationStarted = ProcessInfo.processInfo.systemUptime
        defer {
            let elapsed = ProcessInfo.processInfo.systemUptime - operationStarted
            log(String(format: "timing: switch transaction %.3fs", elapsed))
        }
        guard !RemoteCall.launchdRemoteCallRequiresReboot()
            || RemoteCall.repairLaunchdResidueIfNeeded() else {
            var out = ProfileSwitchOutcome()
            out.requiresReboot = true
            out.errors.append("A previous launchd identity-daemon reload could not be cleaned up safely. Reboot before switching profiles.")
            log("profile switch rejected: launchd RemoteCall is quarantined for this boot")
            return out
        }
        guard mgr.beginIDFVTransaction() else {
            var out = ProfileSwitchOutcome()
            out.errors.append("IDFV respring already committed before profile switch")
            return out
        }
        defer { mgr.endIDFVTransaction() }
        defer {
            clearPreparedKeychainAccess()
            vfs_restore_permissions()
        }
        var out = ProfileSwitchOutcome()

        // A switch is necessarily a write operation. Reserve the main DB and
        // its current WAL/SHM before manifest checks inspect any other
        // protected paths, then reuse this reservation through destination
        // apply and (if needed) rollback.
        guard prepareKeychainAccess(writable: true) != nil else {
            let detail = lastKeychainAccessFailure.map { ": \($0)" } ?? ""
            out.errors.append("keychain database or live WAL is inaccessible for switching\(detail)")
            return out
        }

        let destinationErrors = preflightProfileArchive(
            target: target,
            dir: dir,
            requireAuthenticatedSession: true,
            strictLiveApplicability: true,
            validateManifestDatabases: false,
            // This early pass rejects incompatible/malformed profiles before
            // the recovery capture. applyProfile performs the one complete
            // SHA inventory immediately before any live-state mutation.
            verifyManifestInventory: false
        )
        guard destinationErrors.isEmpty else {
            out.errors = destinationErrors
            log("switch transaction: destination preflight failed before live-state capture")
            return out
        }
        if let checkInDir,
           (checkInDir as NSString).standardizingPath == (dir as NSString).standardizingPath {
            out.errors.append("active profile check-in destination equals the profile being activated")
            return out
        }

        let parent = (dir as NSString).deletingLastPathComponent
        do {
            let required = try ProfileArchiveManifestStore.requiredBytesForRollback(
                at: URL(fileURLWithPath: dir, isDirectory: true)
            )
            guard let available = availableCapacity(at: parent) else {
                out.errors.append("available storage could not be measured safely")
                return out
            }
            guard available >= required else {
                out.errors.append("insufficient storage for transactional rollback (need \(required) bytes, have \(available))")
                return out
            }
        } catch {
            out.errors.append("rollback storage preflight failed: \(error.localizedDescription)")
            return out
        }

        guard quiesceTarget(target.keywords) else {
            out.errors.append("target app would not stay terminated before rollback capture")
            return out
        }
        var transactionTargetSentinel = startTargetSentinelMonitor(target.keywords)
        killChurnDaemons()
        var stopTransactionChurn = startChurnSentinel()
        var transactionSentinelsStopped = false
        defer {
            if !transactionSentinelsStopped {
                stopTransactionChurn()
                _ = transactionTargetSentinel.stop()
            }
        }

        let temporaryRecoveryDir = "\(parent)/.switch-recovery-\(UUID().uuidString)"
        let recoveryCapture = captureState(
            target: target,
            dir: temporaryRecoveryDir,
            requireAuthenticatedSession: false,
            reserveWritableKeychainAccess: true
        ).outcome
        let captureRelaunches = transactionTargetSentinel.killCount()
        guard recoveryCapture.archiveVerified,
              recoveryCapture.verified,
              captureRelaunches == 0 else {
            try? fm.removeItem(atPath: temporaryRecoveryDir)
            out.errors = recoveryCapture.errors
            if captureRelaunches > 0 {
                out.errors.append("target relaunched during rollback capture")
            }
            if out.errors.isEmpty { out.errors.append("rollback archive capture did not verify") }
            log("switch transaction: recovery capture failed; destination was not applied")
            return out
        }
        var recoveryDir = temporaryRecoveryDir
        var recoveryIsTemporary = true
        if let checkInDir {
            if let installError = installCapturedProfileArchive(
                stagedDir: temporaryRecoveryDir,
                destinationDir: checkInDir
            ) {
                out.errors.append(installError)
                out.recoveryArchivePath = fm.fileExists(atPath: temporaryRecoveryDir)
                    ? temporaryRecoveryDir
                    : nil
                log("switch transaction: active-profile check-in install failed; destination was not applied")
                return out
            }
            recoveryDir = checkInDir
            recoveryIsTemporary = false
            out.checkedInProfile = recoveryCapture
            log("switch transaction: recovery capture installed as active-profile check-in")
        }
        // captureState already created, stabilized and semantically validated
        // the recovery manifest. Do not hash the same internal archive again.
        // The rollback capture is only trustworthy while the target has stayed
        // dead continuously. Do not baseline away a relaunch observed here.
        let preDestinationRelaunches = transactionTargetSentinel.killCount()
        guard preDestinationRelaunches == 0 else {
            if recoveryIsTemporary { try? fm.removeItem(atPath: recoveryDir) }
            out.errors.append("target relaunched after rollback capture; destination was not applied")
            log("switch transaction: target relaunched during recovery preflight; destination was not applied")
            return out
        }

        let destinationKillBaseline = preDestinationRelaunches
        out = applyProfile(
            target: target,
            dir: dir,
            requireAuthenticatedSession: true,
            strictLiveApplicability: true,
            preMutationFreshnessCheck: {
                transactionTargetSentinel.killCount() == destinationKillBaseline
            }
        )
        out.checkedInProfile = checkInDir == nil ? nil : recoveryCapture
        let destinationOuterRelaunches = transactionTargetSentinel.killCount() - destinationKillBaseline
        var mutationSawTargetRelaunch = out.targetRelaunches > 0
            || destinationOuterRelaunches > 0
        if destinationOuterRelaunches > 0 {
            out.verified = false
            out.errors.append("target relaunched during destination transaction")
        }

        if out.verified {
            stopTransactionChurn()
            let destinationFinalKills = transactionTargetSentinel.stop()
            transactionSentinelsStopped = true
            let destinationFinalRelaunches = destinationFinalKills - destinationKillBaseline
            if destinationFinalRelaunches == 0 {
                clearPasteboard()
                if recoveryIsTemporary {
                    do {
                        try fm.removeItem(atPath: recoveryDir)
                    } catch {
                        out.recoveryArchivePath = recoveryDir
                        log("switch transaction: destination succeeded; recovery cleanup deferred at \(recoveryDir): \(error.localizedDescription)")
                    }
                }
                return out
            }

            out.verified = false
            out.errors.append("target relaunched while destination verification was finishing")
            mutationSawTargetRelaunch = true

            // Obtaining an exact final count stops the old guards.  Re-establish
            // both before preflighting or applying the automatic rollback.
            transactionTargetSentinel = startTargetSentinelMonitor(target.keywords)
            killChurnDaemons()
            stopTransactionChurn = startChurnSentinel()
            transactionSentinelsStopped = false
        }

        guard out.liveStateModified else {
            if !transactionSentinelsStopped {
                stopTransactionChurn()
                let destinationFinalKills = transactionTargetSentinel.stop()
                transactionSentinelsStopped = true
                let destinationFinalRelaunches = destinationFinalKills - destinationKillBaseline
                if destinationFinalRelaunches > 0 {
                    out.errors.append("target relaunched during destination transaction")
                }
            }
            if recoveryIsTemporary { try? fm.removeItem(atPath: recoveryDir) }
            return out
        }

        out.rollbackAttempted = true
        let rollbackKillBaseline = transactionTargetSentinel.killCount()
        if rollbackKillBaseline > destinationKillBaseline {
            mutationSawTargetRelaunch = true
        }
        let rollback = applyProfile(
            target: target,
            dir: recoveryDir,
            requireAuthenticatedSession: false,
            strictLiveApplicability: false
        )
        stopTransactionChurn()
        let rollbackFinalKills = transactionTargetSentinel.stop()
        transactionSentinelsStopped = true
        let rollbackOuterRelaunches = rollbackFinalKills - rollbackKillBaseline
        out.liveStateModified = true
        out.rollbackErrors = rollback.errors
        out.requiresReboot = out.requiresReboot || rollback.requiresReboot
        if rollbackOuterRelaunches > 0 {
            out.rollbackErrors.append("target relaunched during rollback transaction")
        }
        if mutationSawTargetRelaunch {
            out.rollbackErrors.append("target relaunched during the failed destination transaction; exact rollback cannot be certified")
        }
        out.rollbackSucceeded = rollback.verified
            && rollbackOuterRelaunches == 0
            && !mutationSawTargetRelaunch

        if out.rollbackSucceeded {
            if recoveryIsTemporary {
                do {
                    try fm.removeItem(atPath: recoveryDir)
                } catch {
                    out.recoveryArchivePath = recoveryDir
                    log("switch transaction: rollback succeeded; recovery cleanup deferred at \(recoveryDir): \(error.localizedDescription)")
                }
            }
            log("switch transaction: destination failed; original live state restored exactly")
        } else {
            out.recoveryArchivePath = recoveryDir
            if out.rollbackErrors.isEmpty { out.rollbackErrors.append("rollback verification failed") }
            log("switch transaction: destination and rollback failed; recovery preserved at \(recoveryDir)")
        }
        return out
    }
}

// MARK: - Cookie jar (same .binarycookies v1 reader/writer as the nuke)

struct ProfileCookieJar {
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
        guard b.count >= 8, b[0] == 0x63, b[1] == 0x6F, b[2] == 0x6F, b[3] == 0x6B else { return nil }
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

    static func build(records: [[UInt8]]) -> Data {
        var pageSize = 8 + 4 * records.count + 4
        for r in records { pageSize += r.count }
        var out: [UInt8] = [0x63, 0x6F, 0x6F, 0x6B]
        out += [0, 0, 0, 1]
        out += [UInt8((pageSize >> 24) & 0xFF), UInt8((pageSize >> 16) & 0xFF),
                UInt8((pageSize >> 8) & 0xFF), UInt8(pageSize & 0xFF)]
        out += [0x00, 0x01, 0x00, 0x00]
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
        out += [0, 0, 0, 0]
        return Data(out)
    }
}

// MARK: - Store-mode zip writer (profile export)

enum ProfileZip {
    private static let crcTable: [UInt32] = (0...255).map { i -> UInt32 in
        var c = UInt32(i)
        for _ in 0..<8 { c = (c & 1) != 0 ? (0xEDB88320 ^ (c >> 1)) : (c >> 1) }
        return c
    }

    private static func crc32(_ data: Data) -> UInt32 {
        var c: UInt32 = 0xFFFFFFFF
        for b in data { c = crcTable[Int((c ^ UInt32(b)) & 0xFF)] ^ (c >> 8) }
        return c ^ 0xFFFFFFFF
    }

    private struct Entry {
        let name: String
        let data: Data
        let crc: UInt32
        let offset: UInt32
    }

    // Zip a whole directory tree (store mode — no compression, no deps).
    static func zipDirectory(srcDir: String, to url: URL) throws {
        let fm = FileManager.default
        var entries: [(name: String, data: Data)] = []
        let base = (srcDir as NSString).standardizingPath
        guard let en = fm.enumerator(atPath: base) else { throw NSError(domain: "ProfileZip", code: 1) }
        while let rel = en.nextObject() as? String {
            let full = "\(base)/\(rel)"
            var isDir: ObjCBool = false
            guard fm.fileExists(atPath: full, isDirectory: &isDir), !isDir.boolValue else { continue }
            guard let data = fm.contents(atPath: full) else { continue }
            entries.append((rel.replacingOccurrences(of: "\\", with: "/"), data))
        }
        if entries.isEmpty { throw NSError(domain: "ProfileZip", code: 2, userInfo: [NSLocalizedDescriptionKey: "empty profile dir"]) }

        var out = Data()
        var central: [Entry] = []
        for e in entries {
            let nameData = Data(e.name.utf8)
            let crc = crc32(e.data)
            let offset = UInt32(out.count)
            var header = Data()
            header.append(contentsOf: [0x50, 0x4B, 0x03, 0x04]) // local header sig
            header.append(contentsOf: withUnsafeBytes(of: UInt16(20).littleEndian) { Array($0) })
            header.append(contentsOf: withUnsafeBytes(of: UInt16(0).littleEndian) { Array($0) }) // flags
            header.append(contentsOf: withUnsafeBytes(of: UInt16(0).littleEndian) { Array($0) }) // store
            header.append(contentsOf: withUnsafeBytes(of: UInt16(0).littleEndian) { Array($0) }) // time
            header.append(contentsOf: withUnsafeBytes(of: UInt16(0).littleEndian) { Array($0) }) // date
            header.append(contentsOf: withUnsafeBytes(of: crc.littleEndian) { Array($0) })
            header.append(contentsOf: withUnsafeBytes(of: UInt32(e.data.count).littleEndian) { Array($0) })
            header.append(contentsOf: withUnsafeBytes(of: UInt32(e.data.count).littleEndian) { Array($0) })
            header.append(contentsOf: withUnsafeBytes(of: UInt16(nameData.count).littleEndian) { Array($0) })
            header.append(contentsOf: withUnsafeBytes(of: UInt16(0).littleEndian) { Array($0) }) // extra len
            out.append(header)
            out.append(nameData)
            out.append(e.data)
            central.append(Entry(name: e.name, data: e.data, crc: crc, offset: offset))
        }
        let cdStart = UInt32(out.count)
        for e in central {
            let nameData = Data(e.name.utf8)
            var rec = Data()
            rec.append(contentsOf: [0x50, 0x4B, 0x01, 0x02])
            rec.append(contentsOf: withUnsafeBytes(of: UInt16(20).littleEndian) { Array($0) })
            rec.append(contentsOf: withUnsafeBytes(of: UInt16(20).littleEndian) { Array($0) })
            rec.append(contentsOf: withUnsafeBytes(of: UInt16(0).littleEndian) { Array($0) })
            rec.append(contentsOf: withUnsafeBytes(of: UInt16(0).littleEndian) { Array($0) })
            rec.append(contentsOf: withUnsafeBytes(of: UInt16(0).littleEndian) { Array($0) })
            rec.append(contentsOf: withUnsafeBytes(of: UInt16(0).littleEndian) { Array($0) })
            rec.append(contentsOf: withUnsafeBytes(of: e.crc.littleEndian) { Array($0) })
            rec.append(contentsOf: withUnsafeBytes(of: UInt32(e.data.count).littleEndian) { Array($0) })
            rec.append(contentsOf: withUnsafeBytes(of: UInt32(e.data.count).littleEndian) { Array($0) })
            rec.append(contentsOf: withUnsafeBytes(of: UInt16(nameData.count).littleEndian) { Array($0) })
            rec.append(contentsOf: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]) // extra/comment/internal/external attrs
            rec.append(contentsOf: withUnsafeBytes(of: e.offset.littleEndian) { Array($0) })
            out.append(rec)
            out.append(nameData)
        }
        let cdSize = UInt32(out.count) - cdStart
        var end = Data()
        end.append(contentsOf: [0x50, 0x4B, 0x05, 0x06])
        end.append(contentsOf: withUnsafeBytes(of: UInt16(0).littleEndian) { Array($0) })
        end.append(contentsOf: withUnsafeBytes(of: UInt16(0).littleEndian) { Array($0) })
        end.append(contentsOf: withUnsafeBytes(of: UInt16(central.count).littleEndian) { Array($0) })
        end.append(contentsOf: withUnsafeBytes(of: UInt16(central.count).littleEndian) { Array($0) })
        end.append(contentsOf: withUnsafeBytes(of: cdSize.littleEndian) { Array($0) })
        end.append(contentsOf: withUnsafeBytes(of: cdStart.littleEndian) { Array($0) })
        end.append(contentsOf: withUnsafeBytes(of: UInt16(0).littleEndian) { Array($0) })
        out.append(end)
        try out.write(to: url)
    }
}
