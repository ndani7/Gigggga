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

// MARK: - Target definitions (mirrors ContentView.nukeTargets)

struct ProfileTargetDef {
    let label: String
    let keywords: [String]
    let groups: [String]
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
    ]
}

// MARK: - Outcomes

struct ProfileSaveOutcome {
    var keychainCaptured = 0
    var keychainAuxCaptured = 0
    var keychainDeleted = 0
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
    var verified = false
    var errors: [String] = []
}

// Stable category codes for the long profile/save/switch error strings. These
// make a pasted log actionable without having to read all surrounding lines.
// Codes are diagnostic only: the original human-readable error is always kept.
func geckoProfileDiagnosticCode(for errors: [String]) -> String {
    let text = errors.joined(separator: " | ").lowercased()
    let rules: [(String, [String])] = [
        ("GE-KC-001", ["keychain database or live wal", "vfs access failed for database", "keychain database or live wal/shm"]),
        ("GE-KC-002", ["keychain capture failed", "keychain snapshot predates", "no keychain credentials", "zero keychain credentials"]),
        ("GE-KC-003", ["keychain capture lost", "keychain.json is corrupt", "keychain archive failed"]),
        ("GE-KC-004", ["keychain schema could not be fingerprinted", "keychain schema", "keychain synchronization-state"]),
        ("GE-KC-005", ["keychain sweep failed", "keychain restore did not preserve"]),
        ("GE-KC-006", ["keychain service was unavailable", "keychain_access"]),
        ("GE-ARC-001", ["manifest creation failed", "manifest was not written", "manifest read failed", "manifest.json"]),
        ("GE-ARC-002", ["profile contains zero", "profile identity.json", "profile keychain.json", "profile cookies.json", "profile tcc.json"]),
        ("GE-ARC-003", ["identity archive is empty", "profile mobilegestalt identity", "identity.json is missing", "identity archive contains"]),
        ("GE-SCOPE-001", ["target application bundle not found", "no application container found"]),
        ("GE-SCOPE-002", ["target signed entitlements could not be read", "entitlement"]),
        ("GE-SCOPE-003", ["keychain access groups could not be resolved", "authentication scope"]),
        ("GE-TGT-001", ["target relaunched"]),
        ("GE-TGT-002", ["would not stay terminated", "would not stay dead"]),
        ("GE-CNT-001", ["container capture incomplete", "restore incomplete", "restore write failed"]),
        ("GE-CNT-002", ["container reset left", "container wipe left", "container state reappeared"]),
        ("GE-SYS-001", ["system state capture failed", "system state archive incomplete", "system restore", "system state deletion failed", "system state reappeared"]),
        ("GE-CKY-001", ["cookie capture failed", "cookie archive was not written", "cookie restore", "cookie state changed", "cookie deletion failed", "cookies.json"]),
        ("GE-TCC-001", ["tcc capture failed", "tcc archive was not written", "tcc restore", "tcc state changed", "tcc deletion failed", "tcc.json"]),
        ("GE-ID-001", ["lsd exact process identity", "identity applicability preflight", "identity archive preflight", "no current idfv identifier store", "mobilegestalt cache is not writable", "kernel access is not ready for identity", "idfv/idfa rotation"]),
        ("GE-MG-001", ["gestalt", "mobilegestalt"]),
        ("GE-IDFV-001", ["idfv", "idfa"]),
        ("GE-LD-001", ["launchd identity", "requires a reboot", "quarantined"]),
        ("GE-RB-001", ["rollback"]),
        ("GE-FS-001", ["insufficient storage", "storage could not be measured", "profile directory create", "directory create"]),
    ]
    for (code, needles) in rules where needles.contains(where: { text.contains($0) }) {
        return code
    }
    return "GE-PROFILE-999"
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

    private func isVolatileContainerRelativePath(_ relativePath: String) -> Bool {
        let components = relativePath.split(separator: "/", omittingEmptySubsequences: true)
        guard components.count == 2, components[0].lowercased() == "documents" else {
            return false
        }
        let name = components[1].lowercased()
        if name == "current_app_state" { return true }
        guard name.hasPrefix("time_in_app_") else { return false }
        return name.hasSuffix(".db-wal")
            || name.hasSuffix(".db-shm")
            || name.hasSuffix(".db-journal")
    }

    private func relativeContainerPath(_ path: String, root: String) -> String? {
        if path == root { return "" }
        guard path.hasPrefix(root + "/") else { return nil }
        return String(path.dropFirst(root.count + 1))
    }

    @discardableResult
    private func pruneVolatileContainerEntries(at root: String) -> Int {
        let documents = "\(root)/Documents"
        guard let names = listDir(documents) else { return 0 }
        var removed = 0
        for name in names {
            let relativePath = "Documents/\(name)"
            guard isVolatileContainerRelativePath(relativePath) else { continue }
            if removeItem("\(documents)/\(name)") { removed += 1 }
        }
        return removed
    }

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
    private var preparedKeychainPath: String?
    private var preparedKeychainWritable = false
    private var lastKeychainAccessFailure: String?

    // Daemons that recreate files mid-wipe — the ENOTEMPTY treadmill that
    // makes uid-501 0777 dirs refuse to delete. NOTE: cacheDelete's
    // process is literally named "deleted"; the time_in_app dbs are churned
    // by duetexpertd. They respawn fast, so container wipes run under a
    // sentinel that keeps them down for the whole window.
    private let churnDaemons = ["cloudd", "bird", "nsurlsessiond", "deleted", "duetexpertd"]

    private func killChurnDaemons() {
        for name in churnDaemons { killDaemon(name) }
    }

    private func silentlyKillIfRunning(_ name: String) {
        if let pid = findPid(name) { kill(pid, SIGKILL) }
    }

    private final class SentinelStopBox {
        private let lock = NSLock()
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

    // Re-kills the churn set every 200 ms until the returned closure runs —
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
                Thread.sleep(forTimeInterval: 0.2)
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
        let ok = kill(pid, SIGKILL) == 0
        log("kill \(name)(\(pid)): \(ok ? "flushed" : "FAILED errno=\(errno)")")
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
            return errno == ENOENT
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
    // dst is the exact target path (not a parent). Returns item count.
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
            return countFiles(dst)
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
            // Anything that STILL EXISTS at src but is missing at dst after
            // the escalation ladder is a real refusal. Paths that vanished
            // while a cache/WAL was being checkpointed were already handled
            // above and must not poison lastCopyFailed: the old filter looked
            // only at dst, so a completely captured 3583/3583 archive could
            // still be rejected by hundreds of stale ENOENT entries.
            lastCopyFailed = run.failed.filter { f in
                var srcSt = stat()
                guard lstat(f.path, &srcSt) == 0 else { return false }
                let rel = String(f.path.dropFirst(src.count))
                var fst = stat()
                return lstat(dst + rel, &fst) != 0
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
            unresolved.append(contentsOf: lastCopyFailed.filter { failure in
                guard let relativePath = relativeContainerPath(failure.path, root: src) else {
                    return true
                }
                return !isVolatileContainerRelativePath(relativePath)
            })
        }
        lastCopyFailed = unresolved
        return copied
    }

    private func containerPayloadFileCount(_ path: String) -> Int {
        func countEntries(at current: String, relativePrefix: String) -> Int {
            guard let entries = listDir(current) else { return 0 }
            var count = 0
            for entry in entries {
                if relativePrefix.isEmpty, essentialNames.contains(entry) { continue }
                let relativePath = relativePrefix.isEmpty ? entry : "\(relativePrefix)/\(entry)"
                if isVolatileContainerRelativePath(relativePath) { continue }
                let item = "\(current)/\(entry)"
                var status = stat()
                guard lstat(item, &status) == 0 else { continue }
                if (status.st_mode & S_IFMT) == S_IFDIR {
                    count += countEntries(at: item, relativePrefix: relativePath)
                } else {
                    count += 1
                }
            }
            return count
        }
        return countEntries(at: path, relativePrefix: "")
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
                if lstat(f.path, &st) == 0 { live.append(f) } else { vanished += 1 }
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
                            var st = stat()
                            if lstat(f.path, &st) == 0, (st.st_mode & S_IFMT) == S_IFDIR {
                                count += countFiles(d)
                            } else {
                                count += 1
                            }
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
                var cst = stat()
                if lstat(c, &cst) == 0, (cst.st_mode & S_IFMT) == S_IFDIR {
                    count += countFiles(d)
                } else {
                    count += 1
                }
            } else {
                _ = removeItem(d)
                count += copyTreeEscalated(src: c, dst: d)
            }
        }
        return count
    }

    // Non-directory item count under path (matches copyTree's per-item
    // counting, symlinks included) using only userspace calls.
    private func countFiles(_ path: String) -> Int {
        guard let en = fm.enumerator(atPath: path) else { return 0 }
        var n = 0
        while let rel = en.nextObject() as? String {
            var st = stat()
            if lstat("\(path)/\(rel)", &st) == 0, (st.st_mode & S_IFMT) != S_IFDIR { n += 1 }
        }
        return n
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
                    while let relativePath = en.nextObject() as? String {
                        if !isVolatileContainerRelativePath("\(entry)/\(relativePath)") {
                            total += 1
                        }
                    }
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
        if mgr.vfsready, let data = mgr.vfsread(path: metaPaths[0], maxSize: 64 * 1024),
           let dict = try? PropertyListSerialization.propertyList(from: data, format: nil) as? NSDictionary,
           let bid = dict["MCMMetadataIdentifier"] as? String { return bid }
        return nil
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

    private func registrationMetadataIsValid(
        _ containerPath: String,
        identifier: String
    ) -> Bool {
        readBundleID(containerPath) == identifier
    }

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
        func scanRoots(_ roots: [String], isGroup: Bool, exact: Set<String>) -> [MatchedContainer] {
            var out: [MatchedContainer] = []
            for root in roots {
                guard let uuids = listDir(root) else { continue }
                for uuid in uuids {
                    let cp = "\(root)/\(uuid)"
                    guard let identifier = readBundleID(cp) else { continue }
                    let lower = identifier.lowercased()
                    if exact.contains(identifier) || keywords.contains(where: { lower.contains($0) }) {
                        out.append(MatchedContainer(path: cp, identifier: identifier, isGroup: isGroup))
                    }
                }
                if !out.isEmpty { break }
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
        return apps + plugins + groups
    }

    // Empties a container but keeps registration metadata + skeleton dirs
    // (identical semantics to the nuke). Returns removed item count.
    // Lazy escalation: pass 1 uses plain deletes only (the sandbox escape
    // makes them succeed almost always). If anything refuses — or a dir
    // can't even be listed — openTree's per-dir vnode patch runs ONCE and a
    // second pass finishes the job. Identical end state to opening the tree
    // up front, without the per-run kernel-op storm.
    @discardableResult
    func wipeContainer(_ path: String) -> Int {
        var removed = 0

        func sweepPass() -> [String] {
            var survivors: [String] = []
            for dir in skeletonDirs {
                let dirPath = "\(path)/\(dir)"
                guard let items = listDir(dirPath) else {
                    survivors.append(dirPath) // unlistable — needs escalation
                    continue
                }
                for item in items {
                    let p = "\(dirPath)/\(item)"
                    if removeItem(p) { removed += 1 } else { survivors.append(p) }
                }
            }
            if let top = listDir(path) {
                for entry in top where !essentialNames.contains(entry) && !skeletonDirs.contains(entry) {
                    let p = "\(path)/\(entry)"
                    if removeItem(p) { removed += 1 } else { survivors.append(p) }
                }
            } else {
                survivors.append(path)
            }
            return survivors
        }

        var survivors = sweepPass()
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
            survivors = sweepPass()
        }
        if !survivors.isEmpty {
            // namecache misses can make a whole patch pass whiff — one more
            // round now that the tree's been warmed twice
            survivors = sweepPass()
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

    private let systemRoots: [(label: String, root: String, daemon: String?)] = [
        ("splashboard", "/private/var/mobile/Library/SplashBoard/Snapshots", nil),
        ("usernotifications", "/private/var/mobile/Library/UserNotifications", "usernoted"),
        ("pushstore", "/private/var/mobile/Library/SpringBoard/PushStore", "apsd"),
    ]

    private enum SystemRootAccess {
        case absent
        case accessible(String)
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

    private func resolveSystemRoot(_ root: String) -> SystemRootAccess {
        var existing: [String] = []
        for candidate in pathVariants(for: root) {
            var st = stat()
            guard stat(candidate, &st) == 0 else { continue }
            existing.append(candidate)
            if (try? fm.contentsOfDirectory(atPath: candidate)) != nil {
                if candidate != root { log("system root alias: \(root) -> \(candidate)") }
                return .accessible(candidate)
            }
        }
        for candidate in existing {
            guard vfs_make_accessible(candidate, true) == 0,
                  (try? fm.contentsOfDirectory(atPath: candidate)) != nil else { continue }
            if candidate != root { log("system root alias: \(root) -> \(candidate)") }
            return .accessible(candidate)
        }
        return existing.isEmpty ? .absent : .inaccessible
    }

    private func matchedSystemEntries(root: String, keywords: [String]) -> [String] {
        guard let entries = listDir(root) else { return [] }
        return entries.filter { e in
            let lower = e.lowercased()
            return keywords.contains(where: { lower.contains($0) })
        }
    }

    // Copies matched items into <archive>/<label>/. The destructive half is
    // optional so captureState can remain a true read-only snapshot operation.
    @discardableResult
    func captureAndWipeSystemDirs(_ keywords: [String], archive: String?, removeAfterCapture: Bool = true) -> Int {
        lastSystemOperationSucceeded = true
        var captured = 0
        for spec in systemRoots {
            let root: String
            switch resolveSystemRoot(spec.root) {
            case .absent:
                log("\(spec.label): system root is absent")
                continue
            case .inaccessible:
                lastSystemOperationSucceeded = false
                log("\(spec.label): existing system root is inaccessible")
                continue
            case .accessible(let resolvedRoot):
                root = resolvedRoot
            }
            let matches = matchedSystemEntries(root: root, keywords: keywords)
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
                if let daemon = spec.daemon, !matches.isEmpty { killDaemon(daemon) }
                let leftover = matchedSystemEntries(root: root, keywords: keywords).count
                if leftover != 0 { lastSystemOperationSucceeded = false }
                log("verify \(spec.label): \(leftover == 0 ? "PASS" : "FAIL (\(leftover) remain)")")
            }
        }
        return captured
    }

    @discardableResult
    func restoreSystemDirs(archive: String) -> Int {
        lastSystemOperationSucceeded = true
        var restored = 0
        for spec in systemRoots {
            let src = "\(archive)/\(spec.label)"
            guard fm.fileExists(atPath: src) else { continue }
            guard let items = listDir(src) else {
                lastSystemOperationSucceeded = false
                continue
            }
            let root: String
            switch resolveSystemRoot(spec.root) {
            case .absent:
                lastSystemOperationSucceeded = false
                log("\(spec.label): restore root is absent")
                continue
            case .inaccessible:
                lastSystemOperationSucceeded = false
                log("\(spec.label): restore root is inaccessible")
                continue
            case .accessible(let resolvedRoot):
                root = resolvedRoot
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
                }
            }
            if let daemon = spec.daemon { killDaemon(daemon) }
        }
        return restored
    }

    // MARK: Safari cookies — capture / drop / merge-back

    private let cookiesDir = "/private/var/mobile/Library/Cookies"
    private var cookiesPath: String { "\(cookiesDir)/Cookies.binarycookies" }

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
        guard stat(cookiesPath, &st) == 0 else {
            if let archive, !writeJSONArray([], to: "\(archive)/cookies.json") {
                lastCookieOperationSucceeded = false
            }
            log("cookies: no shared jar — nothing to do")
            return 0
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

    private func tccCaptureRows(_ keywords: [String]) -> [[String: Any]] {
        lastTCCOperationSucceeded = false
        var st = stat()
        guard stat(tccPath, &st) == 0 else {
            lastTCCOperationSucceeded = true
            return []
        }
        guard vfs_make_accessible(tccPath, false) == 0 else { return [] }
        var db: OpaquePointer?
        guard sqlite3_open_v2(tccPath, &db, SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX, nil) == SQLITE_OK, db != nil else { return [] }
        sqlite3_busy_timeout(db, 8000)
        defer { sqlite3_close(db) }
        guard sqliteQuickCheck(db, label: "tcc capture") else { return [] }
        guard sqlite3_exec(db, "BEGIN DEFERRED", nil, nil, nil) == SQLITE_OK else {
            log("tcc: capture snapshot transaction could not start")
            return []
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
        lastTCCOperationSucceeded = committed
        if !committed { log("tcc: capture snapshot transaction failed") }
        return committed ? rows : []
    }

    @discardableResult
    func captureAndResetTCC(_ keywords: [String], archive: String?, resetAfterCapture: Bool = true) -> Int {
        lastTCCOperationSucceeded = true
        var st = stat()
        guard stat(tccPath, &st) == 0 else {
            if let archive, !writeJSONArray([], to: "\(archive)/tcc.json") {
                lastTCCOperationSucceeded = false
            }
            log("tcc: TCC.db absent — nothing to do")
            return 0
        }
        let rows = tccCaptureRows(keywords)
        guard lastTCCOperationSucceeded else {
            log("tcc: capture failed; destructive reset refused")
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
        guard vfs_make_accessible(tccPath, true) == 0 else {
            lastTCCOperationSucceeded = false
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
        log("verify tcc: \(residual == 0 ? "PASS (\(total) deleted)" : "FAIL (\(residual) remain)")")
        return rows.count
    }

    @discardableResult
    func restoreTCC(archive: String, keywords: [String]) -> Int {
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
        var st = stat()
        guard stat(tccPath, &st) == 0, vfs_make_accessible(tccPath, true) == 0 else {
            lastTCCOperationSucceeded = false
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
        func canonical(_ values: [[String: Any]]) -> [Data]? {
            var encoded: [Data] = []
            for value in values {
                guard let data = canonicalKeychainRow(value) else { return nil }
                encoded.append(data)
            }
            return encoded.sorted { $0.lexicographicallyPrecedes($1) }
        }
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
    private func identifierStorePaths() -> [String] {
        var out = Set<String>()
        let root = "/private/var/containers/Shared/SystemGroup"
        _ = vfs_make_accessible(root, false)
        let directories = ((try? fm.contentsOfDirectory(atPath: root)) ?? []).sorted()

        func pathIsDefinitelyAbsent(_ path: String) -> Bool {
            var status = stat()
            if lstat(path, &status) == 0 { return false }
            return errno == ENOENT || errno == ENOTDIR
        }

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
            guard NSDictionary(contentsOfFile: path) != nil else { return false }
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
        let stores = identifierStorePaths()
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
        let requiresReboot: Bool
    }

    // Write identifiers back (profile restore) or rotate them fresh (save).
    // Writes the SAME values to EVERY discovered store (Shared/SystemGroup +
    // legacy) — a stale copy left anywhere can resurrect the old identity.
    // Reloads lsd (and optionally MobileGestaltHelper) once, then verifies every
    // store by readback after the shared settling interval.
    @discardableResult
    func applyIdentifiers(_ values: [String: String]) -> Bool {
        return applyIdentifiers(values, expectedGestalt: nil).identifiersOK
    }

    private func applyIdentifiers(
        _ values: [String: String],
        expectedGestalt: (uuid1: String, uuid2: String)?
    ) -> IdentifierApplyResult {
        guard mgr.beginIDFVTransaction() else {
            return IdentifierApplyResult(
                identifiersOK: false,
                gestaltRuntimeReady: false,
                requiresReboot: false
            )
        }
        defer { mgr.endIDFVTransaction() }
        return applyIdentifiersTransaction(values, expectedGestalt: expectedGestalt)
    }

    private func applyIdentifiersTransaction(
        _ values: [String: String],
        expectedGestalt: (uuid1: String, uuid2: String)?
    ) -> IdentifierApplyResult {
        let failed = IdentifierApplyResult(
            identifiersOK: false,
            gestaltRuntimeReady: false,
            requiresReboot: false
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
        let stores = identifierStorePaths()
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
            includeMobileGestalt: gestaltBeforeReload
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
            requiresReboot: reload.requiresReboot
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
        guard mgr.reloadDaemonForCache(
            "MobileGestaltHelper",
            observeReplacement: true
        ) else {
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
    }

    // Resolve the target's signed ownership set instead of guessing from app
    // names. Opaque SDK keychain groups are a common location for auth tokens.
    private func discoverAuthScope(_ target: ProfileTargetDef) -> TargetAuthScope {
        var bundleIDs = Set<String>()
        var keychainGroups = Set(target.groups)
        var appGroups = Set<String>()
        var entitlementSources = 0
        var applicationBuilds: [String: TargetApplicationBuild] = [:]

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
            let infoPath = "\(bundlePath)/Info.plist"
            guard let info = readInfo(infoPath),
                  let bundleID = info["CFBundleIdentifier"] as? String else { return }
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
                    log("scope: XML entitlements unavailable for \(bundleID)")
                }
            }

            // Extensions can own the actual session row or a shared opaque
            // group, so include every signed appex nested under the main app.
            let plugins = "\(bundlePath)/PlugIns"
            for entry in listDir(plugins) ?? [] where entry.hasSuffix(".appex") {
                ingestBundle(at: "\(plugins)/\(entry)")
            }
        }

        let bundleRoots = [
            "/private/var/containers/Bundle/Application",
            "/var/containers/Bundle/Application",
        ]
        func locateMainBundle(requireFilenameMatch: Bool) -> Bool {
            var found = false
            for root in bundleRoots {
                for uuid in listDir(root) ?? [] {
                    let parent = "\(root)/\(uuid)"
                    for entry in listDir(parent) ?? [] where entry.hasSuffix(".app") {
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
                              let bundleID = info["CFBundleIdentifier"] as? String else { continue }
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
                keychainGroups.formUnion(strings(entitlements[key]))
            }
            appGroups.formUnion(strings(entitlements["com.apple.security.application-groups"]))
        }

        let scope = TargetAuthScope(
            bundleIdentifiers: bundleIDs.sorted(),
            keychainGroups: keychainGroups.sorted(),
            appGroupIdentifiers: appGroups.sorted(),
            entitlementSources: entitlementSources,
            applicationBuilds: applicationBuilds.values.sorted { $0.bundleIdentifier < $1.bundleIdentifier }
        )
        log("scope: bundles=\(scope.bundleIdentifiers.count) keychain-groups=\(scope.keychainGroups.count) app-groups=\(scope.appGroupIdentifiers.count) entitlement-sources=\(scope.entitlementSources)")
        for group in scope.keychainGroups { log("scope kc: \(group)") }
        for group in scope.appGroupIdentifiers { log("scope appgroup: \(group)") }
        return scope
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
            log("identity preflight: procbypid(1)=\(procbypid(1) != 0) lsdPID=\(lsdPID) lsdProcess=0x\(String(lsdProcess, radix: 16)) namedLSD=0x\(String(namedLSDProcess, radix: 16))")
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

        let stores = identifierStorePaths()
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
        validateCurrentDatabases: Bool = true
    ) -> [String] {
        let report = ProfileArchiveManifestStore.validate(
            at: URL(fileURLWithPath: dir, isDirectory: true),
            policy: .strict(expectedTarget: target.label),
            currentDatabaseInputs: validateCurrentDatabases ? archiveDatabaseInputs() : []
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
        strictLiveApplicability: Bool
    ) -> [String] {
        var errors = manifestErrors(
            target: target,
            dir: dir,
            validateCurrentDatabases: strictLiveApplicability
        )
        guard let scopeData = try? Data(contentsOf: URL(fileURLWithPath: "\(dir)/scope.json")),
              let archivedScope = try? JSONDecoder().decode(TargetAuthScope.self, from: scopeData) else {
            errors.append("profile authentication scope is missing or corrupt")
            return errors
        }
        if archivedScope.bundleIdentifiers.isEmpty
            || archivedScope.keychainGroups.isEmpty
            || archivedScope.entitlementSources == 0
            || archivedScope.applicationBuilds.isEmpty {
            errors.append("profile authentication scope is incomplete")
        }
        if strictLiveApplicability {
            let currentScope = discoverAuthScope(target)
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
        return errors
    }

    // The daemon reload may take long enough for protected background services
    // to respawn and rewrite state after the first restore verification. These
    // helpers are deliberately read-only and run after identity activation.
    private func finalRestoredContainerErrors(
        target: ProfileTargetDef,
        dir: String,
        scope: TargetAuthScope,
        archived: [ArchivedContainer]
    ) -> [String] {
        var errors: [String] = []
        let current = scanContainers(
            target.keywords,
            appIdentifiers: Set(scope.bundleIdentifiers),
            groupIdentifiers: Set(scope.appGroupIdentifiers)
        )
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
                at: URL(fileURLWithPath: dir, isDirectory: true),
                relativePath: relative,
                against: URL(fileURLWithPath: container.path, isDirectory: true),
                ignoredRelativePaths: ignoredRegistrationPaths,
                ignoredRelativePathPredicate: { path in
                    let prefix = relative + "/"
                    guard path.hasPrefix(prefix) else { return false }
                    return self.isVolatileContainerRelativePath(String(path.dropFirst(prefix.count)))
                },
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
        dir: String
    ) -> [String] {
        var errors: [String] = []
        for spec in systemRoots {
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
                archivedItems = []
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
            let expectedNames = Set(archivedItems)
            let actualNames = Set(liveEntries.filter { entry in
                let lower = entry.lowercased()
                return target.keywords.contains(where: { lower.contains($0) })
            })
            if expectedNames != actualNames {
                errors.append("final system entry set mismatch for \(spec.label)")
            }
            for item in archivedItems {
                let relative = "system/\(spec.label)/\(item)"
                let issues = ProfileArchiveManifestStore.validateRestoredSubtree(
                    at: URL(fileURLWithPath: dir, isDirectory: true),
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
        var residual = 0
        var readable = true
        for spec in systemRoots {
            switch resolveSystemRoot(spec.root) {
            case .absent:
                continue
            case .inaccessible:
                readable = false
                log("final post-identity reset verification: \(spec.label) is inaccessible")
            case .accessible(let root):
                guard let entries = listDir(root) else {
                    readable = false
                    log("final post-identity reset verification: \(spec.label) became unreadable")
                    continue
                }
                residual += entries.filter { entry in
                    let lower = entry.lowercased()
                    return keywords.contains(where: { lower.contains($0) })
                }.count
            }
        }
        let empty = readable && residual == 0
        log("final post-identity system reset verification: \(empty ? "PASS" : "FAIL") (\(residual) residual target entries)")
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
        let rows = tccCaptureRows(keywords)
        let empty = lastTCCOperationSucceeded && rows.isEmpty
        log("final post-identity TCC reset verification: \(empty ? "PASS" : "FAIL") (\(rows.count) residual rows)")
        return empty
    }

    private func archivedSystemEntryCount(in dir: String) -> Int {
        systemRoots.reduce(0) { partial, spec in
            partial + (listDir("\(dir)/system/\(spec.label)")?.count ?? 0)
        }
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
        var out = ProfileSaveOutcome()
        defer {
            for error in out.errors {
                log("capture error: \(error)")
            }
        }
        do {
            try fm.createDirectory(atPath: dir, withIntermediateDirectories: true)
        } catch {
            out.errors.append("profile directory create failed: \(error.localizedDescription)")
            return (out, [])
        }
        log("[GE-STAGE-CAP-01] capture begin '\(target.label)' → \(dir)")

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
            let expected = containerPayloadFileCount(mc.path)
            _ = copyTree(src: mc.path, dst: dst)
            lastCopyFailed = lastCopyFailed.filter { failure in
                guard let relativePath = relativeContainerPath(failure.path, root: mc.path) else {
                    return true
                }
                return !isVolatileContainerRelativePath(relativePath)
            }
            let pruned = pruneVolatileContainerEntries(at: dst)
            let captured = containerPayloadFileCount(dst)
            out.containerItems += captured
            var dstSt = stat()
            let dstExists = lstat(dst, &dstSt) == 0
            if !dstExists || !lastCopyFailed.isEmpty {
                out.errors.append("container capture incomplete for \(mc.identifier) (\(captured) archived, \(lastCopyFailed.count) unresolved paths)")
            }
            log("containers: captured \(mc.identifier) (\(captured) archived, \(expected) observed before copy, \(pruned) volatile pruned)")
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
        if !lastTCCOperationSucceeded { out.errors.append("TCC capture failed") }
        if !fm.fileExists(atPath: "\(dir)/cookies.json") { out.errors.append("cookie archive was not written") }
        if !fm.fileExists(atPath: "\(dir)/tcc.json") { out.errors.append("TCC archive was not written") }
        if archivedSystemEntryCount(in: dir) < out.systemCaptured {
            out.errors.append("system state archive incomplete")
        }

        let databaseInputs = archiveDatabaseInputs()
        if !databaseInputs.contains(where: { $0.identifier == "keychain" }) {
            out.errors.append("keychain schema could not be fingerprinted")
        } else {
            do {
                log("[GE-STAGE-CAP-07] manifest build begin items=\(out.containerItems) kc=\(out.keychainCaptured) dir=\(dir)")
                _ = try ProfileArchiveManifestStore.create(
                    at: URL(fileURLWithPath: dir, isDirectory: true),
                    target: target.label,
                    databaseInputs: databaseInputs
                )
                log("[GE-STAGE-CAP-08] manifest written")
            } catch {
                out.errors.append("manifest creation failed: \(error.localizedDescription)")
            }
        }
        if fm.fileExists(atPath: "\(dir)/\(ProfileArchiveManifestStore.fileName)") {
            log("[GE-STAGE-CAP-09] manifest verify begin")
            out.errors.append(contentsOf: preflightProfileArchive(
                target: target,
                dir: dir,
                requireAuthenticatedSession: requireAuthenticatedSession,
                strictLiveApplicability: true
            ))
            log("[GE-STAGE-CAP-10] manifest verify finished errors=\(out.errors.count)")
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
        log("[GE-STAGE-CAP-11] capture done (containers=\(out.containersCaptured) kc=\(out.keychainCaptured) verified=\(out.verified))")
        return (out, matched)
    }

    // SAVE = capture everything the nuke removes into `dir`, then remove it.
    // Device leaves clean with a fresh identity; the profile holds the old one.
    func saveProfile(target: ProfileTargetDef, dir: String) -> ProfileSaveOutcome {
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
        log("[GE-STAGE-SAVE-01] capture begin target=\(target.label)")
        var (out, matched) = captureState(
            target: target,
            dir: dir,
            reserveWritableKeychainAccess: true
        )
        log("[GE-STAGE-SAVE-02] capture returned archiveVerified=\(out.archiveVerified) errors=\(out.errors.count) kc=\(out.keychainCaptured) items=\(out.containerItems)")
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
        log("[GE-STAGE-SAVE-03] destructive reset begin")
        out.keychainDeleted = sweepKeychain(target.keywords, groups: scope.keychainGroups, tombstones: false)
        if !lastKeychainSweepSucceeded {
            let detail = lastKeychainSweepFailure.map { ": \($0)" } ?? ""
            out.errors.append("keychain sweep failed and was rolled back\(detail)")
            out.verified = false
            log("=== save aborted: keychain transaction failed before container cleanup ===")
            return out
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
        // verify the complete payload surface, including non-skeleton
        // top-level entries that the old check missed.
        var leftover = 0
        for mc in matched {
            let n = payloadEntryCount(mc.path)
            leftover += n == Int.max ? 1 : n
        }
        log("verify containers: \(leftover == 0 ? "PASS" : "FAIL (\(leftover) leftovers)")")
        if leftover != 0 {
            out.errors.append("container reset left \(leftover) payload item(s)")
        }

        log("[GE-STAGE-SAVE-04] reset payload done; rotating identifiers")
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
                expectedGestalt: gestaltWriteOK ? freshGestalt : nil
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
        }

        var finalLeftover = 0
        for mc in matched {
            let count = payloadEntryCount(mc.path)
            finalLeftover += count == Int.max ? 1 : count
        }
        log("final post-identity container reset verification: \(finalLeftover == 0 ? "PASS" : "FAIL") (\(finalLeftover) residual payload items)")
        if finalLeftover != 0 && leftover == 0 {
            out.errors.append("container state reappeared after identity activation")
        }
        let finalSystemResetOK = resetSystemStateIsEmpty(target.keywords)
        if !finalSystemResetOK {
            out.errors.append("system state reappeared after identity activation")
        }
        let finalCookieResetOK = resetCookieStateIsEmpty(target.keywords)
        if !finalCookieResetOK {
            out.errors.append("cookie state reappeared after identity activation")
        }
        let finalTCCResetOK = resetTCCStateIsEmpty(target.keywords)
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
            && leftover == 0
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
                log("[GE-STAGE-SAVE-05] save done verified=true")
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
        log("[GE-STAGE-SAVE-90] reset verification failed; rollback begin")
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
        log("[GE-STAGE-SAVE-91] save done verified=false rollback=\(out.rollbackSucceeded)")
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

    // SWITCH = nuke current WITHOUT saving, then restore the profile at `dir`.
    private func applyProfile(
        target: ProfileTargetDef,
        dir: String,
        requireAuthenticatedSession: Bool,
        strictLiveApplicability: Bool,
        manifestPreflightAlreadyPassed: Bool = false,
        preMutationFreshnessCheck: (() -> Bool)? = nil
    ) -> ProfileSwitchOutcome {
        var out = ProfileSwitchOutcome()
        if !manifestPreflightAlreadyPassed {
            let strictPreflight = preflightProfileArchive(
                target: target,
                dir: dir,
                requireAuthenticatedSession: requireAuthenticatedSession,
                strictLiveApplicability: strictLiveApplicability
            )
            if !strictPreflight.isEmpty {
                out.errors.append(contentsOf: strictPreflight)
                log("switch aborted by manifest preflight: \(strictPreflight.joined(separator: "; "))")
                return out
            }
        } else {
            // switchToProfile() hashed and validated this exact destination
            // immediately before capturing the rollback snapshot. The profile
            // directory is not touched in between; re-inventorying every file
            // here only repeated a full SHA-256 pass and doubled switch time.
            log("[GE-PERF] applyProfile: destination preflight reused (no second archive hash)")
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
        if scope.bundleIdentifiers.isEmpty || scope.entitlementSources == 0 || scope.keychainGroups.isEmpty {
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
        let expectedSystem = archivedSystemEntryCount(in: dir)
        let cookieRows = archivedJSONRows(at: "\(dir)/cookies.json")
        let tccRows = archivedJSONRows(at: "\(dir)/tcc.json")
        if cookieRows == nil { out.errors.append("profile cookies.json is corrupt") }
        if tccRows == nil { out.errors.append("profile tcc.json is corrupt") }
        let expectedCookies = cookieRows?.count ?? 0
        let expectedTCC = tccRows?.count ?? 0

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
            // Unreadable stragglers get a full mode/flags/size post-mortem —
            // cache files regenerate, a mystery doesn't deserve a storm.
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
            out.containerItems += n
            log("containers: restored \(n) item(s) into \(mc.identifier)")
            // write-verify: every profile item present + registration
            // metadata intact (checked explicitly — the metadata dir isn't
            // a file, so arithmetic lies by one)
            let srcCount = containerPayloadFileCount(src)
            let dstCount = containerPayloadFileCount(mc.path)
            var registrationOK = registrationMetadataIsValid(mc.path, identifier: mc.identifier)
            log("verify restore \(mc.identifier): \(dstCount)/\(srcCount) profile items at dst, metadata \(registrationOK ? "intact" : "INVALID")")
            if dstCount < srcCount {
                containerRestoreOK = false
                out.errors.append("restore incomplete for \(mc.identifier) (\(dstCount)/\(srcCount))")
                log("verify restore \(mc.identifier): FAIL (\(srcCount - dstCount) item(s) missing)")
            }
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
            let relative = "containers/\(item.tag)/\(item.identifier)"
            let ignoredRegistrationPaths = Set(essentialNames.map { "\(relative)/\($0)" })
            let integrityIssues = ProfileArchiveManifestStore.validateRestoredSubtree(
                at: URL(fileURLWithPath: dir, isDirectory: true),
                relativePath: relative,
                against: URL(fileURLWithPath: mc.path, isDirectory: true),
                ignoredRelativePaths: ignoredRegistrationPaths,
                ignoredRelativePathPredicate: { path in
                    let prefix = relative + "/"
                    guard path.hasPrefix(prefix) else { return false }
                    return self.isVolatileContainerRelativePath(String(path.dropFirst(prefix.count)))
                },
                compareMetadata: false
            ).filter { $0.severity == .error }
            if !integrityIssues.isEmpty {
                containerRestoreOK = false
                out.errors.append(
                    "restore integrity mismatch for \(mc.identifier): "
                        + integrityIssues.map(\.message).joined(separator: "; ")
                )
            }
        }

        // system dirs + cookies + tcc
        out.systemRestored = restoreSystemDirs(archive: "\(dir)/system")
        var systemIntegrityOK = lastSystemOperationSucceeded
        for spec in systemRoots {
            let archivedItems = listDir("\(dir)/system/\(spec.label)") ?? []
            let root: String
            switch resolveSystemRoot(spec.root) {
            case .absent where archivedItems.isEmpty:
                continue
            case .absent:
                systemIntegrityOK = false
                out.errors.append("system restore destination absent for \(spec.label)")
                continue
            case .inaccessible:
                systemIntegrityOK = false
                out.errors.append("system restore destination unavailable for \(spec.label)")
                continue
            case .accessible(let resolvedRoot):
                root = resolvedRoot
            }
            let expectedNames = Set(archivedItems)
            let actualNames = Set(matchedSystemEntries(root: root, keywords: target.keywords))
            if expectedNames != actualNames {
                systemIntegrityOK = false
                out.errors.append(
                    "system restore entry set mismatch for \(spec.label) "
                        + "(expected \(expectedNames.count), found \(actualNames.count))"
                )
            }
            for item in archivedItems {
                let relative = "system/\(spec.label)/\(item)"
                let issues = ProfileArchiveManifestStore.validateRestoredSubtree(
                    at: URL(fileURLWithPath: dir, isDirectory: true),
                    relativePath: relative,
                    against: URL(fileURLWithPath: "\(root)/\(item)"),
                    compareMetadata: false
                ).filter { $0.severity == .error }
                if !issues.isEmpty {
                    systemIntegrityOK = false
                    out.errors.append(
                        "system restore mismatch \(spec.label)/\(item): "
                            + issues.map(\.message).joined(separator: "; ")
                    )
                }
            }
        }
        out.cookiesRestored = restoreCookies(archive: dir, keywords: target.keywords)
        let cookieRestoreOK = lastCookieOperationSucceeded
        out.tccRestored = restoreTCC(archive: dir, keywords: target.keywords)
        let tccRestoreOK = lastTCCOperationSucceeded
        let systemOK = systemIntegrityOK && out.systemRestored == expectedSystem
        let cookiesOK = cookieRestoreOK && out.cookiesRestored == expectedCookies
        let tccOK = tccRestoreOK && out.tccRestored == expectedTCC
        if !systemOK { out.errors.append("system state restore incomplete (\(out.systemRestored)/\(expectedSystem))") }
        if !cookiesOK { out.errors.append("cookie restore incomplete (\(out.cookiesRestored)/\(expectedCookies))") }
        if !tccOK { out.errors.append("TCC restore incomplete (\(out.tccRestored)/\(expectedTCC))") }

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
                expectedGestalt: stagedGestalt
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
        } else {
            out.errors.append("profile identifier archive is empty or invalid")
        }
        if stagedGestalt != nil && !out.mgOK {
            let error = "MobileGestalt runtime cache invalidation failed during restore"
            if !out.errors.contains(error) { out.errors.append(error) }
            log("gestalt: staged restore did not reach a verified runtime reload")
        }

        // Final flushes so nothing rewrites restored state from RAM.
        killDaemon("cfprefsd")
        killDaemon("securityd")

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

        let finalContainerErrors = finalRestoredContainerErrors(
            target: target,
            dir: dir,
            scope: scope,
            archived: archived
        )
        let finalContainersOK = finalContainerErrors.isEmpty
        out.errors.append(contentsOf: finalContainerErrors)
        let finalSystemErrors = finalRestoredSystemErrors(target: target, dir: dir)
        let finalSystemOK = finalSystemErrors.isEmpty
        out.errors.append(contentsOf: finalSystemErrors)
        let finalCookiesOK = archivedCookiesMatchCurrentState(
            dir: dir,
            keywords: target.keywords
        )
        if !finalCookiesOK {
            out.errors.append("cookie state changed after identity activation")
        }
        let finalTCCOK = archivedTCCMatchesCurrentState(
            dir: dir,
            keywords: target.keywords
        )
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

    // SWITCH = capture the current live state into a durable recovery archive,
    // apply the destination, and automatically restore the recovery archive if
    // any mutation-phase verification fails.
    func switchToProfile(target: ProfileTargetDef, dir: String) -> ProfileSwitchOutcome {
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
            strictLiveApplicability: true
        )
        guard destinationErrors.isEmpty else {
            out.errors = destinationErrors
            log("switch transaction: destination preflight failed before live-state capture")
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

        let recoveryDir = "\(parent)/.switch-recovery-\(UUID().uuidString)"
        let recoveryCapture = captureState(
            target: target,
            dir: recoveryDir,
            requireAuthenticatedSession: false,
            reserveWritableKeychainAccess: true
        ).outcome
        let captureRelaunches = transactionTargetSentinel.killCount()
        guard recoveryCapture.archiveVerified,
              recoveryCapture.verified,
              captureRelaunches == 0 else {
            try? fm.removeItem(atPath: recoveryDir)
            out.errors = recoveryCapture.errors
            if captureRelaunches > 0 {
                out.errors.append("target relaunched during rollback capture")
            }
            if out.errors.isEmpty { out.errors.append("rollback archive capture did not verify") }
            log("switch transaction: recovery capture failed; destination was not applied")
            return out
        }
        // captureState() already ran preflightProfileArchive(strictLiveApplicability:
        // true) on this recoveryDir after writing its manifest. Re-running it
        // here repeated a second complete SHA-256 inventory while the target
        // was already stopped. The sentinel check below still rejects any
        // relaunch that happened during that validation.

        // The rollback capture is only trustworthy while the target has stayed
        // dead continuously.  Do not baseline away a relaunch observed while
        // the recovery archive was being preflighted.
        let preDestinationRelaunches = transactionTargetSentinel.killCount()
        guard preDestinationRelaunches == 0 else {
            try? fm.removeItem(atPath: recoveryDir)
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
            manifestPreflightAlreadyPassed: true,
            preMutationFreshnessCheck: {
                transactionTargetSentinel.killCount() == destinationKillBaseline
            }
        )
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
                do {
                    try fm.removeItem(atPath: recoveryDir)
                } catch {
                    out.recoveryArchivePath = recoveryDir
                    log("switch transaction: destination succeeded; recovery cleanup deferred at \(recoveryDir): \(error.localizedDescription)")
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
            try? fm.removeItem(atPath: recoveryDir)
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
            do {
                try fm.removeItem(atPath: recoveryDir)
            } catch {
                out.recoveryArchivePath = recoveryDir
                log("switch transaction: rollback succeeded; recovery cleanup deferred at \(recoveryDir): \(error.localizedDescription)")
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
