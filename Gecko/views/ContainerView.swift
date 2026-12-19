//
//  ContainerView.swift
//  gecko
//

import SwiftUI
import SQLite3
import CryptoKit

// SHA-1 of a keychain account/service name — modern iOS stores the digest of
// the name in acct/svce, so plaintext LIKE never matches there.
private func kcSHA1(_ s: String) -> Data {
    Data(Insecure.SHA1.hash(data: Data(s.utf8)))
}

struct ContainerView: View {
    @ObservedObject private var mgr = GeckoManager.shared
    @State private var statusMsg: String?
    @State private var loading = false
    @State private var dumpText: String?

    // Reset data state
    @State private var matchedContainers: [AppContainer] = []
    @State private var selectedContainers = Set<String>()
    @State private var showResetSheet = false
    @State private var resetAppName = ""

    private let scanRoots = [
        "/private/var/mobile/Containers/Data/Application",
        "/var/mobile/Containers/Data/Application",
        "/private/var/containers/Data/Application",
    ]
    private let keychainDbNames = ["keychain-2.db", "keychain_2.db"]
    private let keychainDir = "/private/var/Keychains"

    struct AppContainer: Identifiable {
        let id: String
        let bundleID: String
        let path: String
    }

    struct AppTarget {
        let label: String
        let keywords: [String]
    }

    private let appTargets = [
        AppTarget(label: "Hinge", keywords: ["hinge"]),
        AppTarget(label: "Tinder", keywords: ["tinder", "cardify"]),
        AppTarget(label: "Snapchat", keywords: ["snapchat", "toyopagroup", "picabo"]),
        AppTarget(label: "Instagram", keywords: ["instagram"]),
        AppTarget(label: "OKCupid", keywords: ["okcupid", "okc"]),
    ]

    @State private var installedApps: [(bundleID: String, containerID: String)] = []
    @State private var showInstalledApps = false
    @State private var scanningApps = false

    var body: some View {
        List {
            // MARK: - Keychain Dump
            Section {
                Button("Dump Keychain") { dumpKeychain() }
                    .disabled(!mgr.vfsready)
            } header: {
                Text("Keychain Dump")
            } footer: {
                Text("Dumps all access groups and entry counts to logs + clipboard.")
            }

            // MARK: - Installed Apps Scanner
            Section {
                Button(scanningApps ? "Scanning..." : "Scan Installed Apps") {
                    scanInstalledApps()
                }
                .disabled(scanningApps)
                if showInstalledApps {
                    ForEach(installedApps, id: \.containerID) { app in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(app.bundleID).font(.subheadline).monospaced()
                            Text(app.containerID).font(.caption2).foregroundColor(.secondary).monospaced()
                        }
                    }
                }
            } header: {
                Text("Installed Apps")
            } footer: {
                Text("Scans app containers to find installed apps and their bundle IDs.")
            }

            // MARK: - Clear Keychain Entries
            Section {
                ForEach(appTargets, id: \.label) { target in
                    Button("Clear \(target.label) Entries") {
                        clearKeychainEntries(target)
                    }
                    .tint(.red)
                    .disabled(!mgr.vfsready)
                }
            } header: {
                Text("Clear Keychain Entries")
            } footer: {
                Text("Removes keychain rows matching the app name from agrp, svce, and acct columns.")
            }

            // MARK: - Reset App Data
            Section {
                ForEach(appTargets, id: \.label) { target in
                    Button("Reset \(target.label) Data") {
                        scanForReset(target)
                    }
                    .tint(.orange)
                }
            } header: {
                Text("Reset App Data")
            } footer: {
                Text("Scans containers for matching bundle IDs and lets you choose which to wipe.")
            }

            // MARK: - Find Container DB
            Section {
                Button("Probe Container DB Paths") { probeContainerDB() }
                    .disabled(!mgr.vfsready)
            } header: {
                Text("IDFV Research")
            } footer: {
                Text("Scans known paths for the container manager database. Results in logs + clipboard.")
            }
        }
        .navigationTitle("App Resetter")
        .alert("Status", isPresented: .constant(statusMsg != nil)) {
            Button("OK") { statusMsg = nil }
        } message: {
            Text(statusMsg ?? "")
        }
        .sheet(isPresented: $showResetSheet) {
            resetSheet
        }
    }

    // MARK: - Reset Sheet

    private var resetSheet: some View {
        NavigationView {
            List {
                if matchedContainers.isEmpty {
                    Text("No containers found matching \(resetAppName).")
                        .foregroundColor(.secondary)
                } else {
                    ForEach(matchedContainers) { c in
                        Button {
                            if selectedContainers.contains(c.id) {
                                selectedContainers.remove(c.id)
                            } else {
                                selectedContainers.insert(c.id)
                            }
                        } label: {
                            HStack {
                                Image(systemName: selectedContainers.contains(c.id) ? "checkmark.circle.fill" : "circle")
                                    .foregroundColor(selectedContainers.contains(c.id) ? .orange : .secondary)
                                VStack(alignment: .leading) {
                                    Text(c.bundleID).font(.subheadline).monospaced()
                                    Text(c.id).font(.caption2).foregroundColor(.secondary).monospaced()
                                }
                            }
                        }
                        .tint(.primary)
                    }
                }
            }
            .navigationTitle("Reset \(resetAppName)")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { showResetSheet = false }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Reset Selected") {
                        resetSelectedContainers()
                        showResetSheet = false
                    }
                    .disabled(selectedContainers.isEmpty)
                    .tint(.red)
                }
            }
        }
    }

    // MARK: - Keychain Dump

    private func openKeychainDB(writable: Bool) -> (OpaquePointer?, String?) {
        guard let path = resolvedKeychainPath() else {
            return (nil, "keychain-2.db not found under \(keychainDir).")
        }

        if mgr.vfsready {
            vfs_make_accessible(path, writable)
        }

        var db: OpaquePointer?
        let flags = writable
            ? (SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX)
            : (SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX)
        let rc = sqlite3_open_v2(path, &db, flags, nil)
        if rc != SQLITE_OK || db == nil {
            let err = db.map { String(cString: sqlite3_errmsg($0)) } ?? "nil db"
            if db != nil { sqlite3_close(db) }
            return (nil, "Open failed (rc=\(rc)): \(err)")
        }
        sqlite3_busy_timeout(db, 8000)
        return (db, nil)
    }

    private func dumpKeychain() {
        globallogger.log("[dump] starting keychain dump")
        let (db, err) = openKeychainDB(writable: false)
        guard let db = db else { statusMsg = err; return }
        defer { globallogger.log("[dump] closing db (no restore)"); sqlite3_close(db) }

        var lines: [String] = ["=== Keychain Access Groups ==="]

        for table in ["genp", "inet", "cert", "keys"] {
            var stmt: OpaquePointer?
            let sql = "SELECT agrp, COUNT(*) FROM \"\(table)\" GROUP BY agrp ORDER BY COUNT(*) DESC"
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { continue }
            var any = false
            while sqlite3_step(stmt) == SQLITE_ROW {
                let agrp = sqlColText(stmt, 0)
                let count = sqlite3_column_int(stmt, 1)
                if !any { lines.append("\n[\(table)]"); any = true }
                lines.append("  \(agrp): \(count)")
            }
            sqlite3_finalize(stmt)
        }

        lines.append("\n=== End ===")
        let text = lines.joined(separator: "\n")
        for line in lines { globallogger.log(line) }
        UIPasteboard.general.string = text
        UIImpactFeedbackGenerator(style: .medium).impactOccurred()
        statusMsg = "Keychain dump copied to clipboard and logs."
    }

    // MARK: - Clear Keychain Entries

    private func clearKeychainEntries(_ target: AppTarget) {
        globallogger.log("[clear] starting clear for \(target.label)")
        guard let path = resolvedKeychainPath() else {
            statusMsg = "keychain-2.db not found under \(keychainDir)."
            return
        }
        if mgr.vfsready {
            vfs_make_accessible(path, true)
        }

        if let pid = pidForProcessName("securityd") {
            kill(pid, SIGKILL)
            usleep(200_000)
        }

        var db: OpaquePointer?
        let rc = sqlite3_open_v2(path, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX, nil)
        if rc != SQLITE_OK || db == nil {
            let err = db.map { String(cString: sqlite3_errmsg($0)) } ?? "nil db"
            if db != nil { sqlite3_close(db) }
            statusMsg = "Open failed (rc=\(rc)): \(err)"
            return
        }
        sqlite3_busy_timeout(db, 8000)
        defer { sqlite3_close(db) }

        var totalDeleted: Int32 = 0

        let nameTables: Set<String> = ["genp", "inet"]
        for table in ["genp", "inet", "cert", "keys"] {
            for keyword in target.keywords {
                let pattern = "%\(keyword)%"
                let digest = kcSHA1(keyword).withUnsafeBytes { Data($0) }
                for col in (nameTables.contains(table) ? ["agrp", "svce", "acct"] : ["agrp"]) {
                    var stmt: OpaquePointer?
                    // plaintext LIKE covers older iOS; digest compare covers
                    // modern iOS where acct/svce are SHA-1 of the name
                    let sql = "DELETE FROM \"\(table)\" WHERE CAST(\"\(col)\" AS TEXT) LIKE ? COLLATE NOCASE OR \"\(col)\" = ?"
                    let prepRc = sqlite3_prepare_v2(db, sql, -1, &stmt, nil)
                    guard prepRc == SQLITE_OK else {
                        globallogger.log("[clear] prepare failed rc=\(prepRc) table=\(table) col=\(col)")
                        continue
                    }
                    sqlite3_bind_text(stmt, 1, pattern, -1, unsafeBitCast(-1, to: sqlite3_destructor_type.self))
                    digest.withUnsafeBytes { ptr in
                        sqlite3_bind_blob(stmt, 2, ptr.baseAddress, Int32(digest.count), unsafeBitCast(-1, to: sqlite3_destructor_type.self))
                    }
                    let stepRc = sqlite3_step(stmt)
                    let changes = sqlite3_changes(db)
                    if changes > 0 || stepRc != SQLITE_DONE {
                        globallogger.log("[clear] \(table).\(col) LIKE '\(pattern)': step=\(stepRc) changes=\(changes)")
                    }
                    totalDeleted += changes
                    sqlite3_finalize(stmt)
                }
            }
            // Default sweep: FaceTec Zoom device key (acct exists in genp/inet)
            let zoomDigest = kcSHA1("ZoomAuthenticationKeychainItem").withUnsafeBytes { Data($0) }
            var zstmt: OpaquePointer?
            let zsql = """
                DELETE FROM "\(table)" WHERE \
                "acct" = ? \
                OR CAST("acct" AS TEXT) LIKE '%ZoomAuthenticationKeychainItem%' COLLATE NOCASE
                """
            if nameTables.contains(table), sqlite3_prepare_v2(db, zsql, -1, &zstmt, nil) == SQLITE_OK {
                zoomDigest.withUnsafeBytes { ptr in
                    sqlite3_bind_blob(zstmt, 1, ptr.baseAddress, Int32(zoomDigest.count), unsafeBitCast(-1, to: sqlite3_destructor_type.self))
                }
                sqlite3_step(zstmt)
                let zc = sqlite3_changes(db)
                if zc > 0 {
                    globallogger.log("[clear] zoom sweep \(table): \(zc) row(s) deleted")
                    totalDeleted += zc
                }
                sqlite3_finalize(zstmt)
            }
        }

        sqlite3_exec(db, "PRAGMA wal_checkpoint(FULL)", nil, nil, nil)
        statusMsg = "Cleared \(totalDeleted) keychain entry(s) for \(target.label)."
    }

    // MARK: - Reset App Data

    private func scanForReset(_ target: AppTarget) {
        resetAppName = target.label
        matchedContainers = []
        selectedContainers = []
        loading = true
        showResetSheet = true

        DispatchQueue.global(qos: .userInitiated).async {
            var found: [AppContainer] = []
            let fm = FileManager.default

            for root in scanRoots {
                let uuids: [String]
                if let fm_uuids = try? fm.contentsOfDirectory(atPath: root) {
                    uuids = fm_uuids
                } else if let vfs_entries = mgr.vfslistdir(path: root) {
                    uuids = vfs_entries.filter { $0.isDir }.map { $0.name }
                } else {
                    continue
                }

                for uuid in uuids {
                    let containerPath = "\(root)/\(uuid)"
                    if let bundleID = readBundleID(containerPath: containerPath) {
                        let lower = bundleID.lowercased()
                        if target.keywords.contains(where: { lower.contains($0) }) {
                            found.append(AppContainer(id: uuid, bundleID: bundleID, path: containerPath))
                        }
                    }
                }

                if !found.isEmpty { break }
            }

            let sorted = found.sorted { $0.bundleID < $1.bundleID }
            DispatchQueue.main.async {
                matchedContainers = sorted
                selectedContainers = Set(sorted.map { $0.id })
                loading = false
            }
        }
    }

    private func resetSelectedContainers() {
        if let pid = pidForProcessName("containermanagerd") {
            kill(pid, SIGKILL)
            usleep(100_000)
        }

        let fm = FileManager.default
        var totalDeleted = 0
        var errors: [String] = []
        let targets = matchedContainers.filter { selectedContainers.contains($0.id) }

        for app in targets {
            for dir in ["Documents", "Library", "tmp", "SystemData"] {
                let dirPath = "\(app.path)/\(dir)"
                guard fm.fileExists(atPath: dirPath),
                      let items = try? fm.contentsOfDirectory(atPath: dirPath) else { continue }
                for item in items {
                    do {
                        try fm.removeItem(atPath: "\(dirPath)/\(item)")
                        totalDeleted += 1
                    } catch {
                        errors.append("\(app.bundleID)/\(dir)/\(item): \(error.localizedDescription)")
                    }
                }
            }
        }

        if errors.isEmpty {
            statusMsg = "Deleted \(totalDeleted) item(s) from \(targets.count) container(s)."
        } else {
            statusMsg = "Deleted \(totalDeleted) item(s). \(errors.count) error(s):\n" + errors.prefix(3).joined(separator: "\n")
        }
    }

    // MARK: - Container DB Probe

    private func probeContainerDB() {
        var lines: [String] = []
        lines.append("us: uid=\(getuid()) gid=\(getgid())")

        let mcmPath = "/private/var/root/Library/MobileContainerManager"
        let dbPath = "\(mcmPath)/containers.sqlite3"

        // Step 1: stat the full chain — populates ncache even on EPERM
        let paths = [
            "/private/var",
            "/private/var/root",
            "/private/var/root/Library",
            mcmPath,
            dbPath,
        ]
        lines.append("\n--- permissions ---")
        for p in paths {
            let name = String(p.split(separator: "/").last!)
            var st = stat()
            if stat(p, &st) == 0 {
                let isDir = (st.st_mode & S_IFMT) == S_IFDIR
                let mode = String(format: "%04o", st.st_mode & 0o7777)
                lines.append("\(name): \(isDir ? "dir" : "file") owner=\(st.st_uid):\(st.st_gid) mode=\(mode) flags=\(String(format: "0x%x", st.st_flags))")
            } else {
                lines.append("\(name): errno=\(errno) (\(String(cString: strerror(errno))))")
            }
        }

        // Step 2: read bsd_flags via kernel (works even on data-vaulted paths)
        lines.append("\n--- data vault probe ---")
        var mcmFlags: UInt32 = 0
        var origMcmFlags: UInt32 = 0
        let flagsRc = vfs_get_bsdflags(mcmPath, &mcmFlags)
        if flagsRc != 0 {
            lines.append("vfs_get_bsdflags FAILED for MCM dir")
        } else {
            origMcmFlags = mcmFlags
            let hasDataVault = (mcmFlags & 0x80) != 0
            lines.append("MCM bsd_flags=\(String(format: "0x%08x", mcmFlags)) UF_DATAVAULT=\(hasDataVault ? "SET" : "not set")")

            if hasDataVault {
                vfs_set_bsdflags(mcmPath, mcmFlags & ~0x80)
                lines.append("cleared UF_DATAVAULT on MCM dir")
            }

            // Patch uid/mode so we can traverse + open
            vfs_make_accessible(mcmPath, false)

            // Re-stat after patching
            var st2 = stat()
            if stat(mcmPath, &st2) == 0 {
                let mode2 = String(format: "%04o", st2.st_mode & 0o7777)
                lines.append("MCM re-stat OK! owner=\(st2.st_uid):\(st2.st_gid) mode=\(mode2) flags=\(String(format: "0x%x", st2.st_flags))")
            } else {
                lines.append("MCM re-stat FAILS errno=\(errno)")
            }

            // Step 3: try the sqlite file
            lines.append("\n--- containers.sqlite3 ---")
            var dbFlags: UInt32 = 0
            var origDbFlags: UInt32 = 0
            if vfs_get_bsdflags(dbPath, &dbFlags) == 0 {
                origDbFlags = dbFlags
                let dbVault = (dbFlags & 0x80) != 0
                lines.append("db bsd_flags=\(String(format: "0x%08x", dbFlags)) UF_DATAVAULT=\(dbVault ? "SET" : "not set")")
                if dbVault {
                    vfs_set_bsdflags(dbPath, dbFlags & ~0x80)
                    lines.append("cleared UF_DATAVAULT on db file")
                }
            } else {
                lines.append("vfs_get_bsdflags FAILED for db file")
            }

            vfs_make_accessible(dbPath, false)

            var db: OpaquePointer?
            let rc = sqlite3_open_v2(dbPath, &db, SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX, nil)
            if rc == SQLITE_OK, db != nil {
                lines.append("OPEN SUCCESS!")
                var stmt: OpaquePointer?
                if sqlite3_prepare_v2(db, "SELECT name, type FROM sqlite_master ORDER BY type, name", -1, &stmt, nil) == SQLITE_OK {
                    while sqlite3_step(stmt) == SQLITE_ROW {
                        lines.append("  [\(sqlColText(stmt, 1))] \(sqlColText(stmt, 0))")
                    }
                }
                sqlite3_finalize(stmt)
                sqlite3_close(db)
            } else {
                let err = db.map { String(cString: sqlite3_errmsg($0)) } ?? "nil"
                lines.append("OPEN FAILED rc=\(rc): \(err)")
                if db != nil { sqlite3_close(db) }
            }

            // Restore data vault flags
            if origDbFlags != 0 && (origDbFlags & 0x80) != 0 {
                vfs_set_bsdflags(dbPath, origDbFlags)
            }
            if (origMcmFlags & 0x80) != 0 {
                vfs_set_bsdflags(mcmPath, origMcmFlags)
            }
        }

        vfs_restore_permissions()
        let text = lines.joined(separator: "\n")
        for line in lines { globallogger.log(line) }
        UIPasteboard.general.string = text
        statusMsg = "Probe done — check logs + clipboard."
    }

    // MARK: - Installed Apps Scanner

    private func scanInstalledApps() {
        scanningApps = true
        showInstalledApps = false
        installedApps = []

        DispatchQueue.global(qos: .userInitiated).async {
            var seen = Set<String>()
            var found: [(bundleID: String, containerID: String)] = []
            let fm = FileManager.default

            let allRoots = scanRoots + [
                "/private/var/containers/Bundle/Application",
                "/var/containers/Bundle/Application",
                "/private/var/mobile/Containers/Bundle/Application",
            ]

            for root in allRoots {
                let uuids: [String]
                if let fm_uuids = try? fm.contentsOfDirectory(atPath: root) {
                    uuids = fm_uuids
                } else if let vfs_entries = mgr.vfslistdir(path: root) {
                    uuids = vfs_entries.filter { $0.isDir }.map { $0.name }
                } else {
                    continue
                }

                for uuid in uuids {
                    let containerPath = "\(root)/\(uuid)"
                    if let bundleID = readBundleID(containerPath: containerPath) {
                        if seen.insert(bundleID).inserted {
                            found.append((bundleID: bundleID, containerID: uuid))
                        }
                    }
                }
            }

            let sorted = found.sorted { $0.bundleID < $1.bundleID }
            let text = sorted.map { "\($0.bundleID)  \($0.containerID)" }.joined(separator: "\n")

            DispatchQueue.main.async {
                installedApps = sorted
                showInstalledApps = true
                scanningApps = false
                globallogger.log("[scan] found \(sorted.count) installed apps")
                UIPasteboard.general.string = text
            }
        }
    }

    // MARK: - Helpers

    private func resolvedKeychainPath() -> String? {
        for name in keychainDbNames {
            let p = "\(keychainDir)/\(name)"
            var st = stat()
            if stat(p, &st) == 0 && (st.st_mode & S_IFMT) == S_IFREG {
                return p
            }
        }
        return nil
    }

    private func readBundleID(containerPath: String) -> String? {
        let metaPaths = [
            "\(containerPath)/.com.apple.mobile_container_manager.metadata.plist",
            "\(containerPath)/.com.apple.mobile_container_manager/metadata.plist",
        ]
        for metaPath in metaPaths {
            if let dict = NSDictionary(contentsOfFile: metaPath),
               let bundleID = dict["MCMMetadataIdentifier"] as? String {
                return bundleID
            }
            if let data = readPlistData(metaPath),
               let dict = try? PropertyListSerialization.propertyList(from: data, format: nil) as? NSDictionary,
               let bundleID = dict["MCMMetadataIdentifier"] as? String {
                return bundleID
            }
        }
        return nil
    }

    private func readPlistData(_ path: String) -> Data? {
        let fd = open(path, O_RDONLY)
        if fd >= 0 {
            defer { close(fd) }
            let sz = lseek(fd, 0, SEEK_END)
            guard sz > 0, sz < 256 * 1024 else { return nil }
            lseek(fd, 0, SEEK_SET)
            var buf = [UInt8](repeating: 0, count: Int(sz))
            let n = read(fd, &buf, Int(sz))
            if n > 0 { return Data(buf.prefix(n)) }
            return nil
        }
        if mgr.vfsready {
            return mgr.vfsread(path: path, maxSize: 64 * 1024)
        }
        return nil
    }

    private func sqlColText(_ stmt: OpaquePointer?, _ idx: Int32) -> String {
        let type = sqlite3_column_type(stmt, idx)
        if type == SQLITE_NULL { return "" }
        if type == SQLITE_TEXT {
            if let p = sqlite3_column_text(stmt, idx) {
                return String(cString: p)
            }
        }
        let nbytes = Int(sqlite3_column_bytes(stmt, idx))
        guard nbytes > 0, let blob = sqlite3_column_blob(stmt, idx) else { return "" }
        let buf = blob.assumingMemoryBound(to: UInt8.self)
        let isPrintable = (0..<min(nbytes, 64)).allSatisfy { buf[$0] >= 0x20 && buf[$0] < 0x7F }
        if isPrintable {
            return String(bytes: UnsafeBufferPointer(start: buf, count: nbytes), encoding: .utf8) ?? "<\(nbytes)B>"
        }
        if nbytes <= 32 {
            return (0..<nbytes).map { String(format: "%02x", buf[$0]) }.joined()
        }
        return "<\(nbytes)B blob>"
    }

    private func pidForProcessName(_ name: String) -> pid_t? {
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
            if pname == name {
                return proc.kp_proc.p_pid
            }
        }
        return nil
    }
}
