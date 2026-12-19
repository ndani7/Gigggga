import Foundation
import Network
import Combine
import UIKit

/// Gecko's on-device HTTP API, modelled on Kameleon's "KAMELEON DEVICE API".
///
/// It runs on port 8080 and listens on all interfaces so another device on the
/// same Wi-Fi can use http://<phone-ip>:8080/. Gecko has no licence gate, so
/// the API is available whenever the app is running.
final class GeckoLocalServer: ObservableObject {
    static let shared = GeckoLocalServer()

    let port: UInt16 = 8080
    @Published private(set) var isRunning = false
    @Published private(set) var lastError: String?
    @Published var gpsActive = false

    private var listener: NWListener?
    private let queue = DispatchQueue(label: "gecko.local-api")
    private var spoofRunning = false

    private struct HTTPRequest {
        let method: String
        let path: String
        let body: [String: Any]
    }

    private static let maxHeaderBytes = 16 * 1024
    private static let maxBodyBytes = 64 * 1024

    private init() {}

    /// Starts the TCP listener on the configured port if it is not already active.
    func start() {
        DispatchQueue.main.async {
            guard self.listener == nil else { return }
            do {
                let parameters = NWParameters.tcp
                parameters.allowLocalEndpointReuse = true
                guard let port = NWEndpoint.Port(rawValue: self.port) else { return }
                let listener = try NWListener(using: parameters, on: port)
                listener.stateUpdateHandler = { [weak self, weak listener] state in
                    DispatchQueue.main.async {
                        guard let self, let listener, self.listener === listener else { return }
                        switch state {
                        case .ready:
                            self.isRunning = true
                            self.lastError = nil
                        case .failed(let error):
                            listener.stateUpdateHandler = nil
                            listener.cancel()
                            self.listener = nil
                            self.isRunning = false
                            self.lastError = error.localizedDescription
                        case .cancelled:
                            listener.stateUpdateHandler = nil
                            self.listener = nil
                            self.isRunning = false
                        default:
                            break
                        }
                    }
                }
                listener.newConnectionHandler = { [weak self] connection in
                    self?.accept(connection)
                }
                self.listener = listener
                listener.start(queue: self.queue)
            } catch {
                self.listener = nil
                self.lastError = error.localizedDescription
                self.isRunning = false
            }
        }
    }

    /// Accepts an incoming TCP connection and begins reading an HTTP request.
    private func accept(_ connection: NWConnection) {
        connection.start(queue: queue)
        receive(connection, Data())
    }

    /// Incrementally reads and validates an HTTP/1.1 request with bounded header and body sizes.
    private func receive(_ connection: NWConnection, _ buffer: Data) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, isComplete, error in
            guard let self else { connection.cancel(); return }
            if error != nil {
                connection.cancel()
                return
            }

            var accumulated = buffer
            if let data, !data.isEmpty {
                accumulated.append(data)
            } else if !isComplete {
                connection.cancel()
                return
            }

            let headerDelimiter = Data("\r\n\r\n".utf8)
            guard let separator = accumulated.range(of: headerDelimiter) else {
                if accumulated.count > Self.maxHeaderBytes {
                    self.send(connection, status: 431, object: ["error": "request headers too large"])
                } else if isComplete {
                    self.send(connection, status: 400, object: ["error": "incomplete request"])
                } else {
                    self.receive(connection, accumulated)
                }
                return
            }

            if separator.lowerBound > Self.maxHeaderBytes {
                self.send(connection, status: 431, object: ["error": "request headers too large"])
                return
            }

            let headerText = String(decoding: accumulated[..<separator.lowerBound], as: UTF8.self)
            let lines = headerText.components(separatedBy: "\r\n")
            let first = lines.first ?? ""
            let firstParts = first.split(separator: " ")
            guard firstParts.count >= 2 else {
                self.send(connection, status: 400, object: ["error": "bad request"])
                return
            }

            let method = String(firstParts[0]).uppercased()
            let path = firstParts[1].split(separator: "?", maxSplits: 1).first.map(String.init) ?? "/"
            var parsedContentLength: Int?
            for line in lines.dropFirst() {
                if line.lowercased().hasPrefix("content-length:") {
                    let rawLength = line.split(separator: ":", maxSplits: 1).last?.trimmingCharacters(in: .whitespaces) ?? ""
                    guard let value = Int(rawLength), value >= 0 else {
                        self.send(connection, status: 400, object: ["error": "invalid content-length"])
                        return
                    }
                    if let existing = parsedContentLength, existing != value {
                        self.send(connection, status: 400, object: ["error": "conflicting content-length"])
                        return
                    }
                    parsedContentLength = value
                }
            }

            let contentLength = parsedContentLength ?? 0
            if contentLength > Self.maxBodyBytes {
                self.send(connection, status: 413, object: ["error": "payload too large"])
                return
            }

            let bodyBytes = accumulated[separator.upperBound...]
            if bodyBytes.count > Self.maxBodyBytes && contentLength == 0 {
                self.send(connection, status: 413, object: ["error": "payload too large"])
                return
            }
            guard bodyBytes.count >= contentLength else {
                if isComplete {
                    self.send(connection, status: 400, object: ["error": "incomplete body"])
                } else {
                    self.receive(connection, accumulated)
                }
                return
            }

            let bodyData = Data(bodyBytes.prefix(contentLength))
            var body: [String: Any] = [:]
            if !bodyData.isEmpty,
               let object = try? JSONSerialization.jsonObject(with: bodyData),
               let dictionary = object as? [String: Any] {
                body = dictionary
            }

            let request = HTTPRequest(method: method, path: path, body: body)
            Task { @MainActor in
                await self.route(request, connection: connection)
            }
        }
    }

    /// Serializes a JSON response and sends it with HTTP/1.1 framing before closing the connection.
    private func send(_ connection: NWConnection, status: Int, object: [String: Any]) {
        let reason: String
        switch status {
        case 200: reason = "OK"
        case 201: reason = "Created"
        case 400: reason = "Bad Request"
        case 404: reason = "Not Found"
        case 405: reason = "Method Not Allowed"
        case 409: reason = "Conflict"
        case 413: reason = "Payload Too Large"
        case 431: reason = "Request Header Fields Too Large"
        case 500: reason = "Internal Server Error"
        default: reason = "OK"
        }

        let data = (try? JSONSerialization.data(withJSONObject: object, options: [.prettyPrinted, .sortedKeys])) ?? Data("{\"error\":\"encoding failed\"}".utf8)
        let headers = [
            "HTTP/1.1 \(status) \(reason)",
            "Content-Type: application/json; charset=utf-8",
            "Content-Length: \(data.count)",
            "Connection: close",
            "Access-Control-Allow-Origin: *",
            "Cache-Control: no-store",
            "",
            ""
        ].joined(separator: "\r\n")
        connection.send(content: Data(headers.utf8) + data, completion: .contentProcessed { _ in
            connection.cancel()
        })
    }

    /// Routes a parsed HTTP request to its corresponding local API handler.
    @MainActor
    private func route(_ request: HTTPRequest, connection: NWConnection) async {
        var path = request.path
        if path == "/api/v1" {
            path = "/"
        } else if path.hasPrefix("/api/v1/") {
            path = String(path.dropFirst(7))
        }
        if path.isEmpty { path = "/" }

        switch (request.method, path) {
        case ("GET", "/"):
            send(connection, status: 200, object: docs())
        case ("GET", "/ping"), ("GET", "/health"):
            send(connection, status: 200, object: ["ok": true, "version": "BETA v1", "service": "Gecko Device API"])
        case ("GET", "/status"):
            send(connection, status: 200, object: statusObject())

        case ("GET", "/containers"):
            send(connection, status: 200, object: ["containers": containerRows(), "active_container_id": GeckoContainerStore.shared.activeContainerID ?? NSNull()])

        case ("POST", "/containers/switch"):
            guard let id = request.body["id"] as? String,
                  let container = GeckoContainerStore.shared.containers.first(where: { $0.id == id }) else {
                send(connection, status: 400, object: ["error": "unknown container id"])
                return
            }
            let result = await switchContainer(container)
            send(connection, status: result.ok ? 200 : 500, object: result.body)

        case ("POST", "/containers/rename"):
            guard let id = request.body["id"] as? String,
                  let name = request.body["name"] as? String,
                  GeckoContainerStore.shared.rename(id, to: name) else {
                send(connection, status: 400, object: ["error": "rename failed"])
                return
            }
            send(connection, status: 200, object: ["ok": true, "id": id, "name": name])

        case ("DELETE", "/containers/all"):
            GeckoContainerStore.shared.deleteAll()
            send(connection, status: 200, object: ["ok": true, "deleted": "all"])

        case ("DELETE", let p) where p.hasPrefix("/containers/"):
            let id = String(p.dropFirst("/containers/".count)).removingPercentEncoding ?? String(p.dropFirst("/containers/".count))
            if id == "all" {
                GeckoContainerStore.shared.deleteAll()
                send(connection, status: 200, object: ["ok": true, "deleted": "all"])
            } else if GeckoContainerStore.shared.delete(id) {
                send(connection, status: 200, object: ["ok": true, "deleted": id])
            } else {
                send(connection, status: 409, object: ["error": "cannot delete active or unknown container"])
            }

        case ("GET", "/profiles"):
            let rows: [[String: Any]] = ProfileStore.shared.profiles.map { p in
                ["id": p.id, "app": p.appLabel, "label": p.label, "bundle_id": p.bundleID, "active": p.isActive]
            }
            send(connection, status: 200, object: ["profiles": rows])

        case ("POST", "/spoof"):
            let result = await spoof(body: request.body)
            send(connection, status: result.status, object: result.body, requestID: result.requestID)

        case ("POST", "/gps/start"):
            await gpsStart(body: request.body, connection: connection)
        case ("POST", "/gps/stop"):
            let rc = gecko_locationsim_stop()
            gpsActive = false
            send(connection, status: rc == 0 ? 200 : 500, object: ["success": rc == 0, "gps": ["active": false]])

        case ("POST", "/rotate/url"):
            guard let url = request.body["url"] as? String else {
                send(connection, status: 400, object: ["error": "missing url"])
                return
            }
            guard url.lowercased().hasPrefix("http://") || url.lowercased().hasPrefix("https://") else {
                send(connection, status: 400, object: ["error": "not a valid http(s) URL"])
                return
            }
            UserDefaults.standard.set(url, forKey: "gecko.rotate.url")
            send(connection, status: 200, object: ["ok": true, "url": url])
        case ("GET", "/rotate/url"):
            send(connection, status: 200, object: ["url": UserDefaults.standard.string(forKey: "gecko.rotate.url") ?? ""])
        case ("POST", "/rotate"):
            let model = GeckoNetworkModel()
            await model.rotateProxy()
            let ok = model.rotationStatus.hasPrefix("rotated")
            let statusCode = ok ? 200 : (model.rotationStatus.contains("URL") ? 400 : 500)
            send(connection, status: statusCode, object: ["ok": ok, "status": model.rotationStatus])

        case ("GET", "/ipintel"):
            await ipintel(connection: connection)
        case ("GET", "/ipintel/dns"):
            await dnsLeak(connection: connection)
        case ("GET", "/ipintel/keys"):
            send(connection, status: 200, object: maskedKeys())
        case ("PUT", "/ipintel/keys"):
            var saved: [String] = []
            for key in ["abuseipdb", "proxycheck", "ipqs"] {
                if let value = request.body[key] as? String {
                    let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
                    if trimmed.isEmpty { UserDefaults.standard.removeObject(forKey: "gecko.ipintel.\(key)") }
                    else { UserDefaults.standard.set(trimmed, forKey: "gecko.ipintel.\(key)") }
                    if key == "ipqs" {
                        if trimmed.isEmpty { UserDefaults.standard.removeObject(forKey: "gecko.ipqs.key") }
                        else { UserDefaults.standard.set(trimmed, forKey: "gecko.ipqs.key") }
                    }
                    saved.append(key)
                }
            }
            send(connection, status: 200, object: ["ok": true, "saved": saved])

        case ("GET", "/docs"):
            send(connection, status: 200, object: docs())
        default:
            send(connection, status: 404, object: ["error": "not found", "method": request.method, "path": request.path])
        }
    }

    // MARK: - Status / docs

    @MainActor
    private func statusObject() -> [String: Any] {
        let manager = GeckoManager.shared
        return [
            "ok": true,
            "version": "BETA v1",
            "exploit_ready": manager.dsready,
            "engine_running": manager.dsrunning,
            "vfs_ready": manager.vfsready,
            "sandbox_ready": manager.sbxready,
            "remote_call_ready": manager.rcready,
            "kernel_base": String(format: "0x%llx", manager.kernbase),
            "gps": ["active": gpsActive],
            "active_container_id": GeckoContainerStore.shared.activeContainerID ?? NSNull()
        ]
    }

    @MainActor
    private func containerRows() -> [[String: Any]] {
        GeckoContainerStore.shared.containers.map { c in
            ["id": c.id, "name": c.name, "apps": c.appLabels, "active": c.id == GeckoContainerStore.shared.activeContainerID, "profiles": c.profiles]
        }
    }

    private func docs() -> [String: Any] {
        ["name": "Gecko Device API", "version": "BETA v1", "base": "http://<phone-ip>:\(port)", "authenticated": false,
         "endpoints": ["GET /ping", "GET /status", "POST /spoof", "GET /containers", "POST /containers/switch",
                       "POST /containers/rename", "DELETE /containers/<id>", "DELETE /containers/all",
                       "POST /gps/start", "POST /gps/stop", "GET /ipintel", "GET /ipintel/dns",
                       "GET /ipintel/keys", "PUT /ipintel/keys", "POST /rotate/url", "GET /rotate/url", "POST /rotate"]]
    }

    // MARK: - IP Intel

    @MainActor
    private func ipintel(connection: NWConnection) async {
        guard GeckoManager.shared.dsready else {
            send(connection, status: 409, object: ["error": "exploit not ready"])
            return
        }
        let model = GeckoNetworkModel()
        await model.refreshIPInfo()
        guard let info = model.ipInfo else {
            send(connection, status: 500, object: ["success": false, "error": model.status])
            return
        }
        var object: [String: Any] = [
            "success": true,
            "ip": info.ip,
            "country": info.country ?? "",
            "country_code": info.countryCode ?? "",
            "city": info.city ?? "",
            "region": info.region ?? "",
            "isp": info.isp ?? "",
            "asn": info.asn ?? "",
            "coherence": info.countryCode == nil ? "unknown" : "unchecked",
            "source": "public-ip echo providers"
        ]
        if let score = info.fraudScore { object["fraud_score"] = score }
        for (name, value) in [("proxy", info.ipqsProxy), ("vpn", info.ipqsVPN), ("tor", info.ipqsTor), ("recent_abuse", info.ipqsRecentAbuse)] {
            if let value { object[name] = value }
        }
        send(connection, status: 200, object: object)
    }

    @MainActor
    private func dnsLeak(connection: NWConnection) async {
        guard GeckoManager.shared.dsready else {
            send(connection, status: 409, object: ["error": "exploit not ready"])
            return
        }
        let model = GeckoNetworkModel()
        await model.runDNSLeakTest()
        guard let report = model.dnsReport else {
            send(connection, status: 500, object: ["success": false, "error": model.status])
            return
        }
        let rows: [[String: Any]] = report.resolvers.map {
            ["ip": $0.ip, "country": $0.country ?? "", "country_name": $0.countryName ?? "", "asn": $0.asn ?? "", "org": $0.org ?? ""]
        }
        let leak = (report.conclusion ?? "").lowercased().contains("leaking") && !(report.conclusion ?? "").lowercased().contains("not leaking")
        send(connection, status: 200, object: ["success": true, "resolvers": rows, "conclusion": report.conclusion ?? "", "_verdict": leak ? "leak" : "clean", "source": "bash.ws"])
    }

    private func masked(_ value: String?) -> String {
        guard let value, !value.isEmpty else { return "" }
        if value.count <= 7 { return String(repeating: "•", count: value.count) }
        return String(value.prefix(4)) + "…" + String(value.suffix(3))
    }

    private func maskedKeys() -> [String: Any] {
        ["abuseipdb": masked(UserDefaults.standard.string(forKey: "gecko.ipintel.abuseipdb")),
         "proxycheck": masked(UserDefaults.standard.string(forKey: "gecko.ipintel.proxycheck")),
         "ipqs": masked(UserDefaults.standard.string(forKey: "gecko.ipintel.ipqs"))]
    }

    // MARK: - GPS

    @MainActor
    private func gpsStart(body: [String: Any], connection: NWConnection) async {
        guard GeckoManager.shared.dsready else {
            send(connection, status: 409, object: ["error": "exploit not ready"])
            return
        }
        guard UIApplication.shared.applicationState == .active else {
            send(connection, status: 409, object: ["error": "foreground_required"])
            return
        }
        let lat = (body["lat"] as? NSNumber)?.doubleValue ?? 41.3874
        let lon = (body["lon"] as? NSNumber)?.doubleValue ?? 2.1686
        let rc = gecko_locationsim_start(lat, lon)
        if rc == 0 { gpsActive = true }
        send(connection, status: rc == 0 ? 200 : 500, object: ["success": rc == 0, "gps": ["active": gpsActive], "lat": lat, "lon": lon, "error": rc == 0 ? NSNull() : String(cString: gecko_locationsim_last_error())])
    }

    // MARK: - Container switch

    @MainActor
    private func switchContainer(_ container: GeckoContainer) async -> (ok: Bool, body: [String: Any]) {
        guard GeckoManager.shared.vfsready else { return (false, ["error": "exploit not ready"]) }
        var steps: [(ProfileTargetDef, SavedProfile)] = []
        for (app, profileID) in container.profiles {
            guard let target = ProfileTargets.all.first(where: { $0.label == app }),
                  let profile = ProfileStore.shared.profiles.first(where: { $0.id == profileID }),
                  profile.appLabel == target.label else {
                return (false, ["error": "missing profile for \(app)"])
            }
            steps.append((target, profile))
        }
        guard !steps.isEmpty else { return (false, ["error": "container has no profiles"]) }
        guard GeckoManager.shared.reserveIDFVWorkflow() else { return (false, ["error": "identity operation busy"]) }

        return await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                guard GeckoManager.shared.beginReservedIDFVWorkflow() else {
                    DispatchQueue.main.async { continuation.resume(returning: (false, ["error": "could not start identity workflow"])) }
                    return
                }
                defer { GeckoManager.shared.endIDFVWorkflow() }
                var failure: String?
                for (target, profile) in steps {
                    // Check in the live state even when this container shares
                    // the active profile id for this app.
                    if let active = ProfileStore.shared.activeProfile(app: target.label) {
                        let checkpoint = ProfileEngine.shared.checkpointProfile(target: target, dir: ProfileStore.shared.profileDir(active.id))
                        guard checkpoint.archiveVerified && checkpoint.verified && !checkpoint.requiresReboot else { failure = "checkpoint \(target.label)"; break }
                        DispatchQueue.main.sync {
                            ProfileStore.shared.recordCheckpoint(id: active.id, outcome: checkpoint)
                            ProfileStore.shared.save()
                        }
                    }
                    let outcome = ProfileEngine.shared.switchToProfile(target: target, dir: ProfileStore.shared.profileDir(profile.id))
                    guard outcome.verified && !outcome.requiresReboot else { failure = "switch \(target.label)"; break }
                    DispatchQueue.main.sync { ProfileStore.shared.setActive(id: profile.id) }
                }
                DispatchQueue.main.async {
                    if let failure {
                        GeckoContainerStore.shared.setActive(nil)
                        continuation.resume(returning: (false, ["error": failure]))
                    } else {
                        GeckoContainerStore.shared.setActive(container.id)
                        continuation.resume(returning: (true, ["success": true, "container_id": container.id, "container_name": container.name]))
                    }
                }
            }
        }
    }

    // MARK: - Spoof (best-effort container flow)

    private func targetForBundle(_ bundleID: String) -> ProfileTargetDef? {
        let map = [
            "com.burbn.instagram": "Instagram", "com.burbn.barcelona": "Threads",
            "com.toyopagroup.picaboo": "Snapchat", "com.zhiliaoapp.musically": "TikTok",
            "com.badoo.Badoo": "Badoo", "com.3nder.threender": "Feeld",
            "com.vinted.vinted": "Vinted", "com.facebook.Facebook": "Meta",
            "com.facebook.Messenger": "Meta", "com.tinder": "Tinder",
            "co.hinge": "Hinge", "com.okcupid.okcupid": "OKCupid", "com.reddit.reddit": "Reddit"
        ]
        let label = map[bundleID] ?? ProfileTargets.all.first(where: { $0.label.caseInsensitiveCompare(bundleID) == .orderedSame })?.label
        guard let label else { return nil }
        return ProfileTargets.all.first(where: { $0.label == label })
    }

    /// This is Gecko's best-effort /spoof: capture current state into new
    /// per-app profiles with ProfileEngine.saveProfile (which also applies a
    /// fresh identity), then create and activate a container for those profiles.
    @MainActor
    private func spoof(body: [String: Any]) async -> (status: Int, body: [String: Any], requestID: String) {
        let requestID = UUID().uuidString
        let manager = GeckoManager.shared
        guard !spoofRunning else { return (409, ["success": false, "error": "spoof already running", "steps": [], "failed_steps": []], requestID) }
        guard manager.vfsready else { return (409, ["success": false, "error": "exploit not ready", "steps": [], "failed_steps": []], requestID) }

        let requested = body["apps"] as? [String]
        var targets: [ProfileTargetDef] = []
        if let requested, !requested.isEmpty {
            for bundle in requested {
                if let target = targetForBundle(bundle) { targets.append(target) }
            }
        } else {
            targets = ProfileTargets.all
        }
        if targets.isEmpty { return (400, ["success": false, "error": "no supported apps", "steps": [], "failed_steps": []], requestID) }
        guard manager.reserveIDFVWorkflow() else { return (409, ["success": false, "error": "identity operation busy", "steps": [], "failed_steps": []], requestID) }

        spoofRunning = true
        let containerName = "Container \(GeckoContainerStore.shared.containers.count + 1)"
        let outcome: (ok: Bool, error: String?, failed: [String], steps: [[String: Any]], id: String?) = await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                guard manager.beginReservedIDFVWorkflow() else {
                    DispatchQueue.main.async { continuation.resume(returning: (false, "could not start identity workflow", [], [], nil)) }
                    return
                }
                defer { manager.endIDFVWorkflow() }
                var profiles: [String: String] = [:]
                var steps: [[String: Any]] = []
                var failed: [String] = []
                for target in targets {
                    let id = UUID().uuidString
                    let dir = ProfileStore.shared.profileDir(id)
                    let result = ProfileEngine.shared.saveProfile(target: target, dir: dir)
                    steps.append(["id": target.label.lowercased(), "success": result.verified])
                    guard result.verified else { failed.append(target.label.lowercased()); break }
                    let summary = "kc \(result.keychainCaptured) · files \(result.containerItems) · tcc \(result.tccCaptured)"
                    let profile = SavedProfile(id: id, appLabel: target.label, bundleID: result.bundleID, createdAt: Date(), label: containerName, isActive: false, mgUUID1: result.mgUUID1, mgUUID2: result.mgUUID2, summary: summary)
                    DispatchQueue.main.sync {
                        ProfileStore.shared.profiles.append(profile)
                        ProfileStore.shared.save()
                    }
                    profiles[target.label] = id
                }
                DispatchQueue.main.async {
                    if failed.isEmpty {
                        let container = GeckoContainerStore.shared.create(name: containerName, profiles: profiles)
                        GeckoContainerStore.shared.setActive(container.id)
                        continuation.resume(returning: (true, nil, [], steps, container.id))
                    } else {
                        continuation.resume(returning: (false, "spoof_incomplete", failed, steps, nil))
                    }
                }
            }
        }
        spoofRunning = false

        if outcome.ok, let id = outcome.id {
            return (200, ["success": true, "container_id": id, "container_name": containerName, "failed_steps": [], "steps": outcome.steps], requestID)
        }
        return (500, ["success": false, "error": "spoof_incomplete", "failed_steps": outcome.failed, "steps": outcome.steps], requestID)
    }
}

private extension GeckoLocalServer {
    func send(_ connection: NWConnection, status: Int, object: [String: Any], requestID: String?) {
        var copy = object
        if let requestID { copy["request_id"] = requestID }
        send(connection, status: status, object: copy)
    }
}
