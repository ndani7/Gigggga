import SwiftUI

/// In-app reference for the Gecko device HTTP API (port 8080).
struct GeckoAPIDocsView: View {
    @ObservedObject private var server = GeckoLocalServer.shared

    private let endpoints: [(String, String)] = [
        ("GET /ping", "Health check: { ok, version }"),
        ("GET /status", "Engine, GPS and active-container state"),
        ("POST /spoof", "Generate a fresh identity, reset selected apps and activate a new container"),
        ("GET /containers", "List containers and the active container id"),
        ("POST /containers/switch", "Switch to { id }"),
        ("POST /containers/rename", "Rename { id, name }"),
        ("DELETE /containers/<id>", "Delete one container"),
        ("DELETE /containers/all", "Delete every container"),
        ("POST /gps/start", "Set { lat, lon }; body optional"),
        ("POST /gps/stop", "Stop GPS simulation"),
        ("GET /ipintel", "Public IP, geo, network and optional IPQS score"),
        ("GET /ipintel/dns", "Run a DNS leak probe"),
        ("GET /ipintel/keys", "Show masked IP-reputation keys"),
        ("PUT /ipintel/keys", "Set abuseipdb, proxycheck and ipqs keys"),
        ("POST /rotate/url", "Persist a rotate-provider URL"),
        ("GET /rotate/url", "Read the rotate-provider URL"),
        ("POST /rotate", "Rotate the egress IP now")
    ]

    var body: some View {
        List {
            Section {
                LabeledContent("Port", value: "\(server.port)")
                LabeledContent("State", value: server.isRunning ? "Running" : "Stopped")
                if let error = server.lastError {
                    Text(error).font(.footnote).foregroundStyle(.orange)
                }
                Button("Start Device API") { server.start() }
                    .disabled(server.isRunning)
            } header: {
                Text("Device API")
            } footer: {
                Text("Open http://<your-iPhone-IP>:\(server.port)/ping from another device on the same Wi-Fi, or http://localhost:\(server.port) on-device. Gecko has no licence gate.")
            }

            Section("LARA research API") {
                LabeledContent("Port", value: "8765")
                Text("Runs separately from the Device API. Requires the X-Gecko-Token header except for GET /health. See HTTP_ENDPOINT.md for the full route list.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Section("Endpoints") {
                ForEach(endpoints, id: \.0) { path, description in
                    VStack(alignment: .leading, spacing: 3) {
                        Text(path).font(.system(.footnote, design: .monospaced)).foregroundStyle(.green)
                        Text(description).font(.caption).foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 2)
                }
            }

            Section {
                Text("curl http://<iPhone-IP>:\(server.port)/status")
                    .font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                Text("curl -X POST http://<iPhone-IP>:\(server.port)/containers/switch -H 'Content-Type: application/json' -d '{\"id\":\"…\"}'")
                    .font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                Text("curl -X POST http://<iPhone-IP>:\(server.port)/gps/start -H 'Content-Type: application/json' -d '{\"lat\":41.3874,\"lon\":2.1686}'")
                    .font(.system(.caption, design: .monospaced)).textSelection(.enabled)
            } header: {
                Text("Examples")
            } footer: {
                Text("Kameleon's paid build exposed this local API only after licence activation. Gecko's is open; destructive calls such as /spoof still require the kernel engine and VFS to be ready.")
            }
        }
        .navigationTitle("Device API")
    }
}
