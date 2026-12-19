import SwiftUI

/// Public implementations of Gecko's network-only tools.
/// These are ordinary HTTPS/URLSession calls; no licence session is required.
struct GeckoNetworkToolsView: View {
    @StateObject private var model = GeckoNetworkModel()

    var body: some View {
        List {
            Section("Public egress") {
                HStack {
                    Text("Public IP")
                    Spacer()
                    Text(model.publicIP).font(.system(.body, design: .monospaced))
                        .foregroundStyle(.secondary)
                }

                if let info = model.ipInfo {
                    if let country = info.country {
                        LabeledContent("Country", value: country + (info.countryCode.map { " (\($0))" } ?? ""))
                    }
                    if let city = info.city {
                        LabeledContent("City", value: city)
                    }
                    if let isp = info.isp {
                        LabeledContent("ISP", value: isp)
                    }
                    if let asn = info.asn {
                        LabeledContent("ASN", value: asn)
                    }
                    if let score = info.fraudScore {
                        LabeledContent("IPQS fraud score", value: "\(score)/100")
                    }
                    if info.ipqsProxy == true || info.ipqsVPN == true || info.ipqsTor == true || info.ipqsRecentAbuse == true {
                        Text([
                            info.ipqsProxy == true ? "proxy" : nil,
                            info.ipqsVPN == true ? "VPN" : nil,
                            info.ipqsTor == true ? "Tor" : nil,
                            info.ipqsRecentAbuse == true ? "recent abuse" : nil
                        ].compactMap { $0 }.joined(separator: " · "))
                        .font(.caption)
                        .foregroundStyle(.orange)
                    }
                }

                Button {
                    Task { await model.refreshIPInfo() }
                } label: {
                    Label("Refresh IP intelligence", systemImage: "arrow.clockwise")
                }
                .disabled(model.busy)
            }

            Section {
                TextField("IPQS API key", text: $model.ipqsKey)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                Text("Stored locally in UserDefaults. Used only for the optional IPQS server reputation lookup.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } header: {
                Text("Server IP intelligence — optional")
            } footer: {
                Text("Kameleon carried IPQS fraud-score and proxy/VPN/Tor fields. Add your own ipqualityscore.com API key, then refresh the IP.")
            }

            Section {
                TextField("Identity country code, e.g. US", text: $model.expectedCountry)
                    .textInputAutocapitalization(.characters)
                    .autocorrectionDisabled()
                if let info = model.ipInfo,
                   let code = info.countryCode?.uppercased(),
                   !model.expectedCountry.isEmpty {
                    let expected = model.expectedCountry.uppercased()
                    LabeledContent("Identity check",
                                   value: code == expected ? "Coherent — exit matches identity" : "Mismatch — exit IP betrays identity")
                        .foregroundStyle(code == expected ? .green : .orange)
                }
            } header: {
                Text("Identity coherence")
            } footer: {
                Text("Optional. Gecko compared the exit IP's country with the identity's country.")
            }

            Section {
                Button {
                    Task { await model.runDNSLeakTest() }
                } label: {
                    Label(model.busy ? "Running…" : "Run DNS leak test", systemImage: "network")
                }
                .disabled(model.busy)

                if let report = model.dnsReport {
                    if let conclusion = report.conclusion {
                        Text(conclusion).font(.headline)
                    }
                    ForEach(report.resolvers) { resolver in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(resolver.ip).font(.system(.body, design: .monospaced))
                            Text([resolver.org, resolver.countryName].compactMap { $0 }.joined(separator: " · "))
                                .font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    if report.resolvers.isEmpty {
                        Text("The probe did not report any resolver yet. Try again.")
                            .foregroundStyle(.secondary)
                    }
                }
            } header: {
                Text("DNS leak test")
            } footer: {
                Text("Uses bash.ws public DNS-leak probe. Gecko's paid build used its own /api/v1/ipintel/dnsleak endpoint.")
            }

            Section {
                TextField("https://provider.example/rotate?token=…", text: $model.rotateURL)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .keyboardType(.URL)
                Button {
                    Task { await model.rotateProxy() }
                } label: {
                    Label(model.busy ? "Working…" : "Rotate now", systemImage: "arrow.triangle.2.circlepath")
                }
                .disabled(model.busy)
                if !model.rotationStatus.isEmpty {
                    Text(model.rotationStatus)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            } header: {
                Text("Proxy rotation")
            } footer: {
                Text("Calls your own rotate-provider URL, then checks the egress IP. Gecko's rotation card worked the same way; it did not use its licence backend.")
            }

            if !model.status.isEmpty {
                Section { Text(model.status).font(.footnote).foregroundStyle(.secondary) }
            }
        }
        .navigationTitle("Network Tools")
    }
}
