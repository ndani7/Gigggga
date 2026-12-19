import Foundation
import Combine

/// Public IP and geolocation metadata returned by network intelligence checks.
struct GeckoIPInfo: Equatable {
    var ip: String
    var country: String? = nil
    var countryCode: String? = nil
    var city: String? = nil
    var region: String? = nil
    var isp: String? = nil
    var asn: String? = nil
    var latitude: Double? = nil
    var longitude: Double? = nil
    var fraudScore: Int? = nil
    var ipqsProxy: Bool? = nil
    var ipqsVPN: Bool? = nil
    var ipqsTor: Bool? = nil
    var ipqsRecentAbuse: Bool? = nil
}

struct GeckoDNSResolver: Identifiable, Equatable {
    var id: String { ip }
    var ip: String
    var country: String?
    var countryName: String?
    var asn: String?
    var org: String?
}

struct GeckoDNSLeakReport: Equatable {
    var resolvers: [GeckoDNSResolver]
    var conclusion: String?
}

private struct GeckoBashWSRecord: Decodable {
    let ip: String
    let country: String?
    let country_name: String?
    let asn: String?
    let org: String?
    let type: String
}

enum GeckoNetworkError: LocalizedError {
    case badStatus(Int)
    case noPublicIP
    case badResponse
    case badDNSID

    var errorDescription: String? {
        switch self {
        case .badStatus(let code): "HTTP \(code)"
        case .noPublicIP: "public IP lookup failed"
        case .badResponse: "unexpected response"
        case .badDNSID: "DNS test server returned an invalid test id"
        }
    }
}

@MainActor
final class GeckoNetworkModel: ObservableObject {
    @Published var publicIP: String = "—"
    @Published var ipInfo: GeckoIPInfo?
    @Published var expectedCountry: String = ""
    @Published var ipqsKey: String = UserDefaults.standard.string(forKey: "gecko.ipqs.key") ?? ""
    @Published var dnsReport: GeckoDNSLeakReport?
    @Published var rotateURL: String = UserDefaults.standard.string(forKey: "gecko.rotate.url") ?? ""
    @Published var rotationStatus: String = ""
    @Published var status: String = ""
    @Published var busy: Bool = false

    private let session: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 12
        config.timeoutIntervalForResource = 30
        return URLSession(configuration: config)
    }()

    private let dnsSession: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 4
        config.timeoutIntervalForResource = 6
        return URLSession(configuration: config)
    }()

    private static let publicIPEchoes: [URL] = [
        URL(string: "https://api.ipify.org?format=json")!,
        URL(string: "https://ipv4.icanhazip.com")!,
        URL(string: "https://checkip.amazonaws.com")!,
        URL(string: "https://ipwho.is/")!
    ]

    private func fetch(_ url: URL) async throws -> Data {
        let (data, response) = try await session.data(from: url)
        if let http = response as? HTTPURLResponse, !(200..<300).contains(http.statusCode) {
            throw GeckoNetworkError.badStatus(http.statusCode)
        }
        return data
    }

    func refreshIPInfo() async {
        busy = true
        status = ""
        defer { busy = false }
        do {
            var found: GeckoIPInfo?
            var lastError: Error?

            for url in Self.publicIPEchoes {
                do {
                    let data = try await fetch(url)
                    let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
                    if let ip = object?["ip"] as? String, !ip.isEmpty {
                        var info = GeckoIPInfo(ip: ip)
                        info.country = object?["country"] as? String
                        info.countryCode = object?["country_code"] as? String
                        info.city = object?["city"] as? String
                        info.region = object?["region"] as? String
                        info.latitude = (object?["latitude"] as? NSNumber)?.doubleValue
                        info.longitude = (object?["longitude"] as? NSNumber)?.doubleValue
                        if let connection = object?["connection"] as? [String: Any] {
                            info.isp = connection["isp"] as? String
                            info.asn = connection["asn"] as? String ?? (connection["asn"] as? NSNumber)?.stringValue
                        }
                        found = info
                        break
                    }
                    if let text = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
                       !text.isEmpty, !text.contains("<") {
                        found = GeckoIPInfo(ip: text)
                        break
                    }
                } catch {
                    lastError = error
                }
            }

            guard var info = found else {
                throw lastError ?? GeckoNetworkError.noPublicIP
            }
            publicIP = info.ip
            ipInfo = info
            let key = ipqsKey.trimmingCharacters(in: .whitespacesAndNewlines)
            if !key.isEmpty {
                UserDefaults.standard.set(key, forKey: "gecko.ipqs.key")
                if let scored = try? await ipqsLookup(ip: info.ip, key: key) {
                    info.fraudScore = (scored["fraud_score"] as? NSNumber)?.intValue
                    info.ipqsProxy = scored["proxy"] as? Bool
                    info.ipqsVPN = scored["vpn"] as? Bool
                    info.ipqsTor = scored["tor"] as? Bool
                    info.ipqsRecentAbuse = scored["recent_abuse"] as? Bool
                    ipInfo = info
                }
            }
            status = "IP intelligence refreshed"
        } catch {
            status = "IP lookup failed: \(error.localizedDescription)"
        }
    }

    private static let pathSegmentAllowed = CharacterSet.urlPathAllowed.subtracting(CharacterSet(charactersIn: "/"))

    /// Optional IPQS server-side IP reputation using a user-supplied IPQS API key.
    private func ipqsLookup(ip: String, key: String) async throws -> [String: Any] {
        guard let encodedKey = key.addingPercentEncoding(withAllowedCharacters: Self.pathSegmentAllowed),
              let encodedIP = ip.addingPercentEncoding(withAllowedCharacters: Self.pathSegmentAllowed),
              let url = URL(string: "https://ipqualityscore.com/api/json/ip/\(encodedKey)/\(encodedIP)?strictness=1&allow_public_access_points=true") else {
            throw GeckoNetworkError.badResponse
        }
        let data = try await fetch(url)
        guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              object["success"] as? Bool == true else {
            throw GeckoNetworkError.badResponse
        }
        return object
    }

    /// Public DNS-leak test using bash.ws (no vendor session required).
    /// Mirrors dnsLeakTest(identityCountry:): send resolvable probes through the
    /// system resolver, then read the authoritative server's observed resolvers.
    func runDNSLeakTest() async {
        busy = true
        status = ""
        defer { busy = false }
        dnsReport = nil
        do {
            let idData = try await fetch(URL(string: "https://bash.ws/id")!)
            let id = (String(data: idData, encoding: .utf8) ?? "")
                .trimmingCharacters(in: .whitespacesAndNewlines)

            guard !id.isEmpty, id.count <= 80,
                  id.unicodeScalars.allSatisfy({ CharacterSet.alphanumerics.contains($0) }) else {
                throw GeckoNetworkError.badDNSID
            }

            for n in 1...5 {
                if let url = URL(string: "https://\(n).\(id).bash.ws/") {
                    _ = try? await dnsSession.data(from: url)
                }
            }
            try await Task.sleep(nanoseconds: 1_000_000_000)

            let data = try await fetch(URL(string: "https://bash.ws/dnsleak/test/\(id)?json")!)
            let records = try JSONDecoder().decode([GeckoBashWSRecord].self, from: data)
            let resolvers = records.filter { $0.type == "dns" }.map {
                GeckoDNSResolver(ip: $0.ip, country: $0.country, countryName: $0.country_name, asn: $0.asn, org: $0.org)
            }
            let conclusion = records.first(where: { $0.type == "conclusion" })?.ip
            dnsReport = GeckoDNSLeakReport(resolvers: resolvers, conclusion: conclusion)
            status = resolvers.isEmpty ? "No DNS resolvers observed yet" : "DNS leak test complete"
        } catch {
            status = "DNS leak test failed: \(error.localizedDescription)"
        }
    }

    /// Gecko's proxy rotation card: the user supplies a provider URL; the
    /// app calls it and then verifies the resulting egress IP.
    func rotateProxy() async {
        let trimmed = rotateURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: trimmed),
              let scheme = url.scheme?.lowercased(), scheme == "http" || scheme == "https" else {
            rotationStatus = trimmed.isEmpty ? "no rotate URL set" : "not a valid http(s) URL"
            return
        }
        UserDefaults.standard.set(trimmed, forKey: "gecko.rotate.url")
        busy = true
        rotationStatus = "rotating…"
        defer { busy = false }
        do {
            let (_, response) = try await session.data(from: url)
            let code = (response as? HTTPURLResponse)?.statusCode ?? 0
            guard (200..<300).contains(code) else {
                rotationStatus = "rotation call failed: HTTP \(code)"
                return
            }
            let ip = try await publicIPString()
            publicIP = ip
            rotationStatus = "rotated · egress \(ip)"
        } catch {
            rotationStatus = "rotation failed: \(error.localizedDescription)"
        }
    }

    private func publicIPString() async throws -> String {
        for url in Self.publicIPEchoes {
            do {
                let data = try await fetch(url)
                if let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                   let ip = object["ip"] as? String, !ip.isEmpty {
                    return ip
                }
                if let text = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
                   !text.isEmpty, !text.contains("<") {
                    return text
                }
            } catch {
                continue
            }
        }
        throw GeckoNetworkError.noPublicIP
    }
}
