import Foundation

// Stable diagnostic codes for profile/identity failures.
//
// A code identifies the failing phase, not merely the final symptom. The
// original human-readable error always follows the code in logs and alerts.
// Codes are intentionally pure classification: they never change control flow.
enum GeckoProfileErrorCode {
    private static let rules: [(String, [String])] = [
        // More specific phases first: e.g. "TCC deletion failed" must not be
        // classified as generic TCC capture.
        ("GE-TCC-003", ["tcc deletion failed"]),
        ("GE-TCC-004", ["tcc state reappeared after identity activation", "final post-identity tcc reset verification"]),
        ("GE-TCC-006", ["tcc state changed after identity activation", "tcc restored", "tccd sql restored"]),
        ("GE-TCC-005", ["tcc restore incomplete", "tccd sql restore", "tcc restore"]),
        ("GE-TCC-002", ["tcc archive was not written", "tcc.json is missing or corrupt", "tcc.json is corrupt", "tcc.json contains an invalid"]),
        ("GE-TCC-001", ["tcc capture failed", "tccd snapshot", "tcc: capture failed"]),

        ("GE-FP-001", ["install fingerprint reset left"]),
        ("GE-FP-002", ["install fingerprint restore left"]),
        ("GE-FP-003", ["fingerprint capture failed", "itunesmetadata"]),

        ("GE-KC-001", ["keychain database or live wal", "keychain database or live wal/shm", "vfs access failed for database"]),
        ("GE-KC-002", ["keychain capture failed", "no keychain credentials", "zero keychain credentials"]),
        ("GE-KC-003", ["keychain archive failed", "keychain.json is missing or corrupt", "keychain.json is corrupt"]),
        ("GE-KC-004", ["keychain schema could not be fingerprinted", "keychain synchronization-state"]),
        ("GE-KC-005", ["keychain sweep failed"]),
        ("GE-KC-006", ["keychain restore did not preserve", "keychain restore incomplete"]),
        ("GE-KC-007", ["keychain service was unavailable"]),

        ("GE-APN-001", ["apn token capture failed", "apn token archive failed"]),
        ("GE-APN-002", ["apn token sweep failed"]),
        ("GE-APN-003", ["apn token restore did not verify"]),

        ("GE-CNT-002", ["container reset left", "container wipe left", "container state reappeared"]),
        ("GE-CNT-003", ["restore write failed", "container restore incomplete"]),
        ("GE-CNT-001", ["container capture incomplete", "container discovery was incomplete", "no application container found", "profile has no archived application container"]),

        ("GE-SYS-003", ["system state reappeared after identity activation", "final post-identity system reset verification"]),
        ("GE-SYS-002", ["system state deletion failed"]),
        ("GE-SYS-004", ["system state restore incomplete", "system restore", "system state restore"]),
        ("GE-SYS-001", ["system state capture failed", "system state archive incomplete", "system state archive is unreadable"]),

        ("GE-CKY-003", ["cookie state reappeared after identity activation", "cookie state changed after identity activation"]),
        ("GE-CKY-002", ["cookie deletion failed"]),
        ("GE-CKY-004", ["cookie restore incomplete", "cookie archive is unreadable", "cookies.json is corrupt"]),
        ("GE-CKY-001", ["cookie capture failed", "cookie archive was not written", "cookies.json contains a malformed"]),

        ("GE-TGT-002", ["would not stay terminated", "would not stay dead"]),
        ("GE-TGT-001", ["target relaunched"]),

        ("GE-MG-001", ["gestalt"]),
        ("GE-IDFV-001", ["idfv", "idfa"]),
        ("GE-LD-001", ["launchd identity", "requires a reboot", "quarantined", "protected daemon invalidation failed"]),
        ("GE-RB-001", ["rollback", "could not preserve previous snapshot", "previous snapshot rollback failed"]),
        ("GE-FS-001", ["insufficient storage", "available storage could not be measured", "rollback storage preflight", "profile directory create"]),
        ("GE-MAN-001", ["manifest creation failed", "manifest was not written"]),
        ("GE-SCOPE-001", ["target application bundle not found", "signed entitlements", "authentication scope", "bundle set differs", "version/build differs", "signed keychain access-group schema", "signed application-group schema"]),
        ("GE-SCOPE-002", ["keychain access groups could not be resolved"]),
        ("GE-ID-001", ["profile identity", "profile identifier archive", "profile mobilegestalt identity", "lsd exact process identity", "current idfv", "identity archive", "identity.json is missing"]),
    ]

    /// Classify one human-readable error. Unknown errors remain actionable as
    /// GE-PROFILE-999 and retain their full original text.
    static func code(for error: String) -> String {
        let text = error.lowercased()
        for (code, needles) in rules where needles.contains(where: { text.contains($0) }) {
            return code
        }
        return "GE-PROFILE-999"
    }

    /// Unique codes in first-seen order for a list of errors.
    static func codes(for errors: [String]) -> [String] {
        var seen = Set<String>()
        var result: [String] = []
        for error in errors {
            let value = code(for: error)
            if seen.insert(value).inserted { result.append(value) }
        }
        return result
    }

    static func summary(for errors: [String]) -> String {
        let values = codes(for: errors)
        return values.isEmpty ? "GE-PROFILE-999" : values.map { "[\($0)]" }.joined(separator: " ")
    }
}
