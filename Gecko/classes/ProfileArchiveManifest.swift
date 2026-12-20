//
//  ProfileArchiveManifest.swift
//  gecko
//
//  Versioned, deterministic integrity and compatibility metadata for profile
//  archives. The manifest deliberately does not encrypt or transform payloads.
//

import CryptoKit
import Darwin
import Foundation
import SQLite3
import UIKit

enum ProfileArchiveEntryKind: String, Codable, Equatable {
    case regularFile
    case directory
    case symbolicLink
}

struct ProfileArchiveEntry: Codable, Equatable {
    let relativePath: String
    let kind: ProfileArchiveEntryKind
    let size: Int64
    var sha256: String?
    let symbolicLinkTarget: String?
    let posixMode: UInt32
    let ownerUID: UInt32
    let ownerGID: UInt32
    let bsdFlags: UInt32
}

struct ProfileArchiveHostMetadata: Codable, Equatable {
    let machine: String
    let deviceModel: String
    let systemName: String
    let systemVersion: String
    let osBuild: String
}

struct ProfileArchiveApplicationMetadata: Codable, Equatable {
    let bundleIdentifier: String
    let version: String
    let build: String
}

struct ProfileArchiveDatabaseColumn: Codable, Equatable {
    let ordinal: Int32
    let name: String
    let declaredType: String
    let notNull: Bool
    let defaultValue: String?
    let primaryKeyOrdinal: Int32
    let hidden: Int32
}

struct ProfileArchiveDatabaseTable: Codable, Equatable {
    let name: String
    let creationSQL: String?
    let columns: [ProfileArchiveDatabaseColumn]
}

struct ProfileArchiveDatabaseObject: Codable, Equatable {
    let type: String
    let name: String
    let tableName: String
    let creationSQL: String?
}

struct ProfileArchiveDatabase: Codable, Equatable {
    let identifier: String
    let role: ProfileArchiveDatabaseInput.Role
    let required: Bool
    let archivedRelativePath: String?
    let userVersion: Int64
    let applicationID: Int64
    let pageSize: Int64
    let quickCheck: [String]
    let schemaSHA256: String
    let objects: [ProfileArchiveDatabaseObject]
    let tables: [ProfileArchiveDatabaseTable]
}

private struct ProfileArchiveDatabaseSchemaPayload: Encodable {
    let userVersion: Int64
    let applicationID: Int64
    let pageSize: Int64
    let objects: [ProfileArchiveDatabaseObject]
    let tables: [ProfileArchiveDatabaseTable]
}

struct ProfileArchiveManifest: Codable, Equatable {
    static let supportedSchemaVersion = 1

    let schemaVersion: Int
    let target: String
    let createdAt: Date
    let host: ProfileArchiveHostMetadata
    let gecko: ProfileArchiveApplicationMetadata
    let entries: [ProfileArchiveEntry]
    let databases: [ProfileArchiveDatabase]
}

struct ProfileArchiveDatabaseInput {
    enum Role: String, Codable, Equatable {
        case keychain
        case target
        case system
    }

    let identifier: String
    let url: URL
    let role: Role
    let archivedRelativePath: String?
    let required: Bool

    init(
        identifier: String,
        url: URL,
        role: Role,
        archivedRelativePath: String? = nil,
        required: Bool = true
    ) {
        self.identifier = identifier
        self.url = url
        self.role = role
        self.archivedRelativePath = archivedRelativePath
        self.required = required
    }
}

enum ProfileArchiveIssueSeverity: String, Codable, Equatable {
    case warning
    case error
}

struct ProfileArchiveValidationIssue: Codable, Equatable {
    let severity: ProfileArchiveIssueSeverity
    let code: String
    let path: String?
    let message: String
}

struct ProfileArchiveValidationReport {
    let manifest: ProfileArchiveManifest?
    let issues: [ProfileArchiveValidationIssue]

    var isValid: Bool {
        manifest != nil && !issues.contains(where: { $0.severity == .error })
    }
}

struct ProfileArchiveValidationPolicy {
    var expectedTarget: String?
    var requireSameMachine = true
    var requireSameSystemVersion = true
    var requireSameOSBuild = true
    var requireSameGeckoBundle = true
    var requireSameGeckoVersion = true
    var requireSameGeckoBuild = true

    static func strict(expectedTarget: String? = nil) -> ProfileArchiveValidationPolicy {
        ProfileArchiveValidationPolicy(expectedTarget: expectedTarget)
    }
}

enum ProfileArchiveManifestError: LocalizedError {
    case invalidRoot(String)
    case invalidRelativePath(String)
    case unsupportedEntry(String)
    case filesystem(String)
    case database(String)
    case databaseIntegrity(String)
    case databaseSchemaMismatch(String)
    case encoding(String)

    var errorDescription: String? {
        switch self {
        case .invalidRoot(let message),
             .invalidRelativePath(let message),
             .unsupportedEntry(let message),
             .filesystem(let message),
             .database(let message),
             .databaseIntegrity(let message),
             .databaseSchemaMismatch(let message),
             .encoding(let message):
            return message
        }
    }
}

enum ProfileArchiveManifestStore {
    static let fileName = "manifest.json"

    // Creation needs to prove that the archive did not change while its files
    // were being hashed. Re-reading every byte a second time is unnecessary:
    // an exact second metadata inventory catches additions, removals, renames,
    // replacements, size changes and ordinary in-place writes via inode/ctime/
    // mtime while retaining the SHA-256 captured by the first pass.
    private struct StabilityToken: Equatable {
        let device: UInt64
        let inode: UInt64
        let mode: UInt32
        let size: Int64
        let uid: UInt32
        let gid: UInt32
        let flags: UInt32
        let modifiedSeconds: Int64
        let modifiedNanoseconds: Int64
        let changedSeconds: Int64
        let changedNanoseconds: Int64
        let symbolicLinkTarget: String?
    }

    private struct InventorySnapshot {
        let entries: [ProfileArchiveEntry]
        let stability: [String: StabilityToken]
    }

    static func create(
        at archiveRoot: URL,
        target: String,
        databaseInputs: [ProfileArchiveDatabaseInput] = [],
        createdAt: Date = Date()
    ) throws -> ProfileArchiveManifest {
        let root = archiveRoot.standardizedFileURL
        try requireDirectory(root)
        guard !target.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw ProfileArchiveManifestError.encoding("profile target is empty")
        }

        let inputs = try validatedDatabaseInputs(databaseInputs, root: root)
        var databases: [ProfileArchiveDatabase] = []
        for input in inputs {
            guard FileManager.default.fileExists(atPath: input.url.path) else {
                if input.required {
                    throw ProfileArchiveManifestError.database(
                        "required database '\(input.identifier)' is missing at \(input.url.path)"
                    )
                }
                continue
            }

            let source = try fingerprintDatabase(input)
            guard quickCheckPassed(source.quickCheck) else {
                throw ProfileArchiveManifestError.databaseIntegrity(
                    "database '\(input.identifier)' failed PRAGMA quick_check: \(source.quickCheck.joined(separator: ", "))"
                )
            }

            if let relative = input.archivedRelativePath {
                let archivedURL = try safeRegularFileURL(for: relative, under: root)
                guard FileManager.default.fileExists(atPath: archivedURL.path) else {
                    throw ProfileArchiveManifestError.database(
                        "archived database '\(input.identifier)' is missing at \(relative)"
                    )
                }
                let archivedInput = ProfileArchiveDatabaseInput(
                    identifier: input.identifier,
                    url: archivedURL,
                    role: input.role,
                    archivedRelativePath: relative,
                    required: input.required
                )
                let archived = try fingerprintDatabase(archivedInput)
                guard quickCheckPassed(archived.quickCheck) else {
                    throw ProfileArchiveManifestError.databaseIntegrity(
                        "archived database '\(input.identifier)' failed PRAGMA quick_check"
                    )
                }
                guard archived.schemaSHA256 == source.schemaSHA256 else {
                    throw ProfileArchiveManifestError.databaseSchemaMismatch(
                        "archived database '\(input.identifier)' does not match its source schema"
                    )
                }
                databases.append(archived)
            } else {
                databases.append(source)
            }
        }

        let snapshot = try inventorySnapshot(root: root)
        let entries = snapshot.entries
        let manifest = ProfileArchiveManifest(
            schemaVersion: ProfileArchiveManifest.supportedSchemaVersion,
            target: target.trimmingCharacters(in: .whitespacesAndNewlines),
            createdAt: createdAt,
            host: currentHostMetadata(),
            gecko: currentApplicationMetadata(),
            entries: entries,
            databases: databases.sorted { $0.identifier < $1.identifier }
        )
        var manifestIssues: [ProfileArchiveValidationIssue] = []
        validateRequiredArtifacts(manifest, issues: &manifestIssues)
        validateManifestOrderingAndUniqueness(manifest, issues: &manifestIssues)
        if let first = manifestIssues.first(where: { $0.severity == .error }) {
            throw ProfileArchiveManifestError.encoding(
                "archive cannot be manifested: \(first.message)"
            )
        }
        let confirmationStability = try stabilityInventory(root: root)
        guard confirmationStability == snapshot.stability else {
            throw ProfileArchiveManifestError.filesystem(
                "archive changed while its manifest was being constructed"
            )
        }
        try write(manifest, to: root.appendingPathComponent(fileName, isDirectory: false))
        return manifest
    }

    static func load(at archiveRoot: URL) throws -> ProfileArchiveManifest {
        let url = archiveRoot.standardizedFileURL.appendingPathComponent(fileName, isDirectory: false)
        do {
            let data = try Data(contentsOf: url, options: [.mappedIfSafe])
            return try decoder().decode(ProfileArchiveManifest.self, from: data)
        } catch {
            throw ProfileArchiveManifestError.encoding(
                "manifest read failed at \(url.path): \(error.localizedDescription)"
            )
        }
    }

    static func validate(
        at archiveRoot: URL,
        policy: ProfileArchiveValidationPolicy = .strict(),
        currentDatabaseInputs: [ProfileArchiveDatabaseInput] = [],
        verifyInventory: Bool = true
    ) -> ProfileArchiveValidationReport {
        let root = archiveRoot.standardizedFileURL
        var issues: [ProfileArchiveValidationIssue] = []
        let manifest: ProfileArchiveManifest
        do {
            try requireDirectory(root)
            manifest = try load(at: root)
        } catch {
            issues.append(issue("manifest.unreadable", error.localizedDescription))
            return ProfileArchiveValidationReport(manifest: nil, issues: issues)
        }

        if manifest.schemaVersion != ProfileArchiveManifest.supportedSchemaVersion {
            issues.append(issue(
                "manifest.unsupportedVersion",
                "archive schema version \(manifest.schemaVersion) is unsupported; expected \(ProfileArchiveManifest.supportedSchemaVersion)"
            ))
        }
        if manifest.target.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            issues.append(issue("manifest.target", "archive target is empty"))
        }
        if let expected = policy.expectedTarget, expected != manifest.target {
            issues.append(issue(
                "compatibility.target",
                "archive target '\(manifest.target)' does not match requested target '\(expected)'"
            ))
        }

        validateMetadata(manifest, policy: policy, issues: &issues)
        validateRequiredArtifacts(manifest, issues: &issues)
        validateManifestOrderingAndUniqueness(manifest, issues: &issues)

        let currentInputs: [String: ProfileArchiveDatabaseInput]
        do {
            currentInputs = Dictionary(
                uniqueKeysWithValues: try validatedDatabaseInputs(currentDatabaseInputs, root: root)
                    .map { ($0.identifier, $0) }
            )
        } catch {
            issues.append(issue("database.inputs", error.localizedDescription))
            currentInputs = [:]
        }
        validateDatabases(manifest, root: root, currentInputs: currentInputs, issues: &issues)

        if verifyInventory {
            do {
                let actual = try inventory(root: root)
                compareInventory(
                    expected: manifest.entries,
                    actual: actual,
                    compareMetadata: false,
                    issues: &issues
                )
            } catch {
                issues.append(issue("inventory.unreadable", error.localizedDescription))
            }
        }

        return ProfileArchiveValidationReport(manifest: manifest, issues: issues)
    }

    static func validateRestoredSubtree(
        at archiveRoot: URL,
        relativePath: String,
        against destinationRoot: URL,
        ignoredRelativePaths: Set<String> = [],
        ignoredRelativePathPredicate: ((String) -> Bool)? = nil,
        compareMetadata: Bool = true
    ) -> [ProfileArchiveValidationIssue] {
        let root = archiveRoot.standardizedFileURL
        let manifest: ProfileArchiveManifest
        do {
            try validateRelativePath(relativePath)
            manifest = try load(at: root)
        } catch {
            return [issue("subtree.manifest", error.localizedDescription, path: relativePath)]
        }
        return validateRestoredSubtree(
            manifest: manifest,
            relativePath: relativePath,
            against: destinationRoot,
            ignoredRelativePaths: ignoredRelativePaths,
            ignoredRelativePathPredicate: ignoredRelativePathPredicate,
            compareMetadata: compareMetadata
        )
    }

    // Callers that verify several restored roots can load the manifest once
    // and reuse it. This avoids repeatedly decoding a potentially large JSON
    // manifest without changing any file or hash checks.
    static func validateRestoredSubtree(
        manifest: ProfileArchiveManifest,
        relativePath: String,
        against destinationRoot: URL,
        ignoredRelativePaths: Set<String> = [],
        ignoredRelativePathPredicate: ((String) -> Bool)? = nil,
        compareMetadata: Bool = true
    ) -> [ProfileArchiveValidationIssue] {
        do {
            try validateRelativePath(relativePath)
        } catch {
            return [issue("subtree.manifest", error.localizedDescription, path: relativePath)]
        }
        guard manifest.schemaVersion == ProfileArchiveManifest.supportedSchemaVersion else {
            return [issue(
                "subtree.manifestVersion",
                "archive schema version \(manifest.schemaVersion) is unsupported",
                path: relativePath
            )]
        }

        let prefix = relativePath + "/"
        let normalizedIgnoredPaths = ignoredRelativePaths.filter {
            $0 == relativePath || $0.hasPrefix(prefix)
        }
        func isIgnored(_ path: String) -> Bool {
            if normalizedIgnoredPaths.contains(where: {
                path == $0 || path.hasPrefix($0 + "/")
            }) { return true }
            return ignoredRelativePathPredicate?(path) ?? false
        }
        let expected = manifest.entries.filter {
            ($0.relativePath == relativePath || $0.relativePath.hasPrefix(prefix))
                && !isIgnored($0.relativePath)
        }
        guard expected.contains(where: { $0.relativePath == relativePath }) else {
            return [issue(
                "subtree.notManifested",
                "requested subtree is not present in the archive manifest",
                path: relativePath
            )]
        }
        let expectedPaths = expected.map(\ProfileArchiveEntry.relativePath)
        if Set(expectedPaths).count != expectedPaths.count {
            return [issue(
                "subtree.duplicateEntry",
                "manifest contains duplicate paths in the requested subtree",
                path: relativePath
            )]
        }

        do {
            let actual = try mappedSubtreeInventory(
                destinationRoot.standardizedFileURL,
                mappedRelativePath: relativePath,
                isIgnored: isIgnored
            )
            var issues: [ProfileArchiveValidationIssue] = []
            compareInventory(
                expected: expected,
                actual: actual,
                compareMetadata: compareMetadata,
                issues: &issues
            )
            return issues
        } catch {
            return [issue(
                "subtree.unreadable",
                "restored subtree could not be inventoried: \(error.localizedDescription)",
                path: relativePath
            )]
        }
    }

    static func requiredBytesForRollback(
        at archiveRoot: URL,
        safetyMultiplier: Double = 2.2
    ) throws -> Int64 {
        guard safetyMultiplier.isFinite, safetyMultiplier > 0 else {
            throw ProfileArchiveManifestError.encoding("rollback safety multiplier must be finite and positive")
        }
        let manifest = try load(at: archiveRoot.standardizedFileURL)
        guard manifest.schemaVersion == ProfileArchiveManifest.supportedSchemaVersion else {
            throw ProfileArchiveManifestError.encoding(
                "cannot size unsupported archive schema version \(manifest.schemaVersion)"
            )
        }
        var payloadBytes: Int64 = 0
        for entry in manifest.entries {
            let payload = entry.kind == .directory ? Int64(0) : max(entry.size, 0)
            let (entryBytes, entryOverflow) = payload.addingReportingOverflow(4_096)
            guard !entryOverflow else {
                throw ProfileArchiveManifestError.filesystem("archive entry size exceeds Int64 capacity")
            }
            let (sum, overflow) = payloadBytes.addingReportingOverflow(entryBytes)
            guard !overflow else {
                throw ProfileArchiveManifestError.filesystem("archive size exceeds Int64 capacity")
            }
            payloadBytes = sum
        }
        let scaled = Double(payloadBytes) * max(safetyMultiplier, 1.0)
        guard scaled.isFinite, scaled < Double(Int64.max) else {
            throw ProfileArchiveManifestError.filesystem("rollback capacity estimate exceeds Int64 capacity")
        }
        return Int64(scaled.rounded(.up))
    }

    static func currentHostMetadata() -> ProfileArchiveHostMetadata {
        ProfileArchiveHostMetadata(
            machine: machineIdentifier(),
            deviceModel: UIDevice.current.model,
            systemName: UIDevice.current.systemName,
            systemVersion: UIDevice.current.systemVersion,
            osBuild: sysctlString("kern.osversion") ?? "unknown"
        )
    }

    static func currentApplicationMetadata(bundle: Bundle = .main) -> ProfileArchiveApplicationMetadata {
        ProfileArchiveApplicationMetadata(
            bundleIdentifier: bundle.bundleIdentifier ?? "unknown",
            version: bundle.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "unknown",
            build: bundle.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "unknown"
        )
    }

    private static func validateMetadata(
        _ manifest: ProfileArchiveManifest,
        policy: ProfileArchiveValidationPolicy,
        issues: inout [ProfileArchiveValidationIssue]
    ) {
        let host = currentHostMetadata()
        let app = currentApplicationMetadata()
        if policy.requireSameMachine && manifest.host.machine != host.machine {
            issues.append(issue(
                "compatibility.machine",
                "archive machine '\(manifest.host.machine)' does not match this machine '\(host.machine)'"
            ))
        }
        if policy.requireSameSystemVersion && manifest.host.systemVersion != host.systemVersion {
            issues.append(issue(
                "compatibility.systemVersion",
                "archive iOS \(manifest.host.systemVersion) does not match iOS \(host.systemVersion)"
            ))
        }
        if policy.requireSameOSBuild && manifest.host.osBuild != host.osBuild {
            issues.append(issue(
                "compatibility.osBuild",
                "archive OS build '\(manifest.host.osBuild)' does not match '\(host.osBuild)'"
            ))
        }
        if policy.requireSameGeckoBundle && manifest.gecko.bundleIdentifier != app.bundleIdentifier {
            issues.append(issue(
                "compatibility.geckoBundle",
                "archive was created by '\(manifest.gecko.bundleIdentifier)', not '\(app.bundleIdentifier)'"
            ))
        }
        if policy.requireSameGeckoVersion && manifest.gecko.version != app.version {
            issues.append(issue(
                "compatibility.geckoVersion",
                "archive Gecko version '\(manifest.gecko.version)' does not match '\(app.version)'"
            ))
        }
        if policy.requireSameGeckoBuild && manifest.gecko.build != app.build {
            issues.append(issue(
                "compatibility.geckoBuild",
                "archive Gecko build '\(manifest.gecko.build)' does not match '\(app.build)'"
            ))
        }
    }

    private static func validateRequiredArtifacts(
        _ manifest: ProfileArchiveManifest,
        issues: inout [ProfileArchiveValidationIssue]
    ) {
        let byPath = Dictionary(grouping: manifest.entries, by: \ProfileArchiveEntry.relativePath)
        // tcc.json is intentionally not required: TCC handling is disabled
        // (ProfileEngine.tccHandlingDisabled) and new archives omit the file.
        // Legacy archives that still carry it validate unchanged.
        for path in [
            "scope.json",
            "identity.json",
            "keychain.json",
            "keychain_aux.json",
            "cookies.json",
        ] {
            guard let values = byPath[path], values.count == 1, values[0].kind == .regularFile else {
                issues.append(issue(
                    "artifact.missing",
                    "required regular file '\(path)' is missing from the archive manifest",
                    path: path
                ))
                continue
            }
        }

        let hasAppContainer = manifest.entries.contains {
            $0.kind == .directory &&
                $0.relativePath.hasPrefix("containers/app/") &&
                !$0.relativePath.dropFirst("containers/app/".count).contains("/")
        }
        if !hasAppContainer {
            issues.append(issue(
                "artifact.appContainer",
                "archive does not contain an application container directory",
                path: "containers/app"
            ))
        }
    }

    private static func validateManifestOrderingAndUniqueness(
        _ manifest: ProfileArchiveManifest,
        issues: inout [ProfileArchiveValidationIssue]
    ) {
        let paths = manifest.entries.map(\ProfileArchiveEntry.relativePath)
        if paths != paths.sorted() {
            issues.append(issue("manifest.entryOrder", "manifest entries are not in deterministic path order"))
        }
        if Set(paths).count != paths.count {
            issues.append(issue("manifest.duplicateEntry", "manifest contains duplicate archive paths"))
        }
        let databaseIDs = manifest.databases.map(\ProfileArchiveDatabase.identifier)
        if databaseIDs != databaseIDs.sorted() {
            issues.append(issue("manifest.databaseOrder", "database records are not in deterministic identifier order"))
        }
        if Set(databaseIDs).count != databaseIDs.count {
            issues.append(issue("manifest.duplicateDatabase", "manifest contains duplicate database identifiers"))
        }
        for entry in manifest.entries {
            do {
                try validateRelativePath(entry.relativePath)
            } catch {
                issues.append(issue("manifest.unsafePath", error.localizedDescription, path: entry.relativePath))
            }
            switch entry.kind {
            case .regularFile:
                if entry.sha256 == nil || entry.symbolicLinkTarget != nil {
                    issues.append(issue("manifest.fileMetadata", "regular file metadata is incomplete", path: entry.relativePath))
                }
            case .directory:
                if entry.sha256 != nil || entry.symbolicLinkTarget != nil || entry.size != 0 {
                    issues.append(issue("manifest.directoryMetadata", "directory metadata is invalid", path: entry.relativePath))
                }
            case .symbolicLink:
                if entry.sha256 != nil || entry.symbolicLinkTarget == nil {
                    issues.append(issue("manifest.symlinkMetadata", "symbolic-link metadata is incomplete", path: entry.relativePath))
                }
            }
        }
    }

    private static func validateDatabases(
        _ manifest: ProfileArchiveManifest,
        root: URL,
        currentInputs: [String: ProfileArchiveDatabaseInput],
        issues: inout [ProfileArchiveValidationIssue]
    ) {
        for expected in manifest.databases {
            if !quickCheckPassed(expected.quickCheck) {
                issues.append(issue(
                    "manifest.databaseQuickCheck",
                    "captured database '\(expected.identifier)' was not healthy at manifest creation"
                ))
            }
            do {
                if try schemaSHA256(for: expected) != expected.schemaSHA256 {
                    issues.append(issue(
                        "manifest.databaseSchemaDigest",
                        "recorded schema details for '\(expected.identifier)' do not match their fingerprint"
                    ))
                }
            } catch {
                issues.append(issue(
                    "manifest.databaseSchemaEncoding",
                    "recorded schema for '\(expected.identifier)' is not canonical: \(error.localizedDescription)"
                ))
            }
            let candidate: ProfileArchiveDatabaseInput?
            if let relative = expected.archivedRelativePath {
                do {
                    let url = try safeRegularFileURL(for: relative, under: root)
                    candidate = ProfileArchiveDatabaseInput(
                        identifier: expected.identifier,
                        url: url,
                        role: expected.role,
                        archivedRelativePath: relative,
                        required: expected.required
                    )
                } catch {
                    issues.append(issue("database.unsafePath", error.localizedDescription, path: relative))
                    continue
                }
            } else {
                candidate = currentInputs[expected.identifier]
            }

            guard let input = candidate else {
                if expected.required {
                    issues.append(issue(
                        "database.validationInputMissing",
                        "no current database was supplied to validate required schema '\(expected.identifier)'"
                    ))
                } else {
                    issues.append(issue(
                        "database.validationInputMissing",
                        "optional schema '\(expected.identifier)' was not revalidated",
                        severity: .warning
                    ))
                }
                continue
            }
            guard FileManager.default.fileExists(atPath: input.url.path) else {
                issues.append(issue(
                    "database.missing",
                    "database '\(expected.identifier)' is missing",
                    path: expected.archivedRelativePath ?? input.url.path,
                    severity: expected.required ? .error : .warning
                ))
                continue
            }

            do {
                let actual = try fingerprintDatabase(input)
                if !quickCheckPassed(actual.quickCheck) {
                    issues.append(issue(
                        "database.quickCheck",
                        "database '\(expected.identifier)' failed PRAGMA quick_check: \(actual.quickCheck.joined(separator: ", "))",
                        path: expected.archivedRelativePath ?? input.url.path
                    ))
                }
                if actual.schemaSHA256 != expected.schemaSHA256 {
                    issues.append(issue(
                        "database.schema",
                        "database '\(expected.identifier)' schema differs from the captured schema",
                        path: expected.archivedRelativePath ?? input.url.path
                    ))
                }
            } catch {
                issues.append(issue(
                    "database.unreadable",
                    "database '\(expected.identifier)' could not be validated: \(error.localizedDescription)",
                    path: expected.archivedRelativePath ?? input.url.path
                ))
            }
        }
    }

    private static func compareInventory(
        expected: [ProfileArchiveEntry],
        actual: [ProfileArchiveEntry],
        compareMetadata: Bool = true,
        issues: inout [ProfileArchiveValidationIssue]
    ) {
        var expectedByPath: [String: ProfileArchiveEntry] = [:]
        for entry in expected where expectedByPath[entry.relativePath] == nil {
            expectedByPath[entry.relativePath] = entry
        }
        var actualByPath: [String: ProfileArchiveEntry] = [:]
        for entry in actual where actualByPath[entry.relativePath] == nil {
            actualByPath[entry.relativePath] = entry
        }
        for path in expectedByPath.keys.sorted() where actualByPath[path] == nil {
            issues.append(issue("inventory.missing", "archive entry is missing", path: path))
        }
        for path in actualByPath.keys.sorted() where expectedByPath[path] == nil {
            issues.append(issue("inventory.extra", "unexpected archive entry is present", path: path))
        }
        for path in expectedByPath.keys.sorted() {
            guard let lhs = expectedByPath[path], let rhs = actualByPath[path] else { continue }
            if lhs.kind != rhs.kind {
                issues.append(issue("inventory.type", "entry type changed from \(lhs.kind.rawValue) to \(rhs.kind.rawValue)", path: path))
            }
            if lhs.size != rhs.size {
                issues.append(issue("inventory.size", "entry size changed from \(lhs.size) to \(rhs.size)", path: path))
            }
            if lhs.sha256 != rhs.sha256 {
                issues.append(issue("inventory.sha256", "entry content hash does not match", path: path))
            }
            if lhs.symbolicLinkTarget != rhs.symbolicLinkTarget {
                issues.append(issue("inventory.symlinkTarget", "symbolic-link target does not match", path: path))
            }
            if compareMetadata {
                if lhs.posixMode != rhs.posixMode {
                    issues.append(issue("inventory.mode", "POSIX mode changed", path: path))
                }
                if lhs.ownerUID != rhs.ownerUID || lhs.ownerGID != rhs.ownerGID {
                    issues.append(issue("inventory.owner", "entry ownership changed", path: path))
                }
                if lhs.bsdFlags != rhs.bsdFlags {
                    issues.append(issue("inventory.bsdFlags", "BSD flags changed", path: path))
                }
            }
        }
    }

    private static func mappedSubtreeInventory(
        _ url: URL,
        mappedRelativePath: String,
        isIgnored: (String) -> Bool
    ) throws -> [ProfileArchiveEntry] {
        try validateRelativePath(mappedRelativePath)
        var entries: [ProfileArchiveEntry] = []
        var pendingHashes: [(index: Int, url: URL)] = []
        try appendMappedEntry(
            at: url,
            mappedRelativePath: mappedRelativePath,
            isIgnored: isIgnored,
            entries: &entries,
            pendingHashes: &pendingHashes
        )
        entries = try hashPendingEntries(entries, pendingHashes: pendingHashes)
        return entries.sorted { $0.relativePath < $1.relativePath }
    }

    private static func appendMappedEntry(
        at url: URL,
        mappedRelativePath: String,
        isIgnored: (String) -> Bool,
        entries: inout [ProfileArchiveEntry],
        pendingHashes: inout [(index: Int, url: URL)]
    ) throws {
        if isIgnored(mappedRelativePath) { return }
        var status = stat()
        guard lstat(url.path, &status) == 0 else {
            throw ProfileArchiveManifestError.filesystem(
                "lstat failed for \(url.path): \(posixErrorDescription())"
            )
        }
        let type = status.st_mode & S_IFMT
        let mode = UInt32(status.st_mode & 0o7777)
        let uid = UInt32(status.st_uid)
        let gid = UInt32(status.st_gid)
        let flags = UInt32(status.st_flags)

        if type == S_IFDIR {
            entries.append(ProfileArchiveEntry(
                relativePath: mappedRelativePath,
                kind: .directory,
                size: 0,
                sha256: nil,
                symbolicLinkTarget: nil,
                posixMode: mode,
                ownerUID: uid,
                ownerGID: gid,
                bsdFlags: flags
            ))
            let names: [String]
            do {
                names = try FileManager.default.contentsOfDirectory(atPath: url.path).sorted()
            } catch {
                throw ProfileArchiveManifestError.filesystem(
                    "could not enumerate \(url.path): \(error.localizedDescription)"
                )
            }
            for name in names {
                let childMappedPath = "\(mappedRelativePath)/\(name)"
                try validateRelativePath(childMappedPath)
                try appendMappedEntry(
                    at: url.appendingPathComponent(name, isDirectory: false),
                    mappedRelativePath: childMappedPath,
                    isIgnored: isIgnored,
                    entries: &entries,
                    pendingHashes: &pendingHashes
                )
            }
        } else if type == S_IFREG {
            entries.append(ProfileArchiveEntry(
                relativePath: mappedRelativePath,
                kind: .regularFile,
                size: Int64(status.st_size),
                sha256: nil,
                symbolicLinkTarget: nil,
                posixMode: mode,
                ownerUID: uid,
                ownerGID: gid,
                bsdFlags: flags
            ))
            pendingHashes.append((entries.count - 1, url))
        } else if type == S_IFLNK {
            let target: String
            do {
                target = try FileManager.default.destinationOfSymbolicLink(atPath: url.path)
            } catch {
                throw ProfileArchiveManifestError.filesystem(
                    "readlink failed for \(url.path): \(error.localizedDescription)"
                )
            }
            entries.append(ProfileArchiveEntry(
                relativePath: mappedRelativePath,
                kind: .symbolicLink,
                size: Int64(status.st_size),
                sha256: nil,
                symbolicLinkTarget: target,
                posixMode: mode,
                ownerUID: uid,
                ownerGID: gid,
                bsdFlags: flags
            ))
        } else {
            throw ProfileArchiveManifestError.unsupportedEntry(
                "unsupported filesystem entry at \(url.path) (mode 0\(String(status.st_mode, radix: 8)))"
            )
        }
    }

    private static func stabilityToken(
        status: stat,
        symbolicLinkTarget: String?
    ) -> StabilityToken {
        StabilityToken(
            device: UInt64(status.st_dev),
            inode: UInt64(status.st_ino),
            mode: UInt32(status.st_mode),
            size: Int64(status.st_size),
            uid: UInt32(status.st_uid),
            gid: UInt32(status.st_gid),
            flags: UInt32(status.st_flags),
            modifiedSeconds: Int64(status.st_mtimespec.tv_sec),
            modifiedNanoseconds: Int64(status.st_mtimespec.tv_nsec),
            changedSeconds: Int64(status.st_ctimespec.tv_sec),
            changedNanoseconds: Int64(status.st_ctimespec.tv_nsec),
            symbolicLinkTarget: symbolicLinkTarget
        )
    }

    private static func hashPendingEntries(
        _ entries: [ProfileArchiveEntry],
        pendingHashes: [(index: Int, url: URL)]
    ) throws -> [ProfileArchiveEntry] {
        guard !pendingHashes.isEmpty else { return entries }
        var result = entries
        let slots = DispatchSemaphore(value: 16)
        let group = DispatchGroup()
        let lock = NSLock()
        var firstError: (url: URL, description: String)?
        for pending in pendingHashes {
            group.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                slots.wait()
                do {
                    let digest = try sha256(of: pending.url)
                    lock.lock()
                    result[pending.index].sha256 = digest
                    lock.unlock()
                } catch let manifestError as ProfileArchiveManifestError {
                    lock.lock()
                    if firstError == nil { firstError = (pending.url, "\(manifestError)") }
                    lock.unlock()
                } catch {
                    lock.lock()
                    if firstError == nil { firstError = (pending.url, error.localizedDescription) }
                    lock.unlock()
                }
                slots.signal()
                group.leave()
            }
        }
        group.wait()
        if let failure = firstError {
            throw ProfileArchiveManifestError.filesystem(
                "parallel hash pass failed at \(failure.url.path): \(failure.description)"
            )
        }
        return result
    }

    private static func inventory(root: URL) throws -> [ProfileArchiveEntry] {
        try inventorySnapshot(root: root).entries
    }

    private static func inventorySnapshot(root: URL) throws -> InventorySnapshot {
        try requireDirectory(root)
        var entries: [ProfileArchiveEntry] = []
        var stability: [String: StabilityToken] = [:]
        var rootStatus = stat()
        guard lstat(root.path, &rootStatus) == 0 else {
            throw ProfileArchiveManifestError.filesystem(
                "lstat failed for archive root: \(posixErrorDescription())"
            )
        }
        stability[""] = stabilityToken(status: rootStatus, symbolicLinkTarget: nil)
        // Parallel hashing: the walk itself stays serial (enumeration is
        // cheap and preserves deterministic discovery), but regular files are
        // hashed on a bounded concurrent pool instead of inline. The copies in
        // the archive are often APFS clones (never actually read), so this
        // hash pass was the dominant real-I/O cost of every save and every
        // activation preflight. Identical output — same entries, same hashes,
        // same sorted order; only the wall time changes.
        var pendingHashes: [(index: Int, url: URL)] = []
        try inventoryDirectory(
            root: root,
            directory: root,
            relativePrefix: "",
            entries: &entries,
            pendingHashes: &pendingHashes,
            stability: &stability
        )
        entries = try hashPendingEntries(entries, pendingHashes: pendingHashes)
        return InventorySnapshot(
            entries: entries.sorted { $0.relativePath < $1.relativePath },
            stability: stability
        )
    }

    private static func inventoryDirectory(
        root: URL,
        directory: URL,
        relativePrefix: String,
        entries: inout [ProfileArchiveEntry],
        pendingHashes: inout [(index: Int, url: URL)],
        stability: inout [String: StabilityToken]
    ) throws {
        let names: [String]
        do {
            names = try FileManager.default.contentsOfDirectory(atPath: directory.path).sorted()
        } catch {
            throw ProfileArchiveManifestError.filesystem(
                "could not enumerate \(directory.path): \(error.localizedDescription)"
            )
        }

        for name in names {
            let relative = relativePrefix.isEmpty ? name : "\(relativePrefix)/\(name)"
            if relative == fileName { continue }
            try validateRelativePath(relative)
            let url = try safeURL(for: relative, under: root)
            var status = stat()
            guard lstat(url.path, &status) == 0 else {
                throw ProfileArchiveManifestError.filesystem(
                    "lstat failed for \(relative): \(posixErrorDescription())"
                )
            }

            let type = status.st_mode & S_IFMT
            let mode = UInt32(status.st_mode & 0o7777)
            let uid = UInt32(status.st_uid)
            let gid = UInt32(status.st_gid)
            let flags = UInt32(status.st_flags)
            if type == S_IFDIR {
                stability[relative] = stabilityToken(status: status, symbolicLinkTarget: nil)
                entries.append(ProfileArchiveEntry(
                    relativePath: relative,
                    kind: .directory,
                    size: 0,
                    sha256: nil,
                    symbolicLinkTarget: nil,
                    posixMode: mode,
                    ownerUID: uid,
                    ownerGID: gid,
                    bsdFlags: flags
                ))
                try inventoryDirectory(
                    root: root,
                    directory: url,
                    relativePrefix: relative,
                    entries: &entries,
                    pendingHashes: &pendingHashes,
                    stability: &stability
                )
            } else if type == S_IFREG {
                stability[relative] = stabilityToken(status: status, symbolicLinkTarget: nil)
                entries.append(ProfileArchiveEntry(
                    relativePath: relative,
                    kind: .regularFile,
                    size: Int64(status.st_size),
                    sha256: nil,
                    symbolicLinkTarget: nil,
                    posixMode: mode,
                    ownerUID: uid,
                    ownerGID: gid,
                    bsdFlags: flags
                ))
                pendingHashes.append((entries.count - 1, url))
            } else if type == S_IFLNK {
                let target: String
                do {
                    target = try FileManager.default.destinationOfSymbolicLink(atPath: url.path)
                } catch {
                    throw ProfileArchiveManifestError.filesystem(
                        "readlink failed for \(relative): \(error.localizedDescription)"
                    )
                }
                stability[relative] = stabilityToken(
                    status: status,
                    symbolicLinkTarget: target
                )
                entries.append(ProfileArchiveEntry(
                    relativePath: relative,
                    kind: .symbolicLink,
                    size: Int64(status.st_size),
                    sha256: nil,
                    symbolicLinkTarget: target,
                    posixMode: mode,
                    ownerUID: uid,
                    ownerGID: gid,
                    bsdFlags: flags
                ))
            } else {
                throw ProfileArchiveManifestError.unsupportedEntry(
                    "unsupported filesystem entry at \(relative) (mode 0\(String(status.st_mode, radix: 8)))"
                )
            }
        }
    }

    private static func stabilityInventory(root: URL) throws -> [String: StabilityToken] {
        try requireDirectory(root)
        var result: [String: StabilityToken] = [:]

        func walk(_ directory: URL, relativePrefix: String) throws {
            var directoryStatus = stat()
            guard lstat(directory.path, &directoryStatus) == 0 else {
                throw ProfileArchiveManifestError.filesystem(
                    "lstat failed for \(relativePrefix.isEmpty ? "archive root" : relativePrefix): \(posixErrorDescription())"
                )
            }
            result[relativePrefix] = stabilityToken(
                status: directoryStatus,
                symbolicLinkTarget: nil
            )

            let names: [String]
            do {
                names = try FileManager.default.contentsOfDirectory(atPath: directory.path).sorted()
            } catch {
                throw ProfileArchiveManifestError.filesystem(
                    "could not enumerate \(directory.path): \(error.localizedDescription)"
                )
            }
            for name in names {
                let relative = relativePrefix.isEmpty ? name : "\(relativePrefix)/\(name)"
                if relative == fileName { continue }
                try validateRelativePath(relative)
                let url = try safeURL(for: relative, under: root)
                var status = stat()
                guard lstat(url.path, &status) == 0 else {
                    throw ProfileArchiveManifestError.filesystem(
                        "lstat failed for \(relative): \(posixErrorDescription())"
                    )
                }
                let type = status.st_mode & S_IFMT
                if type == S_IFDIR {
                    try walk(url, relativePrefix: relative)
                } else if type == S_IFREG {
                    result[relative] = stabilityToken(status: status, symbolicLinkTarget: nil)
                } else if type == S_IFLNK {
                    let target: String
                    do {
                        target = try FileManager.default.destinationOfSymbolicLink(atPath: url.path)
                    } catch {
                        throw ProfileArchiveManifestError.filesystem(
                            "readlink failed for \(relative): \(error.localizedDescription)"
                        )
                    }
                    result[relative] = stabilityToken(
                        status: status,
                        symbolicLinkTarget: target
                    )
                } else {
                    throw ProfileArchiveManifestError.unsupportedEntry(
                        "unsupported filesystem entry at \(relative) (mode 0\(String(status.st_mode, radix: 8)))"
                    )
                }
            }
        }

        try walk(root, relativePrefix: "")
        return result
    }

    private static func fingerprintDatabase(
        _ input: ProfileArchiveDatabaseInput
    ) throws -> ProfileArchiveDatabase {
        var db: OpaquePointer?
        let rc = sqlite3_open_v2(
            input.url.path,
            &db,
            SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX,
            nil
        )
        guard rc == SQLITE_OK, let db else {
            let detail = db.map { String(cString: sqlite3_errmsg($0)) } ?? "no database handle"
            if db != nil { sqlite3_close_v2(db) }
            throw ProfileArchiveManifestError.database(
                "could not open database '\(input.identifier)': \(detail) (rc=\(rc))"
            )
        }
        sqlite3_busy_timeout(db, 8_000)
        defer { sqlite3_close_v2(db) }

        let quickCheck = try stringColumn(db, sql: "PRAGMA quick_check")
        let userVersion = try integerPragma(db, name: "user_version")
        let applicationID = try integerPragma(db, name: "application_id")
        let pageSize = try integerPragma(db, name: "page_size")
        let objectRows = try fourStringColumns(
            db,
            sql: "SELECT type, name, tbl_name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name"
        )
        let objects = objectRows.map {
            ProfileArchiveDatabaseObject(type: $0.0, name: $0.1, tableName: $0.2, creationSQL: $0.3)
        }
        var tables: [ProfileArchiveDatabaseTable] = []
        for object in objects where object.type == "table" {
            let name = object.name
            let escaped = name.replacingOccurrences(of: "\"", with: "\"\"")
            var statement: OpaquePointer?
            let sql = "PRAGMA table_xinfo(\"\(escaped)\")"
            guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK, let statement else {
                throw sqliteError(db, context: "prepare table_info for \(name)")
            }
            var columns: [ProfileArchiveDatabaseColumn] = []
            var step = sqlite3_step(statement)
            while step == SQLITE_ROW {
                columns.append(ProfileArchiveDatabaseColumn(
                    ordinal: sqlite3_column_int(statement, 0),
                    name: text(statement, column: 1) ?? "",
                    declaredType: text(statement, column: 2) ?? "",
                    notNull: sqlite3_column_int(statement, 3) != 0,
                    defaultValue: text(statement, column: 4),
                    primaryKeyOrdinal: sqlite3_column_int(statement, 5),
                    hidden: sqlite3_column_int(statement, 6)
                ))
                step = sqlite3_step(statement)
            }
            sqlite3_finalize(statement)
            guard step == SQLITE_DONE else {
                throw sqliteError(db, context: "read table_info for \(name)")
            }
            tables.append(ProfileArchiveDatabaseTable(
                name: name,
                creationSQL: object.creationSQL,
                columns: columns.sorted { $0.ordinal < $1.ordinal }
            ))
        }

        let payload = ProfileArchiveDatabaseSchemaPayload(
            userVersion: userVersion,
            applicationID: applicationID,
            pageSize: pageSize,
            objects: objects,
            tables: tables.sorted { $0.name < $1.name }
        )
        let schemaData: Data
        do {
            schemaData = try encoder(pretty: false).encode(payload)
        } catch {
            throw ProfileArchiveManifestError.encoding(
                "could not encode schema for '\(input.identifier)': \(error.localizedDescription)"
            )
        }

        return ProfileArchiveDatabase(
            identifier: input.identifier,
            role: input.role,
            required: input.required,
            archivedRelativePath: input.archivedRelativePath,
            userVersion: userVersion,
            applicationID: applicationID,
            pageSize: pageSize,
            quickCheck: quickCheck,
            schemaSHA256: sha256(of: schemaData),
            objects: objects,
            tables: payload.tables
        )
    }

    private static func schemaSHA256(for database: ProfileArchiveDatabase) throws -> String {
        let payload = ProfileArchiveDatabaseSchemaPayload(
            userVersion: database.userVersion,
            applicationID: database.applicationID,
            pageSize: database.pageSize,
            objects: database.objects,
            tables: database.tables
        )
        return sha256(of: try encoder(pretty: false).encode(payload))
    }

    private static func validatedDatabaseInputs(
        _ inputs: [ProfileArchiveDatabaseInput],
        root: URL
    ) throws -> [ProfileArchiveDatabaseInput] {
        var identifiers = Set<String>()
        var result: [ProfileArchiveDatabaseInput] = []
        for input in inputs.sorted(by: { $0.identifier < $1.identifier }) {
            let identifier = input.identifier.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !identifier.isEmpty else {
                throw ProfileArchiveManifestError.database("database identifier is empty")
            }
            guard identifiers.insert(identifier).inserted else {
                throw ProfileArchiveManifestError.database("duplicate database identifier '\(identifier)'")
            }
            var normalizedArchivePath: String?
            if let relative = input.archivedRelativePath {
                try validateRelativePath(relative)
                _ = try safeURL(for: relative, under: root)
                normalizedArchivePath = relative
            }
            result.append(ProfileArchiveDatabaseInput(
                identifier: identifier,
                url: input.url.standardizedFileURL,
                role: input.role,
                archivedRelativePath: normalizedArchivePath,
                required: input.required
            ))
        }
        return result
    }

    private static func integerPragma(_ db: OpaquePointer, name: String) throws -> Int64 {
        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, "PRAGMA \(name)", -1, &statement, nil) == SQLITE_OK,
              let statement else {
            throw sqliteError(db, context: "prepare PRAGMA \(name)")
        }
        defer { sqlite3_finalize(statement) }
        guard sqlite3_step(statement) == SQLITE_ROW else {
            throw sqliteError(db, context: "read PRAGMA \(name)")
        }
        return sqlite3_column_int64(statement, 0)
    }

    private static func stringColumn(_ db: OpaquePointer, sql: String) throws -> [String] {
        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK, let statement else {
            throw sqliteError(db, context: "prepare \(sql)")
        }
        defer { sqlite3_finalize(statement) }
        var values: [String] = []
        var step = sqlite3_step(statement)
        while step == SQLITE_ROW {
            values.append(text(statement, column: 0) ?? "")
            step = sqlite3_step(statement)
        }
        guard step == SQLITE_DONE else { throw sqliteError(db, context: "read \(sql)") }
        return values
    }

    private static func fourStringColumns(
        _ db: OpaquePointer,
        sql: String
    ) throws -> [(String, String, String, String?)] {
        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK, let statement else {
            throw sqliteError(db, context: "prepare schema query")
        }
        defer { sqlite3_finalize(statement) }
        var values: [(String, String, String, String?)] = []
        var step = sqlite3_step(statement)
        while step == SQLITE_ROW {
            values.append((
                text(statement, column: 0) ?? "",
                text(statement, column: 1) ?? "",
                text(statement, column: 2) ?? "",
                text(statement, column: 3)
            ))
            step = sqlite3_step(statement)
        }
        guard step == SQLITE_DONE else { throw sqliteError(db, context: "read schema query") }
        return values
    }

    private static func text(_ statement: OpaquePointer, column: Int32) -> String? {
        guard sqlite3_column_type(statement, column) != SQLITE_NULL,
              let pointer = sqlite3_column_text(statement, column) else { return nil }
        return String(cString: pointer)
    }

    private static func sqliteError(_ db: OpaquePointer, context: String) -> ProfileArchiveManifestError {
        ProfileArchiveManifestError.database(
            "\(context) failed: \(String(cString: sqlite3_errmsg(db))) (rc=\(sqlite3_errcode(db)))"
        )
    }

    private static func quickCheckPassed(_ values: [String]) -> Bool {
        !values.isEmpty && values.allSatisfy { $0.caseInsensitiveCompare("ok") == .orderedSame }
    }

    private static func sha256(of url: URL) throws -> String {
        let handle: FileHandle
        do {
            handle = try FileHandle(forReadingFrom: url)
        } catch {
            throw ProfileArchiveManifestError.filesystem(
                "could not open \(url.path) for hashing: \(error.localizedDescription)"
            )
        }
        defer { try? handle.close() }
        var digest = SHA256()
        do {
            while true {
                let chunk = try handle.read(upToCount: 1_048_576) ?? Data()
                if chunk.isEmpty { break }
                digest.update(data: chunk)
            }
        } catch {
            throw ProfileArchiveManifestError.filesystem(
                "could not hash \(url.path): \(error.localizedDescription)"
            )
        }
        return hex(digest.finalize())
    }

    private static func sha256(of data: Data) -> String {
        hex(SHA256.hash(data: data))
    }

    private static func hex<D: Sequence>(_ digest: D) -> String where D.Element == UInt8 {
        digest.map { String(format: "%02x", $0) }.joined()
    }

    private static func requireDirectory(_ url: URL) throws {
        var status = stat()
        guard lstat(url.path, &status) == 0 else {
            throw ProfileArchiveManifestError.invalidRoot(
                "archive root is inaccessible at \(url.path): \(posixErrorDescription())"
            )
        }
        guard (status.st_mode & S_IFMT) == S_IFDIR else {
            throw ProfileArchiveManifestError.invalidRoot("archive root is not a directory: \(url.path)")
        }
    }

    private static func validateRelativePath(_ relativePath: String) throws {
        guard !relativePath.isEmpty,
              !relativePath.hasPrefix("/"),
              !relativePath.contains("\\"),
              relativePath.unicodeScalars.allSatisfy({ $0.value != 0 }) else {
            throw ProfileArchiveManifestError.invalidRelativePath(
                "invalid archive-relative path '\(relativePath)'"
            )
        }
        let components = relativePath.split(separator: "/", omittingEmptySubsequences: false)
        guard components.allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." }) else {
            throw ProfileArchiveManifestError.invalidRelativePath(
                "unsafe archive-relative path '\(relativePath)'"
            )
        }
    }

    private static func safeURL(for relativePath: String, under root: URL) throws -> URL {
        try validateRelativePath(relativePath)
        let normalizedRoot = root.standardizedFileURL
        let candidate = normalizedRoot.appendingPathComponent(relativePath, isDirectory: false).standardizedFileURL
        let prefix = normalizedRoot.path.hasSuffix("/") ? normalizedRoot.path : normalizedRoot.path + "/"
        guard candidate.path.hasPrefix(prefix) else {
            throw ProfileArchiveManifestError.invalidRelativePath(
                "path escapes archive root: '\(relativePath)'"
            )
        }
        return candidate
    }

    private static func safeRegularFileURL(for relativePath: String, under root: URL) throws -> URL {
        let candidate = try safeURL(for: relativePath, under: root)
        let normalizedRoot = root.standardizedFileURL.resolvingSymlinksInPath().standardizedFileURL
        let resolved = candidate.resolvingSymlinksInPath().standardizedFileURL
        let prefix = normalizedRoot.path.hasSuffix("/") ? normalizedRoot.path : normalizedRoot.path + "/"
        guard resolved.path.hasPrefix(prefix) else {
            throw ProfileArchiveManifestError.invalidRelativePath(
                "database path resolves outside archive root: '\(relativePath)'"
            )
        }
        var status = stat()
        guard lstat(candidate.path, &status) == 0 else {
            throw ProfileArchiveManifestError.filesystem(
                "lstat failed for \(relativePath): \(posixErrorDescription())"
            )
        }
        guard (status.st_mode & S_IFMT) == S_IFREG else {
            throw ProfileArchiveManifestError.database(
                "archived database is not a regular file: '\(relativePath)'"
            )
        }
        return candidate
    }

    private static func write(_ manifest: ProfileArchiveManifest, to url: URL) throws {
        do {
            let data = try encoder(pretty: true).encode(manifest)
            try data.write(to: url, options: [.atomic])
        } catch {
            throw ProfileArchiveManifestError.encoding(
                "manifest write failed at \(url.path): \(error.localizedDescription)"
            )
        }
    }

    private static func encoder(pretty: Bool) -> JSONEncoder {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        var formatting: JSONEncoder.OutputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        if pretty { formatting.insert(.prettyPrinted) }
        encoder.outputFormatting = formatting
        return encoder
    }

    private static func decoder() -> JSONDecoder {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return decoder
    }

    private static func machineIdentifier() -> String {
        var value = utsname()
        guard uname(&value) == 0 else { return "unknown" }
        let capacity = MemoryLayout.size(ofValue: value.machine)
        return withUnsafePointer(to: &value.machine) {
            $0.withMemoryRebound(to: CChar.self, capacity: capacity) { String(cString: $0) }
        }
    }

    private static func sysctlString(_ name: String) -> String? {
        var size = 0
        guard name.withCString({ sysctlbyname($0, nil, &size, nil, 0) }) == 0, size > 1 else {
            return nil
        }
        var buffer = [CChar](repeating: 0, count: size)
        let rc = name.withCString { key in
            buffer.withUnsafeMutableBytes { raw in
                sysctlbyname(key, raw.baseAddress, &size, nil, 0)
            }
        }
        guard rc == 0 else { return nil }
        return buffer.withUnsafeBufferPointer { pointer in
            guard let baseAddress = pointer.baseAddress else { return nil }
            return String(cString: baseAddress)
        }
    }

    private static func posixErrorDescription() -> String {
        String(cString: strerror(errno))
    }

    private static func issue(
        _ code: String,
        _ message: String,
        path: String? = nil,
        severity: ProfileArchiveIssueSeverity = .error
    ) -> ProfileArchiveValidationIssue {
        ProfileArchiveValidationIssue(severity: severity, code: code, path: path, message: message)
    }
}
