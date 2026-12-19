//
//  ProfilesView.swift
//  gecko
//
//  v2 — full-fidelity identity profiles. Save captures everything the nuke
//  removes (keychain, containers + app groups, system stores, cookies, TCC,
//  device IDs) before removing it. Switch transactionally checks in an active
//  profile, then nukes current state and restores the chosen profile.
//

import SwiftUI
import SQLite3
import Combine

// MARK: - App Picker

struct ProfileAppPickerView: View {
    @ObservedObject private var store = ProfileStore.shared

    var body: some View {
        List {
            ForEach(ProfileTargets.all, id: \.label) { target in
                NavigationLink {
                    ProfilesView(target: target)
                } label: {
                    HStack {
                        Text(target.label)
                        Spacer()
                        let count = store.profilesFor(app: target.label).count
                        if count > 0 {
                            Text("\(count) saved")
                                .font(.caption)
                                .foregroundColor(.secondary)
                        }
                        if let active = store.activeProfile(app: target.label) {
                            Text(active.label)
                                .font(.caption).bold()
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Color.green.opacity(0.2))
                                .cornerRadius(4)
                                .foregroundColor(.green)
                        }
                    }
                }
            }
        }
        .navigationTitle("App Profiles")
    }
}

// MARK: - Data Model

struct SavedProfile: Codable, Identifiable {
    let id: String
    let appLabel: String
    var bundleID: String
    var createdAt: Date
    var label: String
    var isActive: Bool
    // v2 additions — optional so pre-v2 index.json still decodes
    var mgUUID1: String?
    var mgUUID2: String?
    var summary: String?
}

struct ProfileIndex: Codable {
    var profiles: [SavedProfile]
}

// MARK: - Profile Manager

class ProfileStore: ObservableObject {
    static let shared = ProfileStore()
    @Published var profiles: [SavedProfile] = []

    private let fm = FileManager.default
    private var baseDir: String { NSHomeDirectory() + "/Documents/gecko_profiles" }
    private var indexPath: String { baseDir + "/index.json" }

    init() { load() }

    func load() {
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: indexPath)),
              let idx = try? JSONDecoder().decode(ProfileIndex.self, from: data) else {
            profiles = []
            return
        }
        profiles = idx.profiles
    }

    func save() {
        try? fm.createDirectory(atPath: baseDir, withIntermediateDirectories: true)
        let idx = ProfileIndex(profiles: profiles)
        if let data = try? JSONEncoder().encode(idx) {
            try? data.write(to: URL(fileURLWithPath: indexPath), options: .atomic)
        }
    }

    func profileDir(_ id: String) -> String { "\(baseDir)/\(id)" }

    func profilesFor(app: String) -> [SavedProfile] {
        profiles.filter { $0.appLabel == app }
    }

    func activeProfile(app: String) -> SavedProfile? {
        profiles.first { $0.appLabel == app && $0.isActive }
    }

    func deactivateAll(app: String) {
        for i in profiles.indices where profiles[i].appLabel == app {
            profiles[i].isActive = false
        }
    }

    func setActive(id: String) {
        guard let idx = profiles.firstIndex(where: { $0.id == id }) else { return }
        deactivateAll(app: profiles[idx].appLabel)
        profiles[idx].isActive = true
        save()
    }

    func renameProfile(_ id: String, to newLabel: String) {
        guard let idx = profiles.firstIndex(where: { $0.id == id }) else { return }
        profiles[idx].label = newLabel
        save()
    }

    func recordCheckpoint(id: String, outcome: ProfileSaveOutcome) {
        guard let idx = profiles.firstIndex(where: { $0.id == id }) else { return }
        profiles[idx].bundleID = outcome.bundleID
        profiles[idx].createdAt = Date()
        profiles[idx].mgUUID1 = outcome.mgUUID1
        profiles[idx].mgUUID2 = outcome.mgUUID2
        profiles[idx].summary = "kc \(outcome.keychainCaptured) | files \(outcome.containerItems) | sys \(outcome.systemCaptured) | tcc \(outcome.tccCaptured)"
    }

    func deleteProfile(_ id: String) {
        try? fm.removeItem(atPath: profileDir(id))
        profiles.removeAll { $0.id == id }
        save()
    }
}

// MARK: - View

struct ProfilesView: View {
    let target: ProfileTargetDef
    @ObservedObject private var store = ProfileStore.shared
    @ObservedObject private var mgr = GeckoManager.shared
    @State private var busy = false
    @State private var busyLabel = ""
    @State private var statusMsg: String?
    @State private var profileToDelete: SavedProfile?
    @State private var showDeleteConfirm = false
    @State private var profileToCheckpoint: SavedProfile?
    @State private var showCheckpointConfirm = false
    @State private var profileToSwitch: SavedProfile?
    @State private var showSwitchConfirm = false
    @State private var profileToRename: SavedProfile?
    @State private var renameInput = ""
    @State private var showRenameDialog = false
    @State private var labelInput = ""
    @State private var showSaveDialog = false
    @State private var exportURL: URL?
    @State private var showRespringButton = false

    private let engine = ProfileEngine.shared
    private let failedStatusMessage = "FAILED - ERRORS IN LOG"

    @discardableResult
    private func logFailure(
        _ operation: String,
        errors: [String],
        rollbackErrors: [String] = [],
        recoveryPath: String? = nil
    ) -> String {
        let code = geckoProfileDiagnosticCode(for: errors + rollbackErrors)
        globallogger.log("[profile] \(operation): FAILED [\(code)]")
        if errors.isEmpty {
            globallogger.log("[profile] \(operation) error: no detailed error was provided")
        } else {
            for (index, error) in errors.enumerated() {
                let detail = error.replacingOccurrences(of: "\n", with: " | ")
                globallogger.log("[profile] \(operation) error \(index + 1)/\(errors.count): \(detail)")
            }
        }
        for (index, error) in rollbackErrors.enumerated() {
            let detail = error.replacingOccurrences(of: "\n", with: " | ")
            globallogger.log("[profile] \(operation) rollback error \(index + 1)/\(rollbackErrors.count): \(detail)")
        }
        if let recoveryPath {
            globallogger.log("[profile] \(operation) recovery archive: \(recoveryPath)")
        }
        return code
    }

    private var appProfiles: [SavedProfile] {
        store.profilesFor(app: target.label).sorted { $0.createdAt > $1.createdAt }
    }

    var body: some View {
        List {
            Section {
                let active = store.activeProfile(app: target.label)
                HStack {
                    Text("Active:")
                    Spacer()
                    Text(active?.label ?? "None (fresh)")
                        .foregroundColor(.secondary)
                }

                if let active {
                    Button {
                        profileToCheckpoint = active
                        showCheckpointConfirm = true
                    } label: {
                        HStack {
                            Image(systemName: "arrow.down.doc")
                            Text(busy ? busyLabel : "Save Changes & Clear Active")
                                .fixedSize()
                            if busy {
                                Spacer()
                                ProgressView().frame(width: 16, height: 16)
                            }
                        }
                    }
                    .disabled(busy || !mgr.vfsready)
                }

                Button {
                    labelInput = ""
                    showSaveDialog = true
                } label: {
                    HStack {
                        Image(systemName: "square.and.arrow.down")
                        Text(busy ? busyLabel : "Save State & Reset App")
                            .fixedSize()
                        if busy {
                            Spacer()
                            ProgressView().frame(width: 16, height: 16)
                        }
                    }
                }
                .disabled(busy || !mgr.vfsready)
            } header: {
                Text("Current")
            } footer: {
                Text("When a profile is active, Save Changes & Clear Active checkpoints refreshed credentials before you nuke the app.")
                Text("Captures keychain rows, containers + app groups, system stores, cookies, TCC grants and device IDs for \(target.label) — then removes them, leaving the device fresh.")
            }

            Section {
                if appProfiles.isEmpty {
                    Text("No saved profiles for \(target.label).")
                        .foregroundColor(.secondary)
                } else {
                    ForEach(appProfiles) { profile in
                        VStack(alignment: .leading, spacing: 4) {
                            HStack {
                                Text(profile.label).font(.headline)
                                if profile.isActive {
                                    Text("ACTIVE")
                                        .font(.caption2).bold()
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 2)
                                        .background(Color.green.opacity(0.2))
                                        .cornerRadius(4)
                                        .foregroundColor(.green)
                                }
                            }
                            Text(profile.bundleID).font(.caption).monospaced().foregroundColor(.secondary)
                            HStack(spacing: 8) {
                                Text(profile.createdAt, style: .date)
                                if let summary = profile.summary {
                                    Text("·").foregroundColor(.secondary)
                                    Text(summary).lineLimit(1)
                                }
                            }
                            .font(.caption2).foregroundColor(.secondary)

                            ScrollView(.horizontal, showsIndicators: false) {
                                HStack(spacing: 12) {
                                    Button {
                                        profileToSwitch = profile
                                        showSwitchConfirm = true
                                    } label: {
                                        Label("Switch", systemImage: "arrow.triangle.2.circlepath")
                                            .font(.caption)
                                            .fixedSize()
                                    }
                                    .buttonStyle(.bordered)
                                    .tint(.green)
                                    .disabled(busy || profile.isActive || !mgr.vfsready)

                                    Button {
                                        profileToRename = profile
                                        renameInput = profile.label
                                        showRenameDialog = true
                                    } label: {
                                        Label("Rename", systemImage: "pencil")
                                            .font(.caption)
                                            .fixedSize()
                                    }
                                    .buttonStyle(.bordered)
                                    .disabled(busy)

                                    Button {
                                        exportProfile(profile)
                                    } label: {
                                        Label("Export", systemImage: "square.and.arrow.up")
                                            .font(.caption)
                                            .fixedSize()
                                    }
                                    .buttonStyle(.bordered)
                                    .disabled(busy)

                                    Button {
                                        profileToDelete = profile
                                        showDeleteConfirm = true
                                    } label: {
                                        Label("Delete", systemImage: "trash")
                                            .font(.caption)
                                            .fixedSize()
                                    }
                                    .buttonStyle(.bordered)
                                    .tint(.red)
                                    .disabled(busy)
                                }
                            }
                            .padding(.top, 4)
                        }
                        .padding(.vertical, 4)
                    }
                }
            } header: {
                Text("Saved Profiles (\(appProfiles.count))")
            } footer: {
                Text("Before leaving an active profile, Switch transactionally checks in its newest live credentials. It then resets \(target.label) and restores the chosen profile.")
            }
        }
        .navigationTitle("\(target.label) Profiles")
        .navigationBarTitleDisplayMode(.inline)
        .alert("Status", isPresented: .constant(statusMsg != nil)) {
            Button("OK") { statusMsg = nil }
            if showRespringButton {
                Button("Respring Now") {
                    showRespringButton = false
                    statusMsg = nil
                    // applyIdentifiers already hard-restarted lsd and verified
                    // every written store after it settled. Go directly to the
                    // SpringBoard phase instead of redundantly killing lsd.
                    mgr.respring()
                }
            }
        } message: {
            Text(statusMsg ?? "")
        }
        .alert("Save Profile & Reset App", isPresented: $showSaveDialog) {
            TextField("Profile name", text: $labelInput)
            Button("Save") { saveCurrentState(label: labelInput.isEmpty ? "Profile" : labelInput) }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Everything the nuke removes is archived into this profile, then the app is reset. You do not need to run Nuke App Identity afterward.")
        }
        .alert("Rename Profile", isPresented: $showRenameDialog) {
            TextField("New name", text: $renameInput)
            Button("Rename") {
                if let p = profileToRename, !renameInput.isEmpty {
                    store.renameProfile(p.id, to: renameInput)
                }
            }
            Button("Cancel", role: .cancel) {}
        }
        .confirmationDialog("Save current changes?", isPresented: $showCheckpointConfirm, titleVisibility: .visible) {
            if let p = profileToCheckpoint {
                Button("Update \"\(p.label)\" and clear active") {
                    checkpointAndClear(p)
                }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Use this only while \(target.label) is logged into the account you want to preserve. The old snapshot is replaced only after the new capture verifies.")
        }
        .confirmationDialog("Switch to this profile?", isPresented: $showSwitchConfirm, titleVisibility: .visible) {
            if let p = profileToSwitch {
                Button("Switch to \"\(p.label)\" (nukes current state)", role: .destructive) {
                    switchToProfile(p)
                }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("An active profile is checked in first. The current \(target.label) state is then reset and \"\(profileToSwitch?.label ?? "")\" is restored.")
        }
        .confirmationDialog("Delete Profile?", isPresented: $showDeleteConfirm, titleVisibility: .visible) {
            if let p = profileToDelete {
                Button("Delete \"\(p.label)\"", role: .destructive) {
                    store.deleteProfile(p.id)
                }
            }
            Button("Cancel", role: .cancel) {}
        }
        .sheet(item: $exportURL) { url in
            ActivityView(activityItems: [url])
        }
    }

    // MARK: - Save

    private func reportIdentityTransactionUnavailable(_ action: String) {
        let rebootRequired = RemoteCall.launchdRemoteCallRequiresReboot()
        globallogger.log(
            rebootRequired
                ? "[profile] \(action) rejected: launchd RemoteCall is quarantined until reboot"
                : "[profile] \(action) rejected: another identity operation is active or a respring is committed"
        )
        DispatchQueue.main.async {
            busy = false
            showRespringButton = false
            statusMsg = rebootRequired
                ? launchdRebootRequiredMessage(action)
                : "Cannot \(action): another identity operation is active or an IDFV respring is already committed."
        }
    }

    private func rejectLaunchdRemoteCallQuarantine(_ action: String) -> Bool {
        guard RemoteCall.launchdRemoteCallRequiresReboot() else { return false }

        let message = launchdRebootRequiredMessage(action)
        globallogger.log("[profile] \(action) rejected: launchd RemoteCall is quarantined until reboot")
        DispatchQueue.main.async {
            busy = false
            showRespringButton = false
            statusMsg = message
        }
        return true
    }

    private func launchdRebootRequiredMessage(_ action: String) -> String {
        "Cannot \(action): the launchd identity reload is quarantined for this boot after an unsafe cleanup. A full device reboot is required; a respring is not sufficient."
    }

    private func saveCurrentState(label: String) {
        guard !rejectLaunchdRemoteCallQuarantine("save the profile") else { return }
        guard mgr.reserveIDFVWorkflow() else {
            reportIdentityTransactionUnavailable("save the profile")
            return
        }
        busy = true
        busyLabel = "Saving..."
        DispatchQueue.global(qos: .userInitiated).async {
            guard mgr.beginReservedIDFVWorkflow() else {
                reportIdentityTransactionUnavailable("save the profile")
                return
            }
            defer { mgr.endIDFVWorkflow() }
            let profileID = UUID().uuidString
            let dir = store.profileDir(profileID)
            let outcome = engine.saveProfile(target: target, dir: dir)
            let failureCode: String? = outcome.verified ? nil : logFailure(
                    "save '\(label)' for \(target.label)",
                    errors: outcome.errors,
                    rollbackErrors: outcome.rollbackErrors,
                    recoveryPath: outcome.archiveVerified && outcome.rollbackAttempted && !outcome.rollbackSucceeded
                        ? dir
                        : nil
                )

            let summary = "kc \(outcome.keychainCaptured) · files \(outcome.containerItems) · sys \(outcome.systemCaptured) · tcc \(outcome.tccCaptured)"
            let profile = SavedProfile(
                id: profileID, appLabel: target.label,
                bundleID: outcome.bundleID,
                createdAt: Date(), label: label, isActive: false,
                mgUUID1: outcome.mgUUID1, mgUUID2: outcome.mgUUID2,
                summary: summary
            )

            DispatchQueue.main.async {
                let rebootRequired = outcome.requiresReboot
                    || RemoteCall.launchdRemoteCallRequiresReboot()
                if outcome.archiveVerified {
                    var storedProfile = profile
                    if outcome.verified || (outcome.liveStateModified && !outcome.rollbackSucceeded) {
                        store.deactivateAll(app: target.label)
                    }
                    if outcome.rollbackSucceeded {
                        store.deactivateAll(app: target.label)
                        storedProfile.isActive = true
                    }
                    store.profiles.append(storedProfile)
                    store.save()
                } else {
                    try? FileManager.default.removeItem(atPath: dir)
                }
                busy = false
                showRespringButton = !rebootRequired && outcome.liveStateModified
                    && (outcome.verified || outcome.rollbackSucceeded)
                if rebootRequired {
                    statusMsg = launchdRebootRequiredMessage("finish saving the profile")
                } else if outcome.archiveVerified && outcome.verified {
                    statusMsg = """
                    Saved "\(label)":
                    Keychain: \(outcome.keychainCaptured) captured, \(outcome.keychainDeleted) deleted
                    Containers: \(outcome.containersCaptured) (\(outcome.containerItems) items)
                    Signed scope: \(outcome.resolvedKeychainGroups) keychain groups · \(outcome.resolvedAppGroups) app groups
                    System: \(outcome.systemCaptured) · Cookies: \(outcome.cookiesCaptured) · TCC: \(outcome.tccCaptured)
                    Verified: PASS
                    Use Respring Now before opening \(target.label).
                    """
                } else {
                    statusMsg = failureCode.map { "\(failedStatusMessage) [\($0)]" } ?? failedStatusMessage
                }
                let state = outcome.verified
                    ? "saved and reset"
                    : outcome.rollbackSucceeded
                        ? "snapshot saved; reset rolled back"
                        : outcome.rollbackAttempted
                            ? "snapshot saved; reset and rollback failed"
                            : outcome.archiveVerified
                                ? "snapshot saved; reset safely aborted"
                                : "save rejected"
                globallogger.log("[profile] \(state) '\(label)' for \(target.label): \(summary) verified=\(outcome.verified)")
            }
        }
    }

    // MARK: - Checkpoint active profile

    private func checkpointAndClear(_ profile: SavedProfile) {
        guard !rejectLaunchdRemoteCallQuarantine("checkpoint the profile") else { return }
        guard mgr.reserveIDFVWorkflow() else {
            reportIdentityTransactionUnavailable("checkpoint the profile")
            return
        }
        busy = true
        busyLabel = "Checkpointing..."
        DispatchQueue.global(qos: .userInitiated).async {
            guard mgr.beginReservedIDFVWorkflow() else {
                reportIdentityTransactionUnavailable("checkpoint the profile")
                return
            }
            defer { mgr.endIDFVWorkflow() }
            let dir = store.profileDir(profile.id)
            let outcome = engine.checkpointProfile(target: target, dir: dir)
            if !(outcome.archiveVerified && outcome.verified) {
                logFailure(
                    "checkpoint '\(profile.label)' for \(target.label)",
                    errors: outcome.errors
                )
            }

            DispatchQueue.main.async {
                let rebootRequired = outcome.requiresReboot
                    || RemoteCall.launchdRemoteCallRequiresReboot()
                if outcome.archiveVerified && outcome.verified {
                    store.recordCheckpoint(id: profile.id, outcome: outcome)
                    store.deactivateAll(app: target.label)
                    store.save()
                }
                busy = false
                showRespringButton = false
                if rebootRequired {
                    statusMsg = launchdRebootRequiredMessage("finish checkpointing the profile")
                } else if outcome.archiveVerified && outcome.verified {
                    statusMsg = """
                    Updated "\(profile.label)" with the current live state, verified the replacement, and cleared the active marker.
                    Keychain: \(outcome.keychainCaptured) rows
                    Containers: \(outcome.containersCaptured) (\(outcome.containerItems) items)
                    The app was not reset; it is now safe to nuke it.
                    """
                } else {
                    statusMsg = failedStatusMessage
                }
                globallogger.log("[profile] checkpoint '\(profile.label)' for \(target.label): kc=\(outcome.keychainCaptured) items=\(outcome.containerItems) verified=\(outcome.verified)")
            }
        }
    }

    // MARK: - Switch (nuke without saving, then restore)

    private func switchToProfile(_ profile: SavedProfile) {
        guard !rejectLaunchdRemoteCallQuarantine("switch profiles") else { return }
        guard mgr.reserveIDFVWorkflow() else {
            reportIdentityTransactionUnavailable("switch profiles")
            return
        }
        let activeProfile = store.activeProfile(app: target.label)
        let needsCheckIn = activeProfile.map { $0.id != profile.id } ?? false
        busy = true
        busyLabel = needsCheckIn ? "Checking in & Switching..." : "Switching..."
        DispatchQueue.global(qos: .userInitiated).async {
            guard mgr.beginReservedIDFVWorkflow() else {
                reportIdentityTransactionUnavailable("switch profiles")
                return
            }
            defer { mgr.endIDFVWorkflow() }
            // Check the current live credential back into its profile before
            // leaving it. Instagram rotates online session credentials, so an
            // immutable snapshot eventually becomes a server-rejected replay.
            if let activeProfile, activeProfile.id != profile.id {
                let checkpoint = engine.checkpointProfile(
                    target: target,
                    dir: store.profileDir(activeProfile.id)
                )
                guard checkpoint.archiveVerified && checkpoint.verified
                        && !checkpoint.requiresReboot else {
                    logFailure(
                        "automatic check-in '\(activeProfile.label)' before switch to '\(profile.label)'",
                        errors: checkpoint.errors
                    )
                    DispatchQueue.main.async {
                        busy = false
                        showRespringButton = false
                        statusMsg = (checkpoint.requiresReboot
                            || RemoteCall.launchdRemoteCallRequiresReboot())
                            ? launchdRebootRequiredMessage("finish checking in the active profile")
                            : failedStatusMessage
                    }
                    return
                }
                DispatchQueue.main.sync {
                    store.recordCheckpoint(id: activeProfile.id, outcome: checkpoint)
                    store.save()
                }
                globallogger.log("[profile] automatic check-in '\(activeProfile.label)' before switch: verified=true")
            }
            let dir = store.profileDir(profile.id)
            let outcome = engine.switchToProfile(target: target, dir: dir)
            if !outcome.verified {
                logFailure(
                    "switch to '\(profile.label)' for \(target.label)",
                    errors: outcome.errors,
                    rollbackErrors: outcome.rollbackErrors,
                    recoveryPath: outcome.recoveryArchivePath
                )
            }

            DispatchQueue.main.async {
                let rebootRequired = outcome.requiresReboot
                    || RemoteCall.launchdRemoteCallRequiresReboot()
                if outcome.verified {
                    store.setActive(id: profile.id)
                } else if outcome.liveStateModified && !outcome.rollbackSucceeded {
                    store.deactivateAll(app: target.label)
                    store.save()
                }
                busy = false
                showRespringButton = !rebootRequired && outcome.liveStateModified
                    && (outcome.verified || outcome.rollbackSucceeded)
                if rebootRequired {
                    statusMsg = launchdRebootRequiredMessage("finish switching profiles")
                } else if outcome.verified {
                    statusMsg = """
                    Switched to "\(profile.label)":
                    Keychain: \(outcome.keychainRestored) rows restored
                    Containers: \(outcome.containerItems) items · System: \(outcome.systemRestored)
                    Signed scope: \(outcome.resolvedKeychainGroups) keychain groups · \(outcome.resolvedAppGroups) app groups
                    Cookies: \(outcome.cookiesRestored) · TCC: \(outcome.tccRestored)
                    Device IDs: \(outcome.mgOK ? "restored" : "FAILED")
                    Runtime adoption: PASS
                    Verified: PASS
                    Use Respring Now before opening \(target.label).
                    """
                } else {
                    statusMsg = failedStatusMessage
                }
                globallogger.log("[profile] switched to '\(profile.label)' for \(target.label): kc=\(outcome.keychainRestored) items=\(outcome.containerItems) verified=\(outcome.verified)")
            }
        }
    }

    // MARK: - Export

    private func exportProfile(_ profile: SavedProfile) {
        busy = true
        busyLabel = "Exporting..."
        DispatchQueue.global(qos: .userInitiated).async {
            let safeLabel = profile.label.replacingOccurrences(of: "[^a-zA-Z0-9_-]", with: "_", options: .regularExpression)
            let url = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("\(target.label)_\(safeLabel).zip")
            try? FileManager.default.removeItem(at: url)
            do {
                try ProfileZip.zipDirectory(srcDir: store.profileDir(profile.id), to: url)
                DispatchQueue.main.async {
                    busy = false
                    exportURL = url
                }
            } catch {
                logFailure(
                    "export '\(profile.label)' for \(target.label)",
                    errors: [error.localizedDescription]
                )
                DispatchQueue.main.async {
                    busy = false
                    statusMsg = failedStatusMessage
                }
            }
        }
    }
    // Respring: handled by GeckoManager.respring() (the GPU-crash WebKit helper
    // shared with the nuke screen). A sandboxed SIGKILL on SpringBoard is
    // EPERM-denied — the WebKit crash needs no signals at all.
}

// MARK: - Share sheet wrapper

struct ActivityView: UIViewControllerRepresentable {
    let activityItems: [Any]

    func makeUIViewController(context: Context) -> UIActivityViewController {
        UIActivityViewController(activityItems: activityItems, applicationActivities: nil)
    }

    func updateUIViewController(_ uiViewController: UIActivityViewController, context: Context) {}
}

// MARK: - URL Identifiable conformance for .sheet(item:)

extension URL: @retroactive Identifiable {
    public var id: String { absoluteString }
}
