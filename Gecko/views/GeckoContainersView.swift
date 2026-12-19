import SwiftUI

/// Kameleon-style cross-app identity containers on top of LARA's per-app
/// ProfileEngine. Each container maps an app label to one saved profile.
struct GeckoContainersView: View {
    @ObservedObject private var containers = GeckoContainerStore.shared
    @ObservedObject private var profiles = ProfileStore.shared
    @ObservedObject private var mgr = GeckoManager.shared

    @State private var showNew = false
    @State private var busy = false
    @State private var status = ""
    @State private var switchTarget: GeckoContainer?
    @State private var renameTarget: GeckoContainer?
    @State private var renameText = ""

    var body: some View {
        List {
            Section {
                if let active = containers.activeContainer {
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(active.name).font(.headline)
                            Text(active.appLabels.joined(separator: " · "))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Text("ACTIVE")
                            .font(.caption2).bold()
                            .foregroundStyle(.green)
                    }
                } else {
                    Text("No active container").foregroundStyle(.secondary)
                }
                if !status.isEmpty {
                    Text(status).font(.footnote).foregroundStyle(.secondary)
                }
            } header: {
                Text("Current Container")
            } footer: {
                Text("A container groups one saved profile per selected app. Switching restores each app's saved identity; the apps still share one device.")
            }

            Section {
                if containers.containers.isEmpty {
                    Text("No containers yet").foregroundStyle(.secondary)
                }
                ForEach(containers.containers) { container in
                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            Text(container.name).font(.headline)
                            if container.id == containers.activeContainerID {
                                Text("ACTIVE").font(.caption2).bold().foregroundStyle(.green)
                            }
                            Spacer()
                        }
                        Text(container.appLabels.joined(separator: " · "))
                            .font(.caption).foregroundStyle(.secondary)
                        HStack(spacing: 10) {
                            Button {
                                switchTarget = container
                            } label: {
                                Label("Switch", systemImage: "arrow.triangle.2.circlepath")
                            }
                            .buttonStyle(.bordered)
                            .tint(.green)
                            .disabled(busy || !mgr.vfsready || container.id == containers.activeContainerID)

                            Button {
                                renameTarget = container
                                renameText = container.name
                            } label: {
                                Label("Rename", systemImage: "pencil")
                            }
                            .buttonStyle(.bordered)
                            .disabled(busy)

                            Button(role: .destructive) {
                                if !containers.delete(container.id) {
                                    status = "The active container cannot be deleted"
                                }
                            } label: {
                                Label("Delete", systemImage: "trash")
                            }
                            .buttonStyle(.bordered)
                            .disabled(busy || container.id == containers.activeContainerID)
                        }
                        .font(.caption)
                    }
                    .padding(.vertical, 4)
                }

                Button {
                    showNew = true
                } label: {
                    Label("New Container", systemImage: "plus.circle.fill")
                }
                .disabled(busy)
            } header: {
                Text("Containers (\(containers.containers.count))")
            } footer: {
                Text("Create the individual states in Profiles first, then group one profile per app here.")
            }
        }
        .navigationTitle("Containers")
        .sheet(isPresented: $showNew) {
            GeckoContainerEditor()
        }
        .confirmationDialog("Switch container?", isPresented: Binding(
            get: { switchTarget != nil },
            set: { if !$0 { switchTarget = nil } }
        ), titleVisibility: .visible) {
            if let target = switchTarget {
                Button("Switch to \(target.name)") { switchTo(target) }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Each app in this container will be reset and restored to its saved profile. Other apps are left alone.")
        }
        .alert("Rename Container", isPresented: Binding(
            get: { renameTarget != nil },
            set: { if !$0 { renameTarget = nil } }
        )) {
            TextField("Container name", text: $renameText)
            Button("Save") {
                if let target = renameTarget {
                    _ = containers.rename(target.id, to: renameText)
                }
            }
            Button("Cancel", role: .cancel) {}
        }
    }

    private func switchTo(_ container: GeckoContainer) {
        guard !busy else { return }
        guard mgr.vfsready else {
            status = "Run the exploit first and wait for the kernel, sandbox and VFS to become ready."
            return
        }
        // Resolve all steps on the main thread before the background work.
        var steps: [(ProfileTargetDef, SavedProfile)] = []
        for (app, profileID) in container.profiles {
            guard let target = ProfileTargets.all.first(where: { $0.label == app }),
                  let profile = profiles.profiles.first(where: { $0.id == profileID }),
                  profile.appLabel == target.label else {
                status = "Missing saved profile for \(app)"
                return
            }
            steps.append((target, profile))
        }
        if steps.isEmpty {
            status = "This container has no profiles"
            return
        }
        guard mgr.reserveIDFVWorkflow() else {
            status = "Another identity operation is active; try again when it finishes"
            return
        }

        busy = true
        status = "Switching to \(container.name)…"
        DispatchQueue.global(qos: .userInitiated).async {
            guard mgr.beginReservedIDFVWorkflow() else {
                DispatchQueue.main.async {
                    busy = false
                    status = "Could not start the identity workflow"
                }
                return
            }
            defer { mgr.endIDFVWorkflow() }

            var failure: String?
            for (target, profile) in steps {
                // Always check in the live state first, even when the target
                // container reuses the same profile id as the active one.
                // Another container can share that profile, and the app may
                // have refreshed credentials since the last snapshot.
                if let active = profiles.activeProfile(app: target.label) {
                    let checkpoint = ProfileEngine.shared.checkpointProfile(target: target, dir: profiles.profileDir(active.id))
                    guard checkpoint.archiveVerified && checkpoint.verified && !checkpoint.requiresReboot else {
                        failure = "Could not checkpoint the active \(target.label) profile [\(geckoProfileDiagnosticCode(for: checkpoint.errors))]"
                        break
                    }
                    DispatchQueue.main.sync {
                        profiles.recordCheckpoint(id: active.id, outcome: checkpoint)
                        profiles.save()
                    }
                }
                let outcome = ProfileEngine.shared.switchToProfile(target: target, dir: profiles.profileDir(profile.id))
                guard outcome.verified && !outcome.requiresReboot else {
                    let detail = outcome.errors.first.map { ": \($0)" } ?? ""
                    let code = geckoProfileDiagnosticCode(for: outcome.errors)
                    failure = "Could not switch \(target.label) [\(code)]\(detail)"
                    break
                }
                DispatchQueue.main.sync {
                    profiles.setActive(id: profile.id)
                }
            }

            DispatchQueue.main.async {
                busy = false
                if let failure {
                    // Earlier apps may already have changed, so the previously
                    // active container is no longer a truthful label.
                    containers.setActive(nil)
                    status = failure
                } else {
                    containers.setActive(container.id)
                    status = "Switched to \(container.name). Respringing before apps are opened."
                    // ProfileEngine reloads lsd/MobileGestalt itself, but the
                    // running SpringBoard and apps still hold the old runtime
                    // view. ProfilesView prompts for this step; a container
                    // switch touches several apps, so do it automatically.
                    mgr.respring()
                }
            }
        }
    }
}

/// Picker for creating a named container out of already-saved per-app profiles.
struct GeckoContainerEditor: View {
    @Environment(\.dismiss) private var dismiss
    @ObservedObject private var profiles = ProfileStore.shared
    @State private var name = ""
    @State private var selections: [String: String] = [:]

    var body: some View {
        NavigationStack {
            Form {
                Section("Name") {
                    TextField("Container name", text: $name)
                }

                Section {
                    Button("Use Currently Active Profiles") {
                        for target in ProfileTargets.all {
                            if let active = profiles.activeProfile(app: target.label) {
                                selections[target.label] = active.id
                            }
                        }
                    }
                    .disabled(profiles.profiles.isEmpty)

                    if profiles.profiles.isEmpty {
                        Text("No saved profiles yet. Create app profiles in Profiles first.")
                            .foregroundStyle(.secondary)
                    }
                    ForEach(ProfileTargets.all, id: \.label) { target in
                        let available = profiles.profilesFor(app: target.label)
                        if !available.isEmpty {
                            Picker(target.label, selection: selectionBinding(for: target.label)) {
                                Text("None").tag(String?.none)
                                ForEach(available) { profile in
                                    Text(profile.label).tag(Optional(profile.id))
                                }
                            }
                        }
                    }
                } header: {
                    Text("Apps")
                } footer: {
                    Text("Pick one saved profile per app. You can combine several apps in one container and keep several containers for the same app.")
                }

                Section {
                    Button("Create Container") {
                        let containerName = name.trimmingCharacters(in: .whitespacesAndNewlines)
                        _ = GeckoContainerStore.shared.create(
                            name: containerName.isEmpty ? "Container \(GeckoContainerStore.shared.containers.count + 1)" : containerName,
                            profiles: selections
                        )
                        dismiss()
                    }
                    .disabled(selections.isEmpty)
                }
            }
            .navigationTitle("New Container")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
            }
        }
    }

    private func selectionBinding(for app: String) -> Binding<String?> {
        Binding(
            get: { selections[app] },
            set: { newValue in
                if let newValue {
                    selections[app] = newValue
                } else {
                    selections.removeValue(forKey: app)
                }
            }
        )
    }
}
