import Foundation
import Combine

/// A named Gecko identity group, modelled after Kameleon's ContainerStore.
/// It points at one saved LARA profile per app. The actual app data lives in
/// ProfileStore/ProfileEngine; this type is the cross-app grouping layer.
struct GeckoContainer: Identifiable, Codable, Equatable {
    let id: String
    var name: String
    var profiles: [String: String] // app label -> SavedProfile.id
    let createdAt: Date

    var appLabels: [String] {
        profiles.keys.sorted()
    }
}

final class GeckoContainerStore: ObservableObject {
    static let shared = GeckoContainerStore()

    @Published private(set) var containers: [GeckoContainer] = []
    @Published var activeContainerID: String?

    private let fm = FileManager.default
    private var baseDir: String { NSHomeDirectory() + "/Documents/GeckoContainers" }
    private var indexURL: URL { URL(fileURLWithPath: baseDir + "/containers.json") }

    private init() {
        load()
    }

    private func load() {
        guard let data = try? Data(contentsOf: indexURL),
              let index = try? JSONDecoder().decode(Storage.self, from: data) else {
            containers = []
            activeContainerID = nil
            return
        }
        containers = index.containers
        activeContainerID = index.activeContainerID
    }

    private struct Storage: Codable {
        var containers: [GeckoContainer]
        var activeContainerID: String?
    }

    private func save() {
        try? fm.createDirectory(atPath: baseDir, withIntermediateDirectories: true)
        let storage = Storage(containers: containers, activeContainerID: activeContainerID)
        if let data = try? JSONEncoder().encode(storage) {
            try? data.write(to: indexURL, options: .atomic)
        }
    }

    @discardableResult
    func create(name: String, profiles: [String: String]) -> GeckoContainer {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let container = GeckoContainer(
            id: UUID().uuidString,
            name: trimmed.isEmpty ? "Container \(containers.count + 1)" : trimmed,
            profiles: profiles,
            createdAt: Date()
        )
        containers.append(container)
        save()
        return container
    }

    @discardableResult
    func rename(_ id: String, to newName: String) -> Bool {
        let trimmed = newName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, let idx = containers.firstIndex(where: { $0.id == id }) else { return false }
        containers[idx].name = trimmed
        save()
        return true
    }

    @discardableResult
    func delete(_ id: String) -> Bool {
        guard id != activeContainerID, let idx = containers.firstIndex(where: { $0.id == id }) else { return false }
        containers.remove(at: idx)
        save()
        return true
    }

    func setActive(_ id: String?) {
        guard let id, containers.contains(where: { $0.id == id }) else {
            activeContainerID = nil
            save()
            return
        }
        activeContainerID = id
        save()
    }

    func deleteAll() {
        containers.removeAll()
        activeContainerID = nil
        save()
    }

    var activeContainer: GeckoContainer? {
        guard let activeContainerID else { return nil }
        return containers.first { $0.id == activeContainerID }
    }
}
