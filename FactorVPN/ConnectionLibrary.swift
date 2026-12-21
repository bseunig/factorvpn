import SwiftUI
import Foundation
import LocalAuthentication
import Observation

struct SavedConnection: Identifiable, Equatable {
    let id: String
    var settings: ConnectionSettings

    var name: String { settings.displayName }
}

/// The saved connections of the logged-in user, read from the keychain (SPEC 5.1). Only the
/// order of the list lives in UserDefaults. Keychain calls run off the main actor because a
/// protected item may show Touch ID.
@Observable
final class ConnectionLibrary {
    private(set) var connections: [SavedConnection] = []
    private(set) var loadError: String?

    @ObservationIgnored private let appSettings: AppSettings
    @ObservationIgnored private let simulated: Bool
    @ObservationIgnored private var simulatedSecrets: [String: Data] = [:]

    init(appSettings: AppSettings, simulated: Bool = false) {
        self.appSettings = appSettings
        self.simulated = simulated
    }

    func connection(_ id: String?) -> SavedConnection? {
        guard let id else { return nil }
        return connections.first { $0.id == id }
    }

    func reload() async {
        guard !simulated else { return }
        let result: Result<[SavedConnection], CredentialStore.StoreError> = await Task.detached {
            do throws(CredentialStore.StoreError) {
                var list: [SavedConnection] = []
                for id in try CredentialStore.allConnectionIDs() {
                    // A half-written pair (settings without secrets) is skipped, not shown.
                    if let settings = try? CredentialStore.settings(id) { list.append(SavedConnection(id: id, settings: settings)) }
                }
                return .success(list)
            } catch {
                return .failure(error)
            }
        }.value
        switch result {
        case .success(let list):
            loadError = nil
            connections = sorted(list)
        case .failure(let error):
            loadError = String(localized: "Schlüsselbund: \(String(describing: error))")
        }
    }

    private func sorted(_ list: [SavedConnection]) -> [SavedConnection] {
        let order = appSettings.connectionOrder
        return list.sorted { a, b in
            switch (order.firstIndex(of: a.id), order.firstIndex(of: b.id)) {
            case let (x?, y?): x < y
            case (_?, nil): true
            case (nil, _?): false
            case (nil, nil): a.name.localizedStandardCompare(b.name) == .orderedAscending
            }
        }
    }

    /// Saves settings and secrets as a new connection or in place of `id`. A protected item is
    /// replaced only with an authenticated `context`.
    @discardableResult
    func save(id: String? = nil, settings: ConnectionSettings, secrets: Data, context: LAContext? = nil)
        async -> Result<String, CredentialStore.StoreError> {
        let connectionID = id ?? UUID().uuidString
        if simulated {
            simulatedSecrets[connectionID] = secrets
            upsert(SavedConnection(id: connectionID, settings: settings))
            return .success(connectionID)
        }
        let name = settings.displayName
        // LAContext is thread-safe but not marked Sendable.
        nonisolated(unsafe) let context = context
        let result: Result<Void, CredentialStore.StoreError> = await Task.detached {
            Result { () throws(CredentialStore.StoreError) in
                try CredentialStore.save(connectionID: connectionID, name: name, settings: settings, secrets: secrets, context: context)
            }
        }.value
        switch result {
        case .success:
            await reload()
            if !appSettings.connectionOrder.contains(connectionID) { appSettings.connectionOrder.append(connectionID) }
            return .success(connectionID)
        case .failure(let error):
            return .failure(error)
        }
    }

    /// Settings without secrets; never asks for authentication and never changes the stage.
    func update(_ id: String, settings: ConnectionSettings) async -> Result<Void, CredentialStore.StoreError> {
        if simulated {
            var kept = settings
            kept.policy = connection(id)?.settings.policy ?? settings.policy
            upsert(SavedConnection(id: id, settings: kept))
            return .success(())
        }
        let name = settings.displayName
        let result: Result<Void, CredentialStore.StoreError> = await Task.detached {
            Result { () throws(CredentialStore.StoreError) in
                try CredentialStore.updateSettings(id, name: name, settings: settings)
            }
        }.value
        await reload()
        return result
    }

    /// The stored secrets; for stages other than "Keine Abfrage" this asks for Touch ID or the
    /// password unless `context` is already authenticated.
    func secrets(_ id: String, reason: String, context: LAContext = LAContext()) async -> Result<Data, CredentialStore.StoreError> {
        if simulated {
            return simulatedSecrets[id].map { .success($0) } ?? .failure(.notFound)
        }
        nonisolated(unsafe) let context = context
        return await Task.detached {
            Result { () throws(CredentialStore.StoreError) in try CredentialStore.secrets(id, reason: reason, context: context) }
        }.value
    }

    func delete(_ id: String) async -> Result<Void, CredentialStore.StoreError> {
        if simulated {
            connections.removeAll { $0.id == id }
            simulatedSecrets[id] = nil
            return .success(())
        }
        let result: Result<Void, CredentialStore.StoreError> = await Task.detached {
            Result { () throws(CredentialStore.StoreError) in try CredentialStore.delete(id) }
        }.value
        appSettings.connectionOrder.removeAll { $0 == id }
        await reload()
        return result
    }

    func move(from source: IndexSet, to destination: Int) {
        connections.move(fromOffsets: source, toOffset: destination)
        appSettings.connectionOrder = connections.map(\.id)
    }

    func deleteEverything() async -> Result<Void, CredentialStore.StoreError> {
        if simulated {
            connections = []
            simulatedSecrets = [:]
            return .success(())
        }
        let result: Result<Void, CredentialStore.StoreError> = await Task.detached {
            Result { () throws(CredentialStore.StoreError) in try CredentialStore.deleteAll() }
        }.value
        connections = []
        return result
    }

    func insertSimulated(id: String, settings: ConnectionSettings, secrets: Data) {
        guard simulated else { return }
        simulatedSecrets[id] = secrets
        upsert(SavedConnection(id: id, settings: settings))
    }

    private func upsert(_ connection: SavedConnection) {
        if let index = connections.firstIndex(where: { $0.id == connection.id }) {
            connections[index] = connection
        } else {
            connections.append(connection)
            appSettings.connectionOrder.append(connection.id)
        }
    }
}
