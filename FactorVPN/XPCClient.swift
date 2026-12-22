import Foundation
import Synchronization

enum XPCClientError: Error, Equatable {
    case serviceNameMissing
    case connectionFailed(String)
    case timeout
    case remote(XPCFailure)
    case unexpectedResponse
}

/// Talks to the extension's Mach service in the system bootstrap (`.privileged`).
/// One connection per request keeps state handling trivial for now.
nonisolated struct XPCClient: Sendable {
    let serviceName: String
    /// Build of the extension behind that name; any other one is refused.
    let extensionBuild: String
    var timeout: Duration = .seconds(5)

    /// The service name of the extension this app ships with. The app must always talk
    /// to the name of its own build (see `NEMachServiceName`).
    static func forEmbeddedExtension(appBundle: Bundle = .main) -> XPCClient? {
        let url = appBundle.bundleURL
            .appending(path: "Contents/Library/SystemExtensions/\(Identifiers.extensionBundleID).systemextension")
        let info = Bundle(url: url)?.infoDictionary
        guard let name = Identifiers.machServiceName(extensionInfo: info), let build = info?["CFBundleVersion"] as? String else { return nil }
        return XPCClient(serviceName: name, extensionBuild: build)
    }

    /// `secrets` is a SecretPayload; it never goes into the JSON of the request.
    func send(_ request: XPCRequest, secrets: Data? = nil) async throws(XPCClientError) -> XPCResponse {
        let payload: Data
        do {
            payload = try XPCCodec.encode(request)
        } catch {
            throw .remote(error)
        }
        return try await sendEncoded(payload, secrets: secrets)
    }

    /// Without the client's own size check; the XPC probe uses it to send oversized messages.
    func sendEncoded(_ payload: Data, secrets: Data?) async throws(XPCClientError) -> XPCResponse {
        let result: Result<Data, XPCClientError> = await withCheckedContinuation { continuation in
            let connection = NSXPCConnection(machServiceName: serviceName, options: .privileged)
            let once = ResumeOnce(continuation, connection: connection)
            connection.remoteObjectInterface = NSXPCInterface(with: TunnelXPCProtocol.self)
            connection.setCodeSigningRequirement(Identifiers.extensionCodeRequirement(build: extensionBuild))
            connection.invalidationHandler = { once.resume(.failure(.connectionFailed("invalidated"))) }
            connection.interruptionHandler = { once.resume(.failure(.connectionFailed("interrupted"))) }
            connection.resume()
            let proxy = connection.remoteObjectProxyWithErrorHandler { error in
                once.resume(.failure(.connectionFailed((error as NSError).localizedDescription)))
            }
            guard let service = proxy as? TunnelXPCProtocol else {
                once.resume(.failure(.connectionFailed("proxy")))
                return
            }
            service.handle(payload, secrets: secrets) { reply in
                once.resume(.success(reply))
            }
            Task {
                try? await Task.sleep(for: timeout)
                once.resume(.failure(.timeout))
            }
        }
        let data = try result.get()
        let response: XPCResponse
        do {
            response = try XPCCodec.decode(XPCResponse.self, from: data)
        } catch {
            throw .remote(error)
        }
        if case .failure(let failure) = response { throw .remote(failure) }
        return response
    }
}

/// NSXPC can report both a reply and an error for the same request; only the first wins
/// and closes the connection.
private nonisolated final class ResumeOnce: Sendable {
    private struct State: @unchecked Sendable {
        // NSXPCConnection is documented as safe to use from any thread.
        var continuation: CheckedContinuation<Result<Data, XPCClientError>, Never>
        var connection: NSXPCConnection
    }

    private let state: Mutex<State?>

    init(_ continuation: CheckedContinuation<Result<Data, XPCClientError>, Never>, connection: NSXPCConnection) {
        state = Mutex(State(continuation: continuation, connection: connection))
    }

    func resume(_ result: Result<Data, XPCClientError>) {
        guard let taken = state.withLock({ stored in
            defer { stored = nil }
            return stored
        }) else { return }
        taken.continuation.resume(returning: result)
        taken.connection.invalidate()
    }
}
