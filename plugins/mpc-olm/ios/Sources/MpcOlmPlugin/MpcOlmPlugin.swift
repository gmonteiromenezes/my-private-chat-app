import Foundation
import Capacitor

/// UniFFI free function. Aliased so the @objc plugin method does not shadow it.
private func uniffiRunLocalRoundtrip(store: SecureStore) throws -> RoundtripResult {
    try runLocalRoundtrip(store: store)
}

@objc(MpcOlmPlugin)
public class MpcOlmPlugin: CAPPlugin, CAPBridgedPlugin {
    public let identifier = "MpcOlmPlugin"
    public let jsName = "MpcOlm"
    public let pluginMethods: [CAPPluginMethod] = [
        CAPPluginMethod(name: "runLocalRoundtrip", returnType: CAPPluginReturnPromise)
    ]

    @objc func runLocalRoundtrip(_ call: CAPPluginCall) {
#if DEBUG
        do {
            let result = try uniffiRunLocalRoundtrip(store: KeychainStore())
            call.resolve(Self.payload(from: result))
        } catch {
            call.resolve(Self.failure(code: Self.code(from: error)))
        }
#else
        call.resolve(Self.failure(code: "unavailable"))
#endif
    }

    private static func payload(from result: RoundtripResult) -> [String: Any] {
        var body: [String: Any] = [
            "ok": result.ok,
            "durationMs": result.durationMs,
            "messagesRoundtripped": result.messagesRoundtripped,
            "accountsCreated": result.accountsCreated,
            "oneTimeKeys": result.oneTimeKeys,
            "fallbackKeys": result.fallbackKeys,
            "persisted": result.persisted
        ]
        if let code = result.errorCode {
            body["errorCode"] = code
        }
        return body
    }

    private static func failure(code: String) -> [String: Any] {
        [
            "ok": false,
            "durationMs": 0,
            "messagesRoundtripped": 0,
            "accountsCreated": 0,
            "oneTimeKeys": 0,
            "fallbackKeys": 0,
            "persisted": false,
            "errorCode": code
        ]
    }

    private static func code(from error: Error) -> String {
        if let olm = error as? OlmError {
            switch olm {
            case .AccountSetup: return "account_setup"
            case .SessionCreate: return "session_create"
            case .Encrypt: return "encrypt"
            case .Decrypt: return "decrypt"
            case .PlaintextMismatch: return "plaintext_mismatch"
            case .UnexpectedMessageType: return "unexpected_message_type"
            case .Pickle: return "pickle"
            case .Unpickle: return "unpickle"
            case .Store: return "store"
            case .InvalidPickleKey: return "invalid_pickle_key"
            case .Rng: return "rng"
            case .MissingOneTimeKey: return "missing_one_time_key"
            case .MissingFallbackKey: return "missing_fallback_key"
            case .InvalidSignature: return "invalid_signature"
            case .IdentityMismatch: return "identity_mismatch"
            case .Replay: return "replay"
            case .MalformedKey: return "malformed_key"
            case .Busy: return "busy"
            }
        }
        if error is StoreError {
            return "store"
        }
        return "native_failed"
    }
}
