import Foundation
import Capacitor

/// UniFFI free function. Aliased so the @objc plugin method does not shadow it.
private func uniffiRunLocalRoundtrip(vault: KeyVault, dbDir: String) throws -> RoundtripResult {
    try runLocalRoundtrip(vault: vault, dbDir: dbDir)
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
            let vault = KeychainVault()
            try vault.discardLegacyProbeItems()
            let dir = try Self.probeDirectory()
            try Self.protectDirectory(dir)
            let result = try uniffiRunLocalRoundtrip(vault: vault, dbDir: dir.path)
            try Self.protectDirectory(dir)
            call.resolve(Self.payload(from: result))
        } catch {
            call.resolve(Self.failure(code: Self.code(from: error)))
        }
#else
        call.resolve(Self.failure(code: "unavailable"))
#endif
    }

    private static func probeDirectory() throws -> URL {
        let fm = FileManager.default
        let base = try fm.url(
            for: .applicationSupportDirectory,
            in: .userDomainMask,
            appropriateFor: nil,
            create: true
        )
        let dir = base.appendingPathComponent("mpc-olm-probe", isDirectory: true)
        if !fm.fileExists(atPath: dir.path) {
            try fm.createDirectory(
                at: dir,
                withIntermediateDirectories: true,
                attributes: [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication]
            )
        }
        try protectDirectory(dir)
        return dir
    }

    private static func protectDirectory(_ dir: URL) throws {
        do {
            var dirUrl = dir
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            try dirUrl.setResourceValues(values)
            let fm = FileManager.default
            try fm.setAttributes(
                [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication],
                ofItemAtPath: dir.path
            )
            let files = try fm.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)
            for var file in files {
                var fileValues = URLResourceValues()
                fileValues.isExcludedFromBackup = true
                try file.setResourceValues(fileValues)
                try fm.setAttributes(
                    [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication],
                    ofItemAtPath: file.path
                )
            }
        } catch {
            throw StoreError.WriteFailed
        }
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
            case .Expired: return "expired"
            case .MissingDbKey: return "missing_db_key"
            case .CipherVersion: return "cipher_version"
            case .WrongDbKey: return "wrong_db_key"
            }
        }
        if error is StoreError {
            return "store"
        }
        return "native_failed"
    }
}
