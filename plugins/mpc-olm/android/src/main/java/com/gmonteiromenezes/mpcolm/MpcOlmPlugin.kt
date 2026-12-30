package com.gmonteiromenezes.mpcolm

import com.getcapacitor.JSObject
import com.getcapacitor.Plugin
import com.getcapacitor.PluginCall
import com.getcapacitor.PluginMethod
import com.getcapacitor.annotation.CapacitorPlugin
import uniffi.mpc_olm.OlmException
import uniffi.mpc_olm.RoundtripResult
import uniffi.mpc_olm.StoreException
import uniffi.mpc_olm.runLocalRoundtrip as uniffiRunLocalRoundtrip
import java.io.File

@CapacitorPlugin(name = "MpcOlm")
class MpcOlmPlugin : Plugin() {
    @PluginMethod
    fun runLocalRoundtrip(call: PluginCall) {
        if (!BuildConfig.DEBUG) {
            call.resolve(failure("unavailable"))
            return
        }
        val payload = try {
            val dir = probeDirectory()
            ProbeCleanup.deleteLegacyOlmProbeFiles(dir)
            toJson(uniffiRunLocalRoundtrip(KeystoreVault(context), dir.absolutePath))
        } catch (error: Exception) {
            failure(codeFrom(error))
        } catch (_error: LinkageError) {
            failure("native_failed")
        }
        call.resolve(payload)
    }

    private fun probeDirectory(): File {
        val dir = File(context.noBackupFilesDir, "mpc-olm-probe")
        if (!dir.exists() && !dir.mkdirs()) {
            throw StoreException.WriteFailed()
        }
        return dir
    }

    private fun toJson(result: RoundtripResult): JSObject {
        val body = JSObject()
        body.put("ok", result.ok)
        body.put("durationMs", result.durationMs.toLong())
        body.put("messagesRoundtripped", result.messagesRoundtripped.toInt())
        body.put("accountsCreated", result.accountsCreated.toInt())
        body.put("oneTimeKeys", result.oneTimeKeys.toInt())
        body.put("fallbackKeys", result.fallbackKeys.toInt())
        body.put("persisted", result.persisted)
        result.errorCode?.let { body.put("errorCode", it) }
        return body
    }

    private fun failure(code: String): JSObject {
        val body = JSObject()
        body.put("ok", false)
        body.put("durationMs", 0)
        body.put("messagesRoundtripped", 0)
        body.put("accountsCreated", 0)
        body.put("oneTimeKeys", 0)
        body.put("fallbackKeys", 0)
        body.put("persisted", false)
        body.put("errorCode", code)
        return body
    }

    private fun codeFrom(error: Exception): String =
        when (error) {
            is OlmException.AccountSetup -> "account_setup"
            is OlmException.SessionCreate -> "session_create"
            is OlmException.Encrypt -> "encrypt"
            is OlmException.Decrypt -> "decrypt"
            is OlmException.PlaintextMismatch -> "plaintext_mismatch"
            is OlmException.UnexpectedMessageType -> "unexpected_message_type"
            is OlmException.Pickle -> "pickle"
            is OlmException.Unpickle -> "unpickle"
            is OlmException.Store -> "store"
            is OlmException.InvalidPickleKey -> "invalid_pickle_key"
            is OlmException.Rng -> "rng"
            is OlmException.MissingOneTimeKey -> "missing_one_time_key"
            is OlmException.MissingFallbackKey -> "missing_fallback_key"
            is OlmException.InvalidSignature -> "invalid_signature"
            is OlmException.IdentityMismatch -> "identity_mismatch"
            is OlmException.Replay -> "replay"
            is OlmException.MalformedKey -> "malformed_key"
            is OlmException.Busy -> "busy"
            is OlmException.Expired -> "expired"
            is OlmException.MissingDbKey -> "missing_db_key"
            is OlmException.CipherVersion -> "cipher_version"
            is OlmException.WrongDbKey -> "wrong_db_key"
            is StoreException -> "store"
            else -> "native_failed"
        }
}
