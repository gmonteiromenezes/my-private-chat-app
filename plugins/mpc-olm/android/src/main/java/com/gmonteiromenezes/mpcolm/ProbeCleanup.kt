package com.gmonteiromenezes.mpcolm

import android.util.AtomicFile
import uniffi.mpc_olm.StoreException
import java.io.File
import java.io.FileOutputStream
import java.io.IOException

/**
 * Probe file helpers. #6 stored wrapped pickles as `olm.probe.*` (plus
 * AtomicFile `.bak` / `.new`). Those leftovers are discarded; they are not
 * migrated into SQLCipher.
 */
object ProbeCleanup {
    fun isLegacyOlmProbeName(name: String): Boolean = ProbeNames.isLegacyOlmProbeName(name)

    fun deleteLegacyOlmProbeFiles(dir: File) {
        deleteLegacyOlmProbeFiles(dir) { file ->
            AtomicFile(file).delete()
            file.delete()
            File(file.parentFile, "${file.name}.bak").delete()
            File(file.parentFile, "${file.name}.new").delete()
        }
    }

    internal fun deleteLegacyOlmProbeFiles(dir: File, deleteBase: (File) -> Unit) {
        if (!dir.isDirectory) {
            return
        }
        val names = dir.list() ?: return
        val bases = linkedSetOf<String>()
        for (name in names) {
            if (!ProbeNames.isLegacyOlmProbeName(name)) {
                continue
            }
            bases.add(name.removeSuffix(".bak").removeSuffix(".new"))
        }
        for (base in bases) {
            deleteBase(File(dir, base))
            if (leftoverLegacyProbeFiles(dir, base).isNotEmpty()) {
                throw StoreException.DeleteFailed()
            }
        }
    }

    internal fun leftoverLegacyProbeFiles(dir: File, base: String): List<File> {
        return listOf(File(dir, base), File(dir, "$base.bak"), File(dir, "$base.new"))
            .filter { it.exists() }
    }

    fun deleteWrapFile(file: File) {
        AtomicFile(file).delete()
        if (file.exists()) {
            throw StoreException.DeleteFailed()
        }
    }

    fun writeAtomically(file: File, payload: ByteArray) {
        val atomic = AtomicFile(file)
        var stream: FileOutputStream? = null
        try {
            stream = atomic.startWrite()
            stream.write(payload)
            stream.flush()
            stream.fd.sync()
            val out = stream
            stream = null
            atomic.finishWrite(out)
            if (!file.isFile || file.length() != payload.size.toLong()) {
                throw StoreException.WriteFailed()
            }
        } catch (_error: IOException) {
            stream?.let { atomic.failWrite(it) }
            throw StoreException.WriteFailed()
        } catch (_error: StoreException) {
            stream?.let { atomic.failWrite(it) }
            throw StoreException.WriteFailed()
        } catch (_error: Exception) {
            stream?.let { atomic.failWrite(it) }
            throw StoreException.WriteFailed()
        }
    }
}
