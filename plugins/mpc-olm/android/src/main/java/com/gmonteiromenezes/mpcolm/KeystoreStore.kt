package com.gmonteiromenezes.mpcolm

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import uniffi.mpc_olm.SecureStore
import uniffi.mpc_olm.StoreException
import java.io.File
import java.io.FileOutputStream
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Android Keystore AES-GCM wrap around probe pickles stored in noBackupFilesDir.
 * The wrapping key never leaves the Keystore. File contents are ciphertext only.
 * AES-GCM AAD is the store entry name so ciphertext cannot be moved across keys.
 */
class KeystoreStore(context: Context) : SecureStore {
    private val dir = File(context.noBackupFilesDir, "mpc-olm-probe")
    private val keyAlias = "mpc_olm_probe_wrap"

    override fun put(key: String, value: String) {
        val bytes = value.toByteArray(Charsets.UTF_8)
        val aad = key.toByteArray(Charsets.UTF_8)
        var iv: ByteArray? = null
        var ciphertext: ByteArray? = null
        var payload: ByteArray? = null
        try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
            cipher.updateAAD(aad)
            iv = cipher.iv
            ciphertext = cipher.doFinal(bytes)
            if (!dir.exists() && !dir.mkdirs()) {
                throw StoreException.WriteFailed()
            }
            payload = ByteArray(iv.size + ciphertext.size)
            System.arraycopy(iv, 0, payload, 0, iv.size)
            System.arraycopy(ciphertext, 0, payload, iv.size, ciphertext.size)
            writeAtomically(fileFor(key), payload)
        } finally {
            bytes.fill(0)
            aad.fill(0)
            iv?.fill(0)
            ciphertext?.fill(0)
            payload?.fill(0)
        }
    }

    override fun get(key: String): String? {
        val file = fileFor(key)
        if (!file.exists()) {
            return null
        }
        val payload = AtomicFile(file).readFully()
        val aad = key.toByteArray(Charsets.UTF_8)
        var iv: ByteArray? = null
        var ciphertext: ByteArray? = null
        var plain: ByteArray? = null
        try {
            if (payload.size <= GCM_IV_LENGTH) {
                throw StoreException.ReadFailed()
            }
            iv = payload.copyOfRange(0, GCM_IV_LENGTH)
            ciphertext = payload.copyOfRange(GCM_IV_LENGTH, payload.size)
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, getExistingKey(), GCMParameterSpec(GCM_TAG_BITS, iv))
            cipher.updateAAD(aad)
            plain = cipher.doFinal(ciphertext)
            return String(plain, Charsets.UTF_8)
        } finally {
            payload.fill(0)
            aad.fill(0)
            iv?.fill(0)
            ciphertext?.fill(0)
            plain?.fill(0)
        }
    }

    override fun delete(key: String) {
        val file = fileFor(key)
        if (file.exists() && !file.delete()) {
            throw StoreException.DeleteFailed()
        }
    }

    override fun reset() {
        val files = dir.listFiles()
        if (files != null) {
            for (file in files) {
                if (file.exists() && !file.delete()) {
                    throw StoreException.DeleteFailed()
                }
            }
        }
        if (dir.exists() && !dir.delete()) {
            throw StoreException.DeleteFailed()
        }
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE)
        keyStore.load(null)
        if (keyStore.containsAlias(keyAlias)) {
            keyStore.deleteEntry(keyAlias)
        }
    }

    private fun writeAtomically(file: File, payload: ByteArray) {
        val atomic = AtomicFile(file)
        var stream: FileOutputStream? = null
        try {
            stream = atomic.startWrite()
            stream.write(payload)
            atomic.finishWrite(stream)
            stream = null
        } catch (error: Exception) {
            stream?.let { atomic.failWrite(it) }
            throw StoreException.WriteFailed()
        }
    }

    private fun fileFor(key: String): File {
        val safe = key.replace(Regex("[^A-Za-z0-9._-]"), "_")
        return File(dir, safe)
    }

    private fun getExistingKey(): SecretKey {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE)
        keyStore.load(null)
        return keyStore.getKey(keyAlias, null) as? SecretKey
            ?: throw StoreException.ReadFailed()
    }

    private fun getOrCreateKey(): SecretKey {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE)
        keyStore.load(null)
        val existing = keyStore.getKey(keyAlias, null) as? SecretKey
        if (existing != null) {
            return existing
        }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val builder = KeyGenParameterSpec.Builder(
            keyAlias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true)
            // Protótipo: sem biometria/PIN neste probe (decisão só deste PR, não do ADR).
            .setUserAuthenticationRequired(false)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setUnlockedDeviceRequired(true)
        }
        generator.init(builder.build())
        return generator.generateKey()
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_IV_LENGTH = 12
        private const val GCM_TAG_BITS = 128
    }
}
