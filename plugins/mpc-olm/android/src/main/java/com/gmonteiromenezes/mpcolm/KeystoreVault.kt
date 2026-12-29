package com.gmonteiromenezes.mpcolm

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import uniffi.mpc_olm.KeyVault
import uniffi.mpc_olm.StoreException
import java.io.File
import java.io.FileOutputStream
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Android Keystore wrap around the SQLCipher key and the pickle key.
 * The wrapping key never leaves the Keystore. Wrapped files live in noBackupFilesDir.
 */
class KeystoreVault(context: Context) : KeyVault {
    private val dir = File(context.noBackupFilesDir, "mpc-olm-probe")
    private val keyAlias = "mpc_olm_probe_wrap"
    private val dbKeyFile = "db_key.wrap"
    private val pickleKeyFile = "pickle_key.wrap"

    override fun getOrCreateDbKey(): ByteArray = getOrCreate(dbKeyFile)

    override fun getOrCreatePickleKey(): ByteArray = getOrCreate(pickleKeyFile)

    override fun wipe() {
        deleteWrapFile(dbKeyFile)
        deleteWrapFile(pickleKeyFile)
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE)
        keyStore.load(null)
        if (keyStore.containsAlias(keyAlias)) {
            keyStore.deleteEntry(keyAlias)
        }
    }

    private fun getOrCreate(fileName: String): ByteArray {
        readWrapped(fileName)?.let { return it }
        val generated = ByteArray(KEY_LEN)
        try {
            SecureRandom().nextBytes(generated)
            writeWrapped(fileName, generated)
            return generated.copyOf()
        } finally {
            generated.fill(0)
        }
    }

    private fun writeWrapped(fileName: String, plaintext: ByteArray) {
        val aad = fileName.toByteArray(Charsets.UTF_8)
        var iv: ByteArray? = null
        var ciphertext: ByteArray? = null
        var payload: ByteArray? = null
        try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
            cipher.updateAAD(aad)
            iv = cipher.iv
            ciphertext = cipher.doFinal(plaintext)
            if (!dir.exists() && !dir.mkdirs()) {
                throw StoreException.WriteFailed()
            }
            payload = ByteArray(iv.size + ciphertext.size)
            System.arraycopy(iv, 0, payload, 0, iv.size)
            System.arraycopy(ciphertext, 0, payload, iv.size, ciphertext.size)
            writeAtomically(File(dir, fileName), payload)
        } finally {
            aad.fill(0)
            iv?.fill(0)
            ciphertext?.fill(0)
            payload?.fill(0)
        }
    }

    private fun readWrapped(fileName: String): ByteArray? {
        val file = File(dir, fileName)
        if (!file.exists()) {
            return null
        }
        val payload = AtomicFile(file).readFully()
        val aad = fileName.toByteArray(Charsets.UTF_8)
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
            return plain
        } finally {
            payload.fill(0)
            aad.fill(0)
            iv?.fill(0)
            ciphertext?.fill(0)
        }
    }

    private fun deleteWrapFile(fileName: String) {
        val file = File(dir, fileName)
        if (file.exists() && !file.delete()) {
            throw StoreException.DeleteFailed()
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
        } catch (_error: Exception) {
            stream?.let { atomic.failWrite(it) }
            throw StoreException.WriteFailed()
        }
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
        private const val KEY_LEN = 32
    }
}
