package com.offline.passgen.crypto

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

interface VaultCipher {
    fun encrypt(plaintext: ByteArray): ByteArray
    fun decrypt(ciphertext: ByteArray): ByteArray
}

/**
 * Hardware-backed (where available) AES-256-GCM cipher managed by Android Keystore.
 * Raw key material never leaves the Android Keystore security boundary.
 */
class AndroidKeystoreVaultCipher(
    private val keyAlias: String = DEFAULT_KEY_ALIAS,
) : VaultCipher {

    override fun encrypt(plaintext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateSecretKey())
        val iv = cipher.iv
        require(iv.size in 1..255) { "Unexpected IV length: ${iv.size}" }
        val encrypted = cipher.doFinal(plaintext)

        val output = ByteArray(2 + iv.size + encrypted.size)
        output[0] = FORMAT_VERSION
        output[1] = iv.size.toByte()
        System.arraycopy(iv, 0, output, 2, iv.size)
        System.arraycopy(encrypted, 0, output, 2 + iv.size, encrypted.size)
        return output
    }

    override fun decrypt(ciphertext: ByteArray): ByteArray {
        require(ciphertext.size > 3) { "Corrupted encrypted payload" }
        val version = ciphertext[0]
        require(version == FORMAT_VERSION) { "Unsupported vault format version: $version" }

        val ivLength = ciphertext[1].toInt() and 0xFF
        require(ivLength in 12..32 && ciphertext.size > 2 + ivLength) {
            "Invalid IV length in encrypted payload"
        }

        val iv = ciphertext.copyOfRange(2, 2 + ivLength)
        val encrypted = ciphertext.copyOfRange(2 + ivLength, ciphertext.size)

        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, getOrCreateSecretKey(), GCMParameterSpec(GCM_TAG_BITS, iv))
        return cipher.doFinal(encrypted)
    }

    private fun getOrCreateSecretKey(): SecretKey {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val existingKey = keyStore.getKey(keyAlias, null) as? SecretKey
        if (existingKey != null) {
            return existingKey
        }

        val keyGenerator = KeyGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_AES,
            ANDROID_KEYSTORE,
        )
        val spec = KeyGenParameterSpec.Builder(
            keyAlias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(AES_KEY_BITS)
            .setRandomizedEncryptionRequired(true)
            .build()

        keyGenerator.init(spec)
        return keyGenerator.generateKey()
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val DEFAULT_KEY_ALIAS = "offline_passgen_vault_master_key_v1"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val AES_KEY_BITS = 256
        private const val GCM_TAG_BITS = 128
        private const val FORMAT_VERSION: Byte = 1
    }
}
