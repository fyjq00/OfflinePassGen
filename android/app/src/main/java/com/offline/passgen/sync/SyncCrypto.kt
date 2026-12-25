package com.offline.passgen.sync

import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/**
 * Cross-platform E2E encryption primitives for PassVaultSync v1.
 * Must stay byte-for-byte compatible with the Windows Go implementation.
 */
object SyncCrypto {

    private const val PBKDF2_SALT = "OfflinePassGen.SyncKey.v1"
    private const val PBKDF2_ITERATIONS = 100_000
    private const val KEY_BITS = 256
    private const val GCM_IV_BYTES = 12
    private const val GCM_TAG_BITS = 128
    private const val MAX_FRAME_BYTES = 32 * 1024 * 1024 // 32 MB

    const val FRAME_TYPE_JSON: Byte = 1
    const val FRAME_TYPE_FILE_BLOB: Byte = 2

    private val secureRandom = SecureRandom()

    fun deriveSyncKey(passphrase: String): ByteArray {
        val spec = PBEKeySpec(
            passphrase.trim().toCharArray(),
            PBKDF2_SALT.encodeToByteArray(),
            PBKDF2_ITERATIONS,
            KEY_BITS,
        )
        return try {
            SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                .generateSecret(spec)
                .encoded
        } finally {
            spec.clearPassword()
        }
    }

    fun computeGroupId(syncKey: ByteArray): String {
        val md = MessageDigest.getInstance("SHA-256")
        md.update("group:".encodeToByteArray())
        md.update(syncKey)
        return md.digest().joinToString("") { "%02x".format(it) }.take(16)
    }

    fun generatePairingPassphrase(): String {
        val alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
        return (1..4).joinToString("-") {
            CharArray(4) { alphabet[secureRandom.nextInt(alphabet.length)] }.concatToString()
        }
    }

    fun encryptBytes(syncKey: ByteArray, plaintext: ByteArray): ByteArray {
        val iv = ByteArray(GCM_IV_BYTES).also { secureRandom.nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(syncKey, "AES"), GCMParameterSpec(GCM_TAG_BITS, iv))
        val ciphertext = cipher.doFinal(plaintext)
        val out = ByteArray(GCM_IV_BYTES + ciphertext.size)
        System.arraycopy(iv, 0, out, 0, GCM_IV_BYTES)
        System.arraycopy(ciphertext, 0, out, GCM_IV_BYTES, ciphertext.size)
        return out
    }

    fun decryptBytes(syncKey: ByteArray, ivAndCiphertext: ByteArray): ByteArray {
        if (ivAndCiphertext.size <= GCM_IV_BYTES + 16) {
            throw IOException("Encrypted frame too short")
        }
        val iv = ivAndCiphertext.copyOfRange(0, GCM_IV_BYTES)
        val ciphertext = ivAndCiphertext.copyOfRange(GCM_IV_BYTES, ivAndCiphertext.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(syncKey, "AES"), GCMParameterSpec(GCM_TAG_BITS, iv))
        return cipher.doFinal(ciphertext)
    }

    fun writeEncryptedFrame(out: DataOutputStream, syncKey: ByteArray, frameType: Byte, body: ByteArray) {
        val payload = ByteArray(1 + body.size)
        payload[0] = frameType
        System.arraycopy(body, 0, payload, 1, body.size)
        val encrypted = encryptBytes(syncKey, payload)
        out.writeInt(encrypted.size)
        out.write(encrypted)
        out.flush()
    }

    fun readEncryptedFrame(input: DataInputStream, syncKey: ByteArray): Pair<Byte, ByteArray> {
        val len = input.readInt()
        if (len <= GCM_IV_BYTES + 16 || len > MAX_FRAME_BYTES) {
            throw IOException("Invalid encrypted frame size: $len")
        }
        val encrypted = ByteArray(len)
        input.readFully(encrypted)
        val payload = decryptBytes(syncKey, encrypted)
        if (payload.isEmpty()) throw IOException("Empty decrypted frame")
        val frameType = payload[0]
        val body = payload.copyOfRange(1, payload.size)
        return frameType to body
    }

    fun encodeFileBlobBody(fileId: String, fileBytes: ByteArray): ByteArray {
        val idBytes = fileId.encodeToByteArray()
        val out = ByteArray(4 + idBytes.size + fileBytes.size)
        out[0] = ((idBytes.size ushr 24) and 0xFF).toByte()
        out[1] = ((idBytes.size ushr 16) and 0xFF).toByte()
        out[2] = ((idBytes.size ushr 8) and 0xFF).toByte()
        out[3] = (idBytes.size and 0xFF).toByte()
        System.arraycopy(idBytes, 0, out, 4, idBytes.size)
        System.arraycopy(fileBytes, 0, out, 4 + idBytes.size, fileBytes.size)
        return out
    }

    fun decodeFileBlobBody(body: ByteArray): Pair<String, ByteArray> {
        if (body.size < 4) throw IOException("Malformed file blob frame")
        val idLen = ((body[0].toInt() and 0xFF) shl 24) or
            ((body[1].toInt() and 0xFF) shl 16) or
            ((body[2].toInt() and 0xFF) shl 8) or
            (body[3].toInt() and 0xFF)
        if (idLen <= 0 || 4 + idLen > body.size) throw IOException("Invalid file id length: $idLen")
        val id = body.copyOfRange(4, 4 + idLen).decodeToString()
        val fileBytes = body.copyOfRange(4 + idLen, body.size)
        return id to fileBytes
    }
}
