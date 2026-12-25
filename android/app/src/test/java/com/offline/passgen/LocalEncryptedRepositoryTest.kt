package com.offline.passgen

import com.offline.passgen.crypto.VaultCipher
import com.offline.passgen.data.LocalEncryptedRepository
import com.offline.passgen.data.PasswordRecord
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class LocalEncryptedRepositoryTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private class JvmAesGcmCipher : VaultCipher {
        private val secretKey: SecretKey = KeyGenerator.getInstance("AES").apply {
            init(256, SecureRandom())
        }.generateKey()

        override fun encrypt(plaintext: ByteArray): ByteArray {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, secretKey)
            val iv = cipher.iv
            val encrypted = cipher.doFinal(plaintext)
            return byteArrayOf(1, iv.size.toByte()) + iv + encrypted
        }

        override fun decrypt(ciphertext: ByteArray): ByteArray {
            val ivLen = ciphertext[1].toInt() and 0xFF
            val iv = ciphertext.copyOfRange(2, 2 + ivLen)
            val encrypted = ciphertext.copyOfRange(2 + ivLen, ciphertext.size)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(128, iv))
            return cipher.doFinal(encrypted)
        }
    }

    @Test
    fun `encrypts vault on disk and restores records across restarts`() = runTest {
        val dir = tempFolder.newFolder("vault_test")
        val cipher = JvmAesGcmCipher()
        val repo = LocalEncryptedRepository(dir, cipher)
        repo.initialize()

        val secretPassword = "S3cur3#UniquePassword!99"
        val secretLabel = "银行网银"
        val record = PasswordRecord(
            id = "rec-1",
            password = secretPassword,
            label = secretLabel,
            createdAtMillis = 1_700_000_000_000L,
            length = secretPassword.length,
            entropyBits = 135.0,
            charsetSummary = "大写·小写·数字·符号",
        )
        repo.saveRecord(record)

        // Verify plaintext never appears in the on-disk file.
        val rawFile = File(dir, "vault.enc")
        assertTrue(rawFile.exists())
        val rawString = rawFile.readBytes().decodeToString()
        assertFalse("Plaintext password leaked to disk", rawString.contains(secretPassword))
        assertFalse("Plaintext label leaked to disk", rawString.contains(secretLabel))

        // Verify fresh instance decrypts identical record.
        val reopenedRepo = LocalEncryptedRepository(dir, cipher)
        reopenedRepo.initialize()
        assertEquals(1, reopenedRepo.records.value.size)
        assertEquals(secretPassword, reopenedRepo.records.value.first().password)
        assertEquals(secretLabel, reopenedRepo.records.value.first().label)
    }

    @Test
    fun `supports update label delete and clear all`() = runTest {
        val dir = tempFolder.newFolder("vault_crud")
        val repo = LocalEncryptedRepository(dir, JvmAesGcmCipher())
        repo.initialize()

        repo.saveRecord(
            PasswordRecord(
                id = "1",
                password = "Abc123!@#456",
                label = "旧备注",
                createdAtMillis = 100L,
                length = 12,
                entropyBits = 75.0,
                charsetSummary = "大写·小写·数字·符号",
            ),
        )
        repo.saveRecord(
            PasswordRecord(
                id = "2",
                password = "Xyz789\$%^012",
                label = "邮箱",
                createdAtMillis = 200L,
                length = 12,
                entropyBits = 75.0,
                charsetSummary = "大写·小写·数字·符号",
            ),
        )

        repo.updateRecordLabel("1", "新备注")
        assertEquals("新备注", repo.records.value.first { it.id == "1" }.label)

        repo.deleteRecord("2")
        assertEquals(1, repo.records.value.size)

        repo.clearAllRecords()
        assertTrue(repo.records.value.isEmpty())
    }
}
