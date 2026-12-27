package com.offline.passgen

import com.offline.passgen.crypto.VaultCipher
import com.offline.passgen.data.LocalEncryptedRepository
import com.offline.passgen.data.PasswordRecord
import com.offline.passgen.sync.LanNetworkGuard
import com.offline.passgen.sync.P2pSyncEngine
import com.offline.passgen.sync.SyncCrypto
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.net.InetAddress
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class P2pSyncAndFileVaultTest {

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
    fun `lan network guard permits private LAN IPs and blocks public internet IPs`() {
        assertTrue(LanNetworkGuard.isPrivateLanAddress(InetAddress.getByName("192.168.1.42")))
        assertTrue(LanNetworkGuard.isPrivateLanAddress(InetAddress.getByName("10.0.0.5")))
        assertTrue(LanNetworkGuard.isPrivateLanAddress(InetAddress.getByName("172.16.20.1")))
        assertTrue(LanNetworkGuard.isPrivateLanAddress(InetAddress.getByName("127.0.0.1")))

        assertFalse(LanNetworkGuard.isPrivateLanAddress(InetAddress.getByName("8.8.8.8")))
        assertFalse(LanNetworkGuard.isPrivateLanAddress(InetAddress.getByName("1.1.1.1")))
        assertFalse(LanNetworkGuard.isPrivateLanAddress(InetAddress.getByName("142.250.190.78")))
    }

    @Test
    fun `encrypts vaulted files on disk and syncs passwords files and deletions over E2E P2P TCP`() = runBlocking {
        val dirA = tempFolder.newFolder("peer_a")
        val dirB = tempFolder.newFolder("peer_b")
        val dirWrong = tempFolder.newFolder("peer_wrong")

        val repoA = LocalEncryptedRepository(dirA, JvmAesGcmCipher(), Dispatchers.IO, "PhoneA")
        val repoB = LocalEncryptedRepository(dirB, JvmAesGcmCipher(), Dispatchers.IO, "WinB")
        val repoWrong = LocalEncryptedRepository(dirWrong, JvmAesGcmCipher(), Dispatchers.IO, "Intruder")
        repoA.initialize()
        repoB.initialize()
        repoWrong.initialize()

        // Peer A adds a password and an encrypted secret file
        val secretFileBytes = "TOP-SECRET-RECOVERY-CODES-987654321".encodeToByteArray()
        val fileA = repoA.importFile("recovery.txt", "text/plain", secretFileBytes)
        val rawEncFile = File(File(dirA, "vault_files"), "${fileA.id}.enc")
        assertTrue(rawEncFile.exists())
        assertFalse(rawEncFile.readBytes().decodeToString().contains("TOP-SECRET-RECOVERY-CODES"))

        repoA.saveRecord(
            PasswordRecord("pwd-a", "A#StrongPass99!", "邮箱", 1_000L, 1_000L, 15, 95.0, "大写·小写·数字·符号"),
        )

        // Peer B adds a different password
        repoB.saveRecord(
            PasswordRecord("pwd-b", "B\$StrongPass88!", "银行", 2_000L, 2_000L, 15, 95.0, "大写·小写·数字·符号"),
        )

        val scopeA = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val scopeB = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val scopeWrong = CoroutineScope(SupervisorJob() + Dispatchers.IO)

        val engineA = P2pSyncEngine(null, repoA, scopeA, "android", discoveryPort = 0, preferredTcpPort = 0)
        val engineB = P2pSyncEngine(null, repoB, scopeB, "windows", discoveryPort = 0, preferredTcpPort = 0)
        val engineWrong = P2pSyncEngine(null, repoWrong, scopeWrong, "android", discoveryPort = 0, preferredTcpPort = 0)

        try {
            val sharedSecret = "SYNC-TEST-2026-KEY"
            engineA.reconfigure(true, sharedSecret, "dev-a", "PhoneA")
            engineB.reconfigure(true, sharedSecret, "dev-b", "WinB")
            engineWrong.reconfigure(true, "DIFFERENT-WRONG-KEY", "dev-wrong", "Intruder")

            val portB = engineB.status.value.listenPort
            assertTrue("Server port should be bound", portB > 0)

            // Wrong key peer must be rejected by AES-GCM authentication
            val wrongResult = engineWrong.syncWithAddress("127.0.0.1", portB)
            assertFalse("Peer with wrong passphrase must fail GCM auth", wrongResult)
            assertTrue(repoWrong.records.value.isEmpty())

            // Valid peer A syncs bidirectionally with Peer B
            val syncOk = engineA.syncWithAddress("127.0.0.1", portB)
            assertTrue("Valid E2E P2P sync should succeed", syncOk)

            // Both peers now have both passwords and the encrypted file
            assertEquals(2, repoA.records.value.size)
            assertEquals(2, repoB.records.value.size)
            assertEquals(1, repoB.files.value.size)
            assertEquals("recovery.txt", repoB.files.value.first().name)
            assertArrayEquals(secretFileBytes, repoB.readFileBytes(fileA.id))
            assertEquals(repoA.computeStateHash(), repoB.computeStateHash())

            // Delete password and file on Peer A -> sync propagates tombstones to Peer B
            repoA.deleteRecord("pwd-b")
            repoA.deleteFile(fileA.id)

            val syncDeleteOk = engineA.syncWithAddress("127.0.0.1", portB)
            assertTrue(syncDeleteOk)
            assertEquals(1, repoB.records.value.size)
            assertEquals("pwd-a", repoB.records.value.first().id)
            assertTrue(repoB.files.value.isEmpty())
            assertEquals(repoA.computeStateHash(), repoB.computeStateHash())
        } finally {
            engineA.stop()
            engineB.stop()
            engineWrong.stop()
            scopeA.cancel()
            scopeB.cancel()
            scopeWrong.cancel()
        }
    }

    @Test
    fun `deterministic PBKDF2 key and group ID match cross-platform vector`() {
        val key = SyncCrypto.deriveSyncKey("TEST-SYNC-1234")
        assertEquals(32, key.size)
        val groupId = SyncCrypto.computeGroupId(key)
        assertEquals("2dc9bb368ff3d6f0", groupId)
        assertArrayEquals(key, SyncCrypto.deriveSyncKey("TEST-SYNC-1234"))
    }

    @Test
    fun `live interop sync with external Go peer when configured`() = runBlocking {
        val portStr = System.getenv("GO_PEER_PORT") ?: return@runBlocking
        val goPort = portStr.toInt()
        val dir = tempFolder.newFolder("kotlin_interop")
        val repo = LocalEncryptedRepository(dir, JvmAesGcmCipher(), Dispatchers.IO, "AndroidTest")
        repo.initialize()

        val androidFileBytes = "ANDROID-TO-WINDOWS-FILE-2026".encodeToByteArray()
        repo.importFile("from_android.txt", "text/plain", androidFileBytes)
        repo.saveRecord(
            PasswordRecord("and-rec-1", "And#Pass999!", "来自安卓", 5_000L, 5_000L, 12, 75.0, "大写·小写·数字·符号"),
        )

        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val engine = P2pSyncEngine(null, repo, scope, "android", discoveryPort = 0, preferredTcpPort = 0)
        try {
            engine.reconfigure(true, "INTEROP-SECRET-2026", "android-interop", "AndroidTest")
            val ok = engine.syncWithAddress("127.0.0.1", goPort)
            assertTrue("Live Kotlin <-> Go TCP sync failed: ${engine.status.value.lastSyncSummary}", ok)
            assertTrue(
                "Expected Windows password synced into Android",
                repo.records.value.any { it.id == "win-rec-1" && it.password == "Win#Pass888!" },
            )
            assertTrue(
                "Expected Windows file synced into Android",
                repo.files.value.any { it.name == "from_windows.txt" },
            )
            val winFile = repo.files.value.first { it.name == "from_windows.txt" }
            assertEquals("WINDOWS-TO-ANDROID-FILE-2026", repo.readFileBytes(winFile.id)?.decodeToString())
        } finally {
            engine.stop()
            scope.cancel()
        }
    }
}
