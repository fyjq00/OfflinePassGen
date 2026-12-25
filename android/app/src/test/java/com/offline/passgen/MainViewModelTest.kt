package com.offline.passgen

import com.offline.passgen.crypto.VaultCipher
import com.offline.passgen.data.LocalEncryptedRepository
import com.offline.passgen.generator.PasswordGenerator
import com.offline.passgen.security.ClipboardProtector
import com.offline.passgen.ui.MainViewModel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

@OptIn(ExperimentalCoroutinesApi::class)
class MainViewModelTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private val testDispatcher = StandardTestDispatcher()

    private class FakeClipboardProtector : ClipboardProtector {
        private val _remainingSeconds = MutableStateFlow<Int?>(null)
        override val remainingSeconds: StateFlow<Int?> = _remainingSeconds

        var lastCopiedSecret: String? = null
        var lastTimeoutSeconds: Int? = null
        var clearCount: Int = 0
        var verifyCount: Int = 0

        override fun copySensitive(secret: String, autoClearSeconds: Int) {
            lastCopiedSecret = secret
            lastTimeoutSeconds = autoClearSeconds
            _remainingSeconds.value = autoClearSeconds
        }

        override fun clearNow() {
            clearCount++
            _remainingSeconds.value = null
        }

        override fun clearIfActive() {
            if (_remainingSeconds.value != null) {
                clearNow()
            }
        }

        override fun verifyPendingExpiration() {
            verifyCount++
        }
    }

    private class PassThroughTestCipher : VaultCipher {
        override fun encrypt(plaintext: ByteArray): ByteArray = plaintext.reversedArray()
        override fun decrypt(ciphertext: ByteArray): ByteArray = ciphertext.reversedArray()
    }

    @Before
    fun setUp() {
        Dispatchers.setMain(testDispatcher)
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
    }

    @Test
    fun `saves generated password by default and skips saving when toggled off`() = runTest(testDispatcher) {
        val repo = LocalEncryptedRepository(
            storageDir = tempFolder.newFolder("vm_test"),
            cipher = PassThroughTestCipher(),
            ioDispatcher = testDispatcher,
        )
        val clipboard = FakeClipboardProtector()
        val vm = MainViewModel(repo, PasswordGenerator(), clipboard, null)
        val collectJob = backgroundScope.launch { vm.uiState.collect {} }
        advanceUntilIdle()

        assertTrue(vm.uiState.value.session.saveOnGenerate)

        vm.updateNoteInput("主账号")
        vm.generatePassword()
        advanceUntilIdle()

        assertEquals(1, repo.records.value.size)
        assertEquals("主账号", repo.records.value.first().label)
        assertNotNull(vm.uiState.value.session.currentPassword)

        vm.setSaveOnGenerate(false)
        vm.generatePassword()
        advanceUntilIdle()

        assertEquals(1, repo.records.value.size)
        assertFalse(vm.uiState.value.session.currentPasswordSaved)

        vm.saveCurrentPasswordManually()
        advanceUntilIdle()
        assertEquals(2, repo.records.value.size)
        assertTrue(vm.uiState.value.session.currentPasswordSaved)

        vm.revokeCurrentSavedPassword()
        advanceUntilIdle()
        assertEquals(1, repo.records.value.size)
        assertFalse(vm.uiState.value.session.currentPasswordSaved)

        collectJob.cancel()
    }

    @Test
    fun `copy uses sensitive clipboard protector and clearNow wipes immediately`() = runTest(testDispatcher) {
        val repo = LocalEncryptedRepository(
            storageDir = tempFolder.newFolder("vm_clip"),
            cipher = PassThroughTestCipher(),
            ioDispatcher = testDispatcher,
        )
        val clipboard = FakeClipboardProtector()
        val vm = MainViewModel(repo, PasswordGenerator(), clipboard, null)
        val collectJob = backgroundScope.launch { vm.uiState.collect {} }
        advanceUntilIdle()

        vm.copyPassword("T3st!Pass@123456")
        assertEquals("T3st!Pass@123456", clipboard.lastCopiedSecret)
        assertEquals(30, clipboard.lastTimeoutSeconds)

        vm.verifyClipboardOnResume()
        assertEquals(1, clipboard.verifyCount)

        vm.clearClipboardNow()
        assertEquals(1, clipboard.clearCount)
        assertFalse(clipboard.remainingSeconds.value != null)

        assertTrue(vm.uiState.value.settings.preventScreenshots)
        vm.updatePreventScreenshots(false)
        advanceUntilIdle()
        assertFalse(vm.uiState.value.settings.preventScreenshots)

        vm.addManualPassword("Steam 账号", "MyCustom#Pass2026")
        advanceUntilIdle()
        assertEquals(1, repo.records.value.size)
        val added = repo.records.value.first()
        assertEquals("Steam 账号", added.label)
        assertEquals("MyCustom#Pass2026", added.password)

        vm.updateRecord(added.id, "Steam 主号", "Updated!Pass999")
        advanceUntilIdle()
        assertEquals("Steam 主号", repo.records.value.first().label)
        assertEquals("Updated!Pass999", repo.records.value.first().password)

        collectJob.cancel()
    }
}
