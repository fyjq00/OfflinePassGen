package com.offline.passgen

import android.app.Application
import android.os.Build
import com.offline.passgen.crypto.AndroidKeystoreVaultCipher
import com.offline.passgen.data.LocalEncryptedRepository
import com.offline.passgen.generator.PasswordGenerator
import com.offline.passgen.security.SecureClipboardManager
import com.offline.passgen.sync.P2pSyncEngine
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob

class OfflinePassGenApplication : Application() {

    private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    val repository: LocalEncryptedRepository by lazy {
        LocalEncryptedRepository(
            storageDir = filesDir,
            cipher = AndroidKeystoreVaultCipher(),
            defaultDeviceName = Build.MODEL?.takeIf { it.isNotBlank() } ?: "Android",
        )
    }

    val passwordGenerator: PasswordGenerator by lazy {
        PasswordGenerator()
    }

    val clipboardManager: SecureClipboardManager by lazy {
        SecureClipboardManager(
            context = applicationContext,
            scope = appScope,
        )
    }

    val syncEngine: P2pSyncEngine by lazy {
        P2pSyncEngine(
            context = applicationContext,
            repository = repository,
            scope = appScope,
            platform = "android",
        )
    }
}
