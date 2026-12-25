package com.offline.passgen.ui

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.offline.passgen.data.AppSettings
import com.offline.passgen.data.LocalEncryptedRepository
import com.offline.passgen.data.PasswordRecord
import com.offline.passgen.data.VaultFileRecord
import com.offline.passgen.generator.PasswordConfig
import com.offline.passgen.generator.PasswordGenerator
import com.offline.passgen.generator.PasswordStrength
import com.offline.passgen.security.ClipboardProtector
import com.offline.passgen.sync.P2pSyncEngine
import com.offline.passgen.sync.SyncCrypto
import com.offline.passgen.sync.SyncStatusState
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import java.util.UUID

data class GeneratorSessionState(
    val config: PasswordConfig = PasswordConfig(),
    val saveOnGenerate: Boolean = true,
    val noteInput: String = "",
    val currentPassword: String? = null,
    val currentRecordId: String? = null,
    val currentPasswordSaved: Boolean = false,
    val currentStrength: PasswordStrength? = null,
    val isCurrentPasswordVisible: Boolean = true,
    val searchQuery: String = "",
    val fileSearchQuery: String = "",
    val snackbarMessage: String? = null,
)

data class MainUiState(
    val session: GeneratorSessionState = GeneratorSessionState(),
    val records: List<PasswordRecord> = emptyList(),
    val filteredRecords: List<PasswordRecord> = emptyList(),
    val files: List<VaultFileRecord> = emptyList(),
    val filteredFiles: List<VaultFileRecord> = emptyList(),
    val settings: AppSettings = AppSettings(),
    val clipboardRemainingSeconds: Int? = null,
    val syncStatus: SyncStatusState = SyncStatusState(),
    val isInitialized: Boolean = false,
)

class MainViewModel(
    private val repository: LocalEncryptedRepository,
    private val generator: PasswordGenerator,
    private val clipboardProtector: ClipboardProtector,
    private val syncEngine: P2pSyncEngine?,
) : ViewModel() {

    private val sessionState = MutableStateFlow(GeneratorSessionState())
    private val initialized = MutableStateFlow(false)
    private val fallbackSyncStatus = MutableStateFlow(SyncStatusState())

    private val vaultDataFlow = combine(
        repository.records,
        repository.files,
        repository.settings,
    ) { records, files, settings ->
        Triple(records, files, settings)
    }

    val uiState: StateFlow<MainUiState> = combine(
        sessionState,
        vaultDataFlow,
        clipboardProtector.remainingSeconds,
        syncEngine?.status ?: fallbackSyncStatus,
        initialized,
    ) { session, (records, files, settings), remainingSeconds, syncStatus, isInit ->
        val query = session.searchQuery.trim()
        val filteredRecords = if (query.isEmpty()) {
            records
        } else {
            records.filter { r ->
                r.label.contains(query, ignoreCase = true) ||
                    r.charsetSummary.contains(query, ignoreCase = true)
            }
        }

        val fileQuery = session.fileSearchQuery.trim()
        val filteredFiles = if (fileQuery.isEmpty()) {
            files
        } else {
            files.filter { f ->
                f.name.contains(fileQuery, ignoreCase = true) ||
                    f.mimeType.contains(fileQuery, ignoreCase = true)
            }
        }

        MainUiState(
            session = session,
            records = records,
            filteredRecords = filteredRecords,
            files = files,
            filteredFiles = filteredFiles,
            settings = settings,
            clipboardRemainingSeconds = remainingSeconds,
            syncStatus = syncStatus,
            isInitialized = isInit,
        )
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5_000),
        initialValue = MainUiState(),
    )

    init {
        viewModelScope.launch {
            repository.initialize()
            val loadedSettings = repository.settings.value
            sessionState.value = sessionState.value.copy(
                config = loadedSettings.toPasswordConfig(),
                saveOnGenerate = loadedSettings.autoSaveEnabled,
            )
            syncEngine?.reconfigure(
                enabled = loadedSettings.syncEnabled,
                passphrase = loadedSettings.syncPassphrase,
                deviceId = loadedSettings.deviceId,
                deviceName = loadedSettings.deviceName,
            )
            initialized.value = true
        }
    }

    fun updateLength(length: Int) {
        val clamped = length.coerceIn(PasswordConfig.MIN_LENGTH, PasswordConfig.MAX_LENGTH)
        updateConfig { it.copy(length = clamped) }
    }

    fun toggleUppercase(enabled: Boolean) = updateCharsetToggle { it.copy(includeUppercase = enabled) }
    fun toggleLowercase(enabled: Boolean) = updateCharsetToggle { it.copy(includeLowercase = enabled) }
    fun toggleDigits(enabled: Boolean) = updateCharsetToggle { it.copy(includeDigits = enabled) }
    fun toggleSymbols(enabled: Boolean) = updateCharsetToggle { it.copy(includeSymbols = enabled) }
    fun toggleExcludeAmbiguous(enabled: Boolean) = updateConfig { it.copy(excludeAmbiguous = enabled) }

    private fun updateCharsetToggle(transform: (PasswordConfig) -> PasswordConfig) {
        val candidate = transform(sessionState.value.config)
        if (!candidate.hasAnyCharset()) {
            showMessage("至少保留一种字符")
            return
        }
        updateConfig { candidate }
    }

    private fun updateConfig(transform: (PasswordConfig) -> PasswordConfig) {
        val updatedConfig = transform(sessionState.value.config)
        sessionState.value = sessionState.value.copy(config = updatedConfig)
        viewModelScope.launch {
            repository.updateSettings { settings ->
                settings.copy(
                    defaultLength = updatedConfig.length,
                    includeUppercase = updatedConfig.includeUppercase,
                    includeLowercase = updatedConfig.includeLowercase,
                    includeDigits = updatedConfig.includeDigits,
                    includeSymbols = updatedConfig.includeSymbols,
                    excludeAmbiguous = updatedConfig.excludeAmbiguous,
                )
            }
        }
    }

    fun setSaveOnGenerate(enabled: Boolean) {
        sessionState.value = sessionState.value.copy(saveOnGenerate = enabled)
    }

    fun updateNoteInput(note: String) {
        if (note.length <= MAX_NOTE_LENGTH) {
            sessionState.value = sessionState.value.copy(noteInput = note)
        }
    }

    fun toggleCurrentPasswordVisibility() {
        val current = sessionState.value
        sessionState.value = current.copy(isCurrentPasswordVisible = !current.isCurrentPasswordVisible)
    }

    fun generatePassword() {
        val current = sessionState.value
        val config = current.config
        if (!config.hasAnyCharset()) {
            showMessage("请至少选择一种字符")
            return
        }

        val generated = generator.generate(config)
        val strength = generator.evaluateStrength(generated, config)
        val recordId = UUID.randomUUID().toString()
        val note = current.noteInput.trim()
        val shouldSave = current.saveOnGenerate
        val now = System.currentTimeMillis()

        val record = PasswordRecord(
            id = recordId,
            password = generated,
            label = note,
            createdAtMillis = now,
            updatedAtMillis = now,
            length = generated.length,
            entropyBits = strength.entropyBits,
            charsetSummary = config.charsetSummary(),
            deleted = false,
        )

        sessionState.value = current.copy(
            currentPassword = generated,
            currentRecordId = recordId,
            currentPasswordSaved = shouldSave,
            currentStrength = strength,
            isCurrentPasswordVisible = true,
            noteInput = if (shouldSave) "" else current.noteInput,
            snackbarMessage = if (shouldSave) "已生成并保存" else "已生成（未保存）",
        )

        if (shouldSave) {
            viewModelScope.launch {
                repository.saveRecord(record)
            }
        }
    }

    fun saveCurrentPasswordManually() {
        val current = sessionState.value
        val password = current.currentPassword ?: return
        val strength = current.currentStrength ?: generator.evaluateStrength(password, current.config)
        if (current.currentPasswordSaved) return

        val recordId = current.currentRecordId ?: UUID.randomUUID().toString()
        val now = System.currentTimeMillis()
        val record = PasswordRecord(
            id = recordId,
            password = password,
            label = current.noteInput.trim(),
            createdAtMillis = now,
            updatedAtMillis = now,
            length = password.length,
            entropyBits = strength.entropyBits,
            charsetSummary = current.config.charsetSummary(),
            deleted = false,
        )

        sessionState.value = current.copy(
            currentRecordId = recordId,
            currentPasswordSaved = true,
            noteInput = "",
            snackbarMessage = "已保存到本地",
        )
        viewModelScope.launch {
            repository.saveRecord(record)
        }
    }

    fun revokeCurrentSavedPassword() {
        val current = sessionState.value
        val recordId = current.currentRecordId ?: return
        if (!current.currentPasswordSaved) return

        sessionState.value = current.copy(
            currentPasswordSaved = false,
            snackbarMessage = "已撤销保存",
        )
        viewModelScope.launch {
            repository.deleteRecord(recordId)
        }
    }

    fun destroyEphemeralPassword() {
        sessionState.value = sessionState.value.copy(
            currentPassword = null,
            currentRecordId = null,
            currentPasswordSaved = false,
            currentStrength = null,
        )
    }

    fun copyPassword(password: String) {
        val timeout = repository.settings.value.clipboardAutoClearSeconds
        clipboardProtector.copySensitive(password, timeout)
        showMessage("已复制，${timeout}秒后自动清空")
    }

    fun clearClipboardNow() {
        clipboardProtector.clearNow()
        showMessage("剪贴板已清空")
    }

    fun verifyClipboardOnResume() {
        clipboardProtector.verifyPendingExpiration()
    }

    fun updateSearchQuery(query: String) {
        sessionState.value = sessionState.value.copy(searchQuery = query)
    }

    fun updateFileSearchQuery(query: String) {
        sessionState.value = sessionState.value.copy(fileSearchQuery = query)
    }

    fun updateRecordLabel(id: String, label: String) {
        viewModelScope.launch {
            repository.updateRecordLabel(id, label.take(MAX_NOTE_LENGTH))
            showMessage("已更新")
        }
    }

    fun addManualPassword(label: String, password: String) {
        val cleanPwd = password
        if (cleanPwd.isEmpty()) {
            showMessage("密码不能为空")
            return
        }
        val now = System.currentTimeMillis()
        val strength = generator.evaluateStrength(cleanPwd, null)
        val record = PasswordRecord(
            id = UUID.randomUUID().toString(),
            password = cleanPwd,
            label = label.trim().take(MAX_NOTE_LENGTH),
            createdAtMillis = now,
            updatedAtMillis = now,
            length = cleanPwd.length,
            entropyBits = strength.entropyBits,
            charsetSummary = summarizePasswordContent(cleanPwd),
            deleted = false,
        )
        viewModelScope.launch {
            repository.saveRecord(record)
            showMessage("已存入保险箱")
        }
    }

    fun updateRecord(id: String, label: String, password: String) {
        if (password.isEmpty()) {
            showMessage("密码不能为空")
            return
        }
        val strength = generator.evaluateStrength(password, null)
        viewModelScope.launch {
            repository.updateRecord(
                id = id,
                newLabel = label.take(MAX_NOTE_LENGTH),
                newPassword = password,
                entropyBits = strength.entropyBits,
                charsetSummary = summarizePasswordContent(password),
            )
            showMessage("已更新")
        }
    }

    fun generateQuickPassword(): String = generator.generate(sessionState.value.config)

    private fun summarizePasswordContent(password: String): String {
        val parts = buildList {
            if (password.any { it in 'A'..'Z' }) add("大写")
            if (password.any { it in 'a'..'z' }) add("小写")
            if (password.any { it in '0'..'9' }) add("数字")
            if (password.any { it !in 'A'..'Z' && it !in 'a'..'z' && it !in '0'..'9' }) add("符号")
        }
        return parts.joinToString("·").ifEmpty { "自定义" }
    }

    fun deleteRecord(id: String) {
        viewModelScope.launch {
            repository.deleteRecord(id)
            val current = sessionState.value
            if (current.currentRecordId == id) {
                sessionState.value = current.copy(currentPasswordSaved = false)
            }
            showMessage("已删除")
        }
    }

    fun clearAllRecords() {
        viewModelScope.launch {
            repository.clearAllRecords()
            sessionState.value = sessionState.value.copy(currentPasswordSaved = false)
            showMessage("已清空记录")
        }
    }

    // --- Encrypted File Vault Actions ---

    fun importFile(name: String, mimeType: String, bytes: ByteArray) {
        viewModelScope.launch {
            runCatching {
                repository.importFile(name, mimeType, bytes)
            }.onSuccess {
                showMessage("已加密存入：${it.name}")
            }.onFailure { err ->
                showMessage(err.message ?: "导入失败")
            }
        }
    }

    suspend fun readVaultFileBytes(id: String): ByteArray? = repository.readFileBytes(id)

    fun renameFile(id: String, newName: String) {
        viewModelScope.launch {
            repository.renameFile(id, newName.take(96))
            showMessage("已重命名")
        }
    }

    fun deleteFile(id: String) {
        viewModelScope.launch {
            repository.deleteFile(id)
            showMessage("文件已移除")
        }
    }

    // --- LAN P2P Sync Actions ---

    fun updateSyncConfig(enabled: Boolean, passphrase: String, deviceName: String) {
        val cleanPass = passphrase.trim()
        if (enabled && cleanPass.length < 4) {
            showMessage("同步口令至少需要 4 位")
            return
        }
        val cleanName = deviceName.trim().ifBlank { repository.settings.value.deviceName }
        viewModelScope.launch {
            repository.updateSettings {
                it.copy(
                    syncEnabled = enabled,
                    syncPassphrase = cleanPass,
                    deviceName = cleanName,
                )
            }
            val current = repository.settings.value
            syncEngine?.reconfigure(
                enabled = current.syncEnabled,
                passphrase = current.syncPassphrase,
                deviceId = current.deviceId,
                deviceName = current.deviceName,
            )
            showMessage(if (enabled) "局域网同步已开启" else "局域网同步已关闭")
        }
    }

    fun generateRandomSyncPassphrase(): String = SyncCrypto.generatePairingPassphrase()

    fun triggerManualSync() {
        syncEngine?.triggerImmediateSync()
        showMessage("正在局域网搜索并同步...")
    }

    // --- Security Preferences ---

    fun updateDefaultAutoSave(enabled: Boolean) {
        sessionState.value = sessionState.value.copy(saveOnGenerate = enabled)
        viewModelScope.launch {
            repository.updateSettings { it.copy(autoSaveEnabled = enabled) }
        }
    }

    fun updateClipboardAutoClearSeconds(seconds: Int) {
        viewModelScope.launch {
            repository.updateSettings { it.copy(clipboardAutoClearSeconds = seconds) }
        }
    }

    fun updateClearClipboardOnExit(enabled: Boolean) {
        viewModelScope.launch {
            repository.updateSettings { it.copy(clearClipboardOnExit = enabled) }
        }
    }

    fun updateMaskPasswordsInHistory(enabled: Boolean) {
        viewModelScope.launch {
            repository.updateSettings { it.copy(maskPasswordsInHistory = enabled) }
        }
    }

    fun updatePreventScreenshots(enabled: Boolean) {
        viewModelScope.launch {
            repository.updateSettings { it.copy(preventScreenshots = enabled) }
        }
    }

    fun notifyMessage(msg: String) = showMessage(msg)

    fun consumeSnackbar() {
        sessionState.value = sessionState.value.copy(snackbarMessage = null)
    }

    private fun showMessage(msg: String) {
        sessionState.value = sessionState.value.copy(snackbarMessage = msg)
    }

    companion object {
        const val MAX_NOTE_LENGTH = 48

        fun factory(
            repository: LocalEncryptedRepository,
            generator: PasswordGenerator,
            clipboardProtector: ClipboardProtector,
            syncEngine: P2pSyncEngine?,
        ): ViewModelProvider.Factory = object : ViewModelProvider.Factory {
            @Suppress("UNCHECKED_CAST")
            override fun <T : ViewModel> create(modelClass: Class<T>): T {
                return MainViewModel(repository, generator, clipboardProtector, syncEngine) as T
            }
        }
    }
}
