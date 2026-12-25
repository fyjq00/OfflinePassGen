package com.offline.passgen.data

import com.offline.passgen.crypto.VaultCipher
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import java.io.FileOutputStream
import java.security.MessageDigest
import java.util.UUID

/**
 * Local-only encrypted repository storing password records, vaulted files, and preferences
 * inside the app's private directory using AES-256-GCM.
 *
 * Uses soft-delete tombstones so deletions propagate cleanly across LAN P2P peers.
 */
class LocalEncryptedRepository(
    private val storageDir: File,
    private val cipher: VaultCipher,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val defaultDeviceName: String = "Android",
) {
    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
    }

    private val mutex = Mutex()
    private val vaultFile = File(storageDir, VAULT_FILE_NAME)
    private val settingsFile = File(storageDir, SETTINGS_FILE_NAME)
    private val vaultFilesDir = File(storageDir, VAULT_FILES_DIR)

    // Full internal state including tombstones (for P2P sync).
    private var allRecords: List<PasswordRecord> = emptyList()
    private var allFiles: List<VaultFileRecord> = emptyList()

    // Visible active (non-deleted) records exposed to the UI.
    private val _records = MutableStateFlow<List<PasswordRecord>>(emptyList())
    val records: StateFlow<List<PasswordRecord>> = _records.asStateFlow()

    private val _files = MutableStateFlow<List<VaultFileRecord>>(emptyList())
    val files: StateFlow<List<VaultFileRecord>> = _files.asStateFlow()

    private val _settings = MutableStateFlow(AppSettings(deviceName = defaultDeviceName))
    val settings: StateFlow<AppSettings> = _settings.asStateFlow()

    private val _localMutations = MutableSharedFlow<Long>(extraBufferCapacity = 16)
    val localMutations: SharedFlow<Long> = _localMutations.asSharedFlow()

    suspend fun initialize() = withContext(ioDispatcher) {
        mutex.withLock {
            ensureDirs()
            val payload = readVaultInternal()
            allRecords = payload.records
            allFiles = payload.files
            publishVisibleStateLocked()

            val loaded = readSettingsInternal()
            val normalized = if (loaded.deviceName == "Android" && defaultDeviceName != "Android") {
                loaded.copy(deviceName = defaultDeviceName)
            } else {
                loaded
            }
            if (!settingsFile.exists() || normalized != loaded) {
                writeSettingsInternal(normalized)
            }
            _settings.value = normalized
        }
    }

    suspend fun saveRecord(record: PasswordRecord) = withContext(ioDispatcher) {
        val now = System.currentTimeMillis()
        val stamped = record.copy(
            updatedAtMillis = maxOf(record.updatedAtMillis, now),
            deleted = false,
        )
        mutex.withLock {
            allRecords = listOf(stamped) + allRecords.filterNot { it.id == stamped.id }
            persistVaultLocked()
        }
        _localMutations.tryEmit(now)
    }

    suspend fun updateRecordLabel(id: String, newLabel: String) = withContext(ioDispatcher) {
        val now = System.currentTimeMillis()
        val trimmed = newLabel.trim()
        var changed = false
        mutex.withLock {
            allRecords = allRecords.map { record ->
                if (record.id == id && !record.deleted) {
                    changed = true
                    record.copy(label = trimmed, updatedAtMillis = now)
                } else {
                    record
                }
            }
            if (changed) persistVaultLocked()
        }
        if (changed) _localMutations.tryEmit(now)
    }

    suspend fun updateRecord(
        id: String,
        newLabel: String,
        newPassword: String,
        entropyBits: Double,
        charsetSummary: String,
    ) = withContext(ioDispatcher) {
        val now = System.currentTimeMillis()
        val trimmedLabel = newLabel.trim()
        var changed = false
        mutex.withLock {
            allRecords = allRecords.map { record ->
                if (record.id == id && !record.deleted) {
                    changed = true
                    record.copy(
                        label = trimmedLabel,
                        password = newPassword,
                        length = newPassword.length,
                        entropyBits = entropyBits,
                        charsetSummary = charsetSummary,
                        updatedAtMillis = now,
                    )
                } else {
                    record
                }
            }
            if (changed) persistVaultLocked()
        }
        if (changed) _localMutations.tryEmit(now)
    }

    suspend fun deleteRecord(id: String) = withContext(ioDispatcher) {
        val now = System.currentTimeMillis()
        var changed = false
        mutex.withLock {
            allRecords = allRecords.map { record ->
                if (record.id == id && !record.deleted) {
                    changed = true
                    // Clear sensitive password value on tombstone while keeping sync ID + timestamp.
                    record.copy(
                        password = "",
                        label = "",
                        updatedAtMillis = now,
                        deleted = true,
                    )
                } else {
                    record
                }
            }
            if (changed) persistVaultLocked()
        }
        if (changed) _localMutations.tryEmit(now)
    }

    suspend fun clearAllRecords() = withContext(ioDispatcher) {
        val now = System.currentTimeMillis()
        var changed = false
        mutex.withLock {
            allRecords = allRecords.map { record ->
                if (!record.deleted) {
                    changed = true
                    record.copy(password = "", label = "", updatedAtMillis = now, deleted = true)
                } else {
                    record
                }
            }
            if (changed) persistVaultLocked()
        }
        if (changed) _localMutations.tryEmit(now)
    }

    suspend fun importFile(
        name: String,
        mimeType: String,
        plainBytes: ByteArray,
    ): VaultFileRecord = withContext(ioDispatcher) {
        require(plainBytes.size <= MAX_VAULT_FILE_BYTES) {
            "单文件大小不能超过 ${MAX_VAULT_FILE_BYTES / (1024 * 1024)} MB"
        }
        val now = System.currentTimeMillis()
        val id = UUID.randomUUID().toString()
        val cleanName = name.trim().ifBlank { "未命名文件" }
        val cleanMime = mimeType.ifBlank { "application/octet-stream" }
        val digestHex = sha256Hex(plainBytes)

        val record = VaultFileRecord(
            id = id,
            name = cleanName,
            mimeType = cleanMime,
            sizeBytes = plainBytes.size.toLong(),
            sha256 = digestHex,
            createdAtMillis = now,
            updatedAtMillis = now,
            deleted = false,
        )

        mutex.withLock {
            ensureDirs()
            val encryptedBlob = cipher.encrypt(plainBytes)
            writeAtomically(fileBlobPath(id), encryptedBlob)
            allFiles = listOf(record) + allFiles.filterNot { it.id == id }
            persistVaultLocked()
        }
        _localMutations.tryEmit(now)
        record
    }

    suspend fun readFileBytes(id: String): ByteArray? = withContext(ioDispatcher) {
        mutex.withLock {
            val file = fileBlobPath(id)
            if (!file.exists()) return@withLock null
            runCatching {
                cipher.decrypt(file.readBytes())
            }.getOrNull()
        }
    }

    suspend fun renameFile(id: String, newName: String) = withContext(ioDispatcher) {
        val trimmed = newName.trim()
        if (trimmed.isEmpty()) return@withContext
        val now = System.currentTimeMillis()
        var changed = false
        mutex.withLock {
            allFiles = allFiles.map { file ->
                if (file.id == id && !file.deleted) {
                    changed = true
                    file.copy(name = trimmed, updatedAtMillis = now)
                } else {
                    file
                }
            }
            if (changed) persistVaultLocked()
        }
        if (changed) _localMutations.tryEmit(now)
    }

    suspend fun deleteFile(id: String) = withContext(ioDispatcher) {
        val now = System.currentTimeMillis()
        var changed = false
        mutex.withLock {
            allFiles = allFiles.map { file ->
                if (file.id == id && !file.deleted) {
                    changed = true
                    file.copy(
                        name = "",
                        mimeType = "",
                        sizeBytes = 0L,
                        sha256 = "",
                        updatedAtMillis = now,
                        deleted = true,
                    )
                } else {
                    file
                }
            }
            fileBlobPath(id).delete()
            if (changed) persistVaultLocked()
        }
        if (changed) _localMutations.tryEmit(now)
    }

    suspend fun updateSettings(transform: (AppSettings) -> AppSettings) = withContext(ioDispatcher) {
        mutex.withLock {
            val updated = transform(_settings.value)
            writeSettingsInternal(updated)
            _settings.value = updated
        }
    }

    // --- P2P Sync Snapshot & LWW Merge APIs ---

    suspend fun snapshotForSync(): VaultPayload = withContext(ioDispatcher) {
        mutex.withLock {
            VaultPayload(
                schemaVersion = 2,
                records = allRecords.toList(),
                files = allFiles.toList(),
            )
        }
    }

    suspend fun computeStateHash(): String = withContext(ioDispatcher) {
        mutex.withLock {
            computeStateHashLocked()
        }
    }

    /**
     * Merges incoming records and file blobs from a verified LAN peer using Last-Write-Wins
     * based on [updatedAtMillis]. Does NOT emit [_localMutations] to prevent broadcast loops.
     *
     * @return true if any local record or file was updated.
     */
    suspend fun mergeFromPeer(
        incomingRecords: List<PasswordRecord>,
        incomingFiles: List<VaultFileRecord>,
        incomingFileBlobs: Map<String, ByteArray>,
    ): Boolean = withContext(ioDispatcher) {
        mutex.withLock {
            ensureDirs()
            var changed = false

            val recordMap = allRecords.associateBy { it.id }.toMutableMap()
            for (remote in incomingRecords) {
                val local = recordMap[remote.id]
                val shouldApply = local == null ||
                    remote.updatedAtMillis > local.updatedAtMillis ||
                    (remote.updatedAtMillis == local.updatedAtMillis && remote.deleted && !local.deleted)
                if (shouldApply) {
                    recordMap[remote.id] = remote
                    changed = true
                }
            }

            val fileMap = allFiles.associateBy { it.id }.toMutableMap()
            for (remote in incomingFiles) {
                val local = fileMap[remote.id]
                val shouldApply = local == null ||
                    remote.updatedAtMillis > local.updatedAtMillis ||
                    (remote.updatedAtMillis == local.updatedAtMillis && remote.deleted && !local.deleted)

                if (shouldApply) {
                    if (remote.deleted) {
                        fileBlobPath(remote.id).delete()
                        fileMap[remote.id] = remote
                        changed = true
                    } else {
                        val plainBlob = incomingFileBlobs[remote.id]
                        if (plainBlob != null && plainBlob.size <= MAX_VAULT_FILE_BYTES) {
                            val encrypted = cipher.encrypt(plainBlob)
                            writeAtomically(fileBlobPath(remote.id), encrypted)
                            fileMap[remote.id] = remote
                            changed = true
                        } else if (local != null && !local.deleted && local.sha256 == remote.sha256 && fileBlobPath(remote.id).exists()) {
                            // Metadata-only update (e.g., file rename) when content hash matches.
                            fileMap[remote.id] = remote
                            changed = true
                        }
                    }
                }
            }

            if (changed) {
                allRecords = recordMap.values.toList()
                allFiles = fileMap.values.toList()
                persistVaultLocked()
            }
            changed
        }
    }

    private fun computeStateHashLocked(): String {
        val sb = StringBuilder()
        allRecords.sortedBy { it.id }.forEach { r ->
            sb.append("P:").append(r.id).append(':')
                .append(r.updatedAtMillis).append(':')
                .append(if (r.deleted) '1' else '0').append('\n')
        }
        allFiles.sortedBy { it.id }.forEach { f ->
            sb.append("F:").append(f.id).append(':')
                .append(f.updatedAtMillis).append(':')
                .append(if (f.deleted) '1' else '0').append(':')
                .append(f.sha256).append('\n')
        }
        return sha256Hex(sb.toString().encodeToByteArray()).take(24)
    }

    private fun persistVaultLocked() {
        writeVaultInternal(VaultPayload(schemaVersion = 2, records = allRecords, files = allFiles))
        publishVisibleStateLocked()
    }

    private fun publishVisibleStateLocked() {
        _records.value = allRecords
            .filterNot { it.deleted }
            .sortedByDescending { it.createdAtMillis }
        _files.value = allFiles
            .filterNot { it.deleted }
            .sortedByDescending { it.createdAtMillis }
    }

    private fun ensureDirs() {
        if (!storageDir.exists()) storageDir.mkdirs()
        if (!vaultFilesDir.exists()) vaultFilesDir.mkdirs()
    }

    private fun fileBlobPath(id: String): File {
        val safeId = id.replace(Regex("[^a-zA-Z0-9_-]"), "_")
        return File(vaultFilesDir, "$safeId.enc")
    }

    private fun readVaultInternal(): VaultPayload {
        if (!vaultFile.exists()) return VaultPayload()
        return runCatching {
            val encrypted = vaultFile.readBytes()
            val plainBytes = cipher.decrypt(encrypted)
            try {
                json.decodeFromString<VaultPayload>(plainBytes.decodeToString())
            } finally {
                plainBytes.fill(0)
            }
        }.getOrElse {
            VaultPayload()
        }
    }

    private fun writeVaultInternal(payload: VaultPayload) {
        val plainBytes = json.encodeToString(payload).encodeToByteArray()
        try {
            val encrypted = cipher.encrypt(plainBytes)
            writeAtomically(vaultFile, encrypted)
        } finally {
            plainBytes.fill(0)
        }
    }

    private fun readSettingsInternal(): AppSettings {
        if (!settingsFile.exists()) return AppSettings(deviceName = defaultDeviceName)
        return runCatching {
            val encrypted = settingsFile.readBytes()
            val plainBytes = cipher.decrypt(encrypted)
            try {
                json.decodeFromString<AppSettings>(plainBytes.decodeToString())
            } finally {
                plainBytes.fill(0)
            }
        }.getOrElse {
            AppSettings(deviceName = defaultDeviceName)
        }
    }

    private fun writeSettingsInternal(settings: AppSettings) {
        val plainBytes = json.encodeToString(settings).encodeToByteArray()
        try {
            val encrypted = cipher.encrypt(plainBytes)
            writeAtomically(settingsFile, encrypted)
        } finally {
            plainBytes.fill(0)
        }
    }

    private fun writeAtomically(target: File, data: ByteArray) {
        target.parentFile?.let { if (!it.exists()) it.mkdirs() }
        val tmpFile = File(target.parentFile, "${target.name}.tmp")
        FileOutputStream(tmpFile).use { fos ->
            fos.write(data)
            fos.flush()
            fos.fd.sync()
        }
        if (!tmpFile.renameTo(target)) {
            tmpFile.copyTo(target, overwrite = true)
            tmpFile.delete()
        }
    }

    companion object {
        private const val VAULT_FILE_NAME = "vault.enc"
        private const val SETTINGS_FILE_NAME = "settings.enc"
        private const val VAULT_FILES_DIR = "vault_files"
        const val MAX_VAULT_FILE_BYTES = 25 * 1024 * 1024 // 25 MB per file

        fun sha256Hex(bytes: ByteArray): String {
            val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
            return digest.joinToString("") { "%02x".format(it) }
        }
    }
}
