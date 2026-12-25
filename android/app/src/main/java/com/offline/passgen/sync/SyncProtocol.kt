package com.offline.passgen.sync

import com.offline.passgen.data.PasswordRecord
import com.offline.passgen.data.VaultFileRecord
import kotlinx.serialization.Serializable

@Serializable
data class LanBeacon(
    val proto: Int = 1,
    val groupId: String,
    val deviceId: String,
    val deviceName: String,
    val platform: String,
    val tcpPort: Int,
    val stateHash: String,
    val latestUpdate: Long,
)

@Serializable
data class PasswordSummary(
    val id: String,
    val updatedAtMillis: Long,
    val deleted: Boolean,
)

@Serializable
data class FileSummary(
    val id: String,
    val updatedAtMillis: Long,
    val deleted: Boolean,
    val sha256: String,
)

@Serializable
data class SyncEnvelope(
    val kind: String,
    val deviceId: String = "",
    val deviceName: String = "",
    val platform: String = "",
    val passwords: List<PasswordSummary> = emptyList(),
    val files: List<FileSummary> = emptyList(),
    val pushPasswords: List<PasswordRecord> = emptyList(),
    val pushFiles: List<VaultFileRecord> = emptyList(),
    val wantPasswordIds: List<String> = emptyList(),
    val wantFileIds: List<String> = emptyList(),
    val wantFileBlobIds: List<String> = emptyList(),
    val blobCount: Int = 0,
    val ok: Boolean = true,
)

data class PeerInfo(
    val deviceId: String,
    val deviceName: String,
    val platform: String,
    val hostAddress: String,
    val tcpPort: Int,
    val stateHash: String,
    val lastSeenMillis: Long,
)

data class SyncStatusState(
    val running: Boolean = false,
    val localLanIp: String? = null,
    val listenPort: Int = 0,
    val groupId: String = "",
    val peers: List<PeerInfo> = emptyList(),
    val syncingNow: Boolean = false,
    val lastSyncMillis: Long? = null,
    val lastSyncSummary: String? = null,
)
