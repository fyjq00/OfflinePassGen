package com.offline.passgen.data

import com.offline.passgen.generator.PasswordConfig
import kotlinx.serialization.Serializable
import java.util.UUID

@Serializable
data class PasswordRecord(
    val id: String,
    val password: String,
    val label: String = "",
    val createdAtMillis: Long,
    val updatedAtMillis: Long = createdAtMillis,
    val length: Int,
    val entropyBits: Double,
    val charsetSummary: String,
    val deleted: Boolean = false,
)

@Serializable
data class VaultFileRecord(
    val id: String,
    val name: String,
    val mimeType: String = "application/octet-stream",
    val sizeBytes: Long,
    val sha256: String,
    val createdAtMillis: Long,
    val updatedAtMillis: Long = createdAtMillis,
    val deleted: Boolean = false,
)

@Serializable
data class VaultPayload(
    val schemaVersion: Int = 2,
    val records: List<PasswordRecord> = emptyList(),
    val files: List<VaultFileRecord> = emptyList(),
)

@Serializable
data class AppSettings(
    val autoSaveEnabled: Boolean = true,
    val clipboardAutoClearSeconds: Int = 30,
    val clearClipboardOnExit: Boolean = true,
    val maskPasswordsInHistory: Boolean = true,
    val preventScreenshots: Boolean = true,
    val defaultLength: Int = PasswordConfig.DEFAULT_LENGTH,
    val includeUppercase: Boolean = true,
    val includeLowercase: Boolean = true,
    val includeDigits: Boolean = true,
    val includeSymbols: Boolean = true,
    val excludeAmbiguous: Boolean = false,
    val syncEnabled: Boolean = false,
    val syncPassphrase: String = "",
    val deviceId: String = UUID.randomUUID().toString(),
    val deviceName: String = "Android",
) {
    fun toPasswordConfig(): PasswordConfig = PasswordConfig(
        length = defaultLength.coerceIn(PasswordConfig.MIN_LENGTH, PasswordConfig.MAX_LENGTH),
        includeUppercase = includeUppercase,
        includeLowercase = includeLowercase,
        includeDigits = includeDigits,
        includeSymbols = includeSymbols,
        excludeAmbiguous = excludeAmbiguous,
    )
}
