package com.offline.passgen.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Casino
import androidx.compose.material.icons.filled.Computer
import androidx.compose.material.icons.filled.PhoneAndroid
import androidx.compose.material.icons.filled.Sync
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import com.offline.passgen.ui.MainUiState

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SecuritySettingsScreen(
    state: MainUiState,
    onUpdateSyncConfig: (enabled: Boolean, passphrase: String, deviceName: String) -> Unit,
    onGenerateSyncPassphrase: () -> String,
    onTriggerManualSync: () -> Unit,
    onUpdateDefaultAutoSave: (Boolean) -> Unit,
    onUpdateClipboardTimeout: (Int) -> Unit,
    onUpdateClearOnExit: (Boolean) -> Unit,
    onUpdateMaskInHistory: (Boolean) -> Unit,
    onUpdatePreventScreenshots: (Boolean) -> Unit,
    modifier: Modifier = Modifier,
) {
    val settings = state.settings
    val syncStatus = state.syncStatus

    var passphraseInput by remember { mutableStateOf(settings.syncPassphrase) }
    var deviceNameInput by remember { mutableStateOf(settings.deviceName) }
    var showPassphrase by remember { mutableStateOf(false) }

    LaunchedEffect(settings.syncPassphrase, settings.deviceName) {
        if (passphraseInput.isEmpty() && settings.syncPassphrase.isNotEmpty()) {
            passphraseInput = settings.syncPassphrase
        }
        if (deviceNameInput.isEmpty() && settings.deviceName.isNotEmpty()) {
            deviceNameInput = settings.deviceName
        }
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text(
            text = "同步与设置",
            style = MaterialTheme.typography.headlineSmall,
            fontWeight = FontWeight.Bold,
        )

        // LAN P2P E2E Auto-Sync Card
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(18.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = "局域网 P2P 自动同步",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                    )
                    Switch(
                        checked = settings.syncEnabled,
                        onCheckedChange = { checked ->
                            onUpdateSyncConfig(checked, passphraseInput, deviceNameInput)
                        },
                    )
                }

                OutlinedTextField(
                    value = deviceNameInput,
                    onValueChange = { if (it.length <= 24) deviceNameInput = it },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    label = { Text("本机名称") },
                    keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                    shape = RoundedCornerShape(12.dp),
                )

                OutlinedTextField(
                    value = passphraseInput,
                    onValueChange = { if (it.length <= 64) passphraseInput = it },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    label = { Text("同步口令（同局域网设备填相同口令）") },
                    visualTransformation = if (showPassphrase) {
                        VisualTransformation.None
                    } else {
                        PasswordVisualTransformation()
                    },
                    trailingIcon = {
                        Row {
                            IconButton(onClick = { showPassphrase = !showPassphrase }) {
                                Icon(
                                    imageVector = if (showPassphrase) Icons.Filled.VisibilityOff else Icons.Filled.Visibility,
                                    contentDescription = null,
                                )
                            }
                            IconButton(
                                onClick = {
                                    passphraseInput = onGenerateSyncPassphrase()
                                    showPassphrase = true
                                },
                            ) {
                                Icon(Icons.Filled.Casino, contentDescription = "随机口令")
                            }
                        }
                    },
                    keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                    shape = RoundedCornerShape(12.dp),
                )

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Button(
                        onClick = {
                            onUpdateSyncConfig(true, passphraseInput, deviceNameInput)
                        },
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(12.dp),
                    ) {
                        Text("保存并启用")
                    }
                    if (syncStatus.running) {
                        OutlinedButton(
                            onClick = onTriggerManualSync,
                            shape = RoundedCornerShape(12.dp),
                        ) {
                            Icon(Icons.Filled.Sync, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(4.dp))
                            Text("立即同步")
                        }
                    }
                }

                if (syncStatus.running) {
                    HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.3f))

                    Text(
                        text = buildString {
                            append("本机 ")
                            append(syncStatus.localLanIp ?: "未连Wi-Fi")
                            append(":${syncStatus.listenPort}")
                            if (syncStatus.groupId.isNotEmpty()) {
                                append(" · 组 ${syncStatus.groupId.take(8)}")
                            }
                        },
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )

                    if (syncStatus.lastSyncSummary != null) {
                        Text(
                            text = syncStatus.lastSyncSummary,
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.secondary,
                        )
                    }

                    if (syncStatus.peers.isEmpty()) {
                        Text(
                            text = "等待同局域网设备上线...",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    } else {
                        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            syncStatus.peers.forEach { peer ->
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    Box(
                                        modifier = Modifier
                                            .size(8.dp)
                                            .clip(CircleShape)
                                            .background(MaterialTheme.colorScheme.secondary),
                                    )
                                    Icon(
                                        imageVector = if (peer.platform == "windows") {
                                            Icons.Filled.Computer
                                        } else {
                                            Icons.Filled.PhoneAndroid
                                        },
                                        contentDescription = null,
                                        modifier = Modifier.size(18.dp),
                                        tint = MaterialTheme.colorScheme.primary,
                                    )
                                    Text(
                                        text = "${peer.deviceName} (${peer.hostAddress})",
                                        style = MaterialTheme.typography.bodyMedium,
                                        modifier = Modifier.weight(1f),
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }

        // Compact Security Preferences Card
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(18.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text(
                    text = "常规设置",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                )

                CompactToggleRow(
                    title = "启动默认自动保存",
                    checked = settings.autoSaveEnabled,
                    onCheckedChange = onUpdateDefaultAutoSave,
                )

                HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.25f))

                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(
                        text = "剪贴板定时清空（支持后台）",
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf(15, 30, 60, 120).forEach { seconds ->
                            FilterChip(
                                selected = settings.clipboardAutoClearSeconds == seconds,
                                onClick = { onUpdateClipboardTimeout(seconds) },
                                label = { Text("${seconds}秒") },
                            )
                        }
                    }
                }

                HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.25f))

                CompactToggleRow(
                    title = "退出时清空剪贴板",
                    checked = settings.clearClipboardOnExit,
                    onCheckedChange = onUpdateClearOnExit,
                )

                HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.25f))

                CompactToggleRow(
                    title = "默认隐藏密码（•••）",
                    checked = settings.maskPasswordsInHistory,
                    onCheckedChange = onUpdateMaskInHistory,
                )

                HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.25f))

                CompactToggleRow(
                    title = "禁止截屏 / 录屏",
                    checked = settings.preventScreenshots,
                    onCheckedChange = onUpdatePreventScreenshots,
                )
            }
        }

        Text(
            text = "AES-256-GCM 本地加密 · 局域网端到端直连 · 零云端存储",
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.align(Alignment.CenterHorizontally),
        )
        Spacer(modifier = Modifier.height(8.dp))
    }
}

@Composable
private fun CompactToggleRow(
    title: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(text = title, style = MaterialTheme.typography.bodyMedium)
        Switch(checked = checked, onCheckedChange = onCheckedChange)
    }
}
