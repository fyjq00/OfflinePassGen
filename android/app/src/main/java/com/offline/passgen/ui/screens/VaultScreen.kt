package com.offline.passgen.ui.screens

import android.graphics.BitmapFactory
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.InsertDriveFile
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Casino
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.DeleteSweep
import androidx.compose.material.icons.filled.Description
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.FolderZip
import androidx.compose.material.icons.filled.Image
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.offline.passgen.data.PasswordRecord
import com.offline.passgen.data.VaultFileRecord
import com.offline.passgen.ui.MainUiState
import com.offline.passgen.ui.components.ColorCodedPasswordText
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun VaultScreen(
    state: MainUiState,
    // Password callbacks
    onPasswordSearchChange: (String) -> Unit,
    onCopyPassword: (String) -> Unit,
    onAddManualPassword: (label: String, password: String) -> Unit,
    onUpdateRecord: (id: String, label: String, password: String) -> Unit,
    onGenerateQuickPassword: () -> String,
    onDeleteRecord: (String) -> Unit,
    onClearAllRecords: () -> Unit,
    // File callbacks
    onFileSearchChange: (String) -> Unit,
    onPickImportFiles: () -> Unit,
    onExportFile: (VaultFileRecord) -> Unit,
    onReadFileBytes: suspend (String) -> ByteArray?,
    onRenameFile: (String, String) -> Unit,
    onDeleteFile: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    // 0 = 密码, 1 = 文件
    var categoryIndex by rememberSaveable { mutableIntStateOf(0) }

    // Password dialogs & state
    val revealedMap = remember { mutableStateMapOf<String, Boolean>() }
    var showAddPwdDialog by remember { mutableStateOf(false) }
    var addLabelInput by remember { mutableStateOf("") }
    var addPwdInput by remember { mutableStateOf("") }
    var addPwdVisible by remember { mutableStateOf(true) }

    var editingRecord by remember { mutableStateOf<PasswordRecord?>(null) }
    var editLabelInput by remember { mutableStateOf("") }
    var editPwdInput by remember { mutableStateOf("") }
    var editPwdVisible by remember { mutableStateOf(false) }
    var showClearAllDialog by remember { mutableStateOf(false) }

    // File dialogs & state
    val scope = rememberCoroutineScope()
    var renamingFile by remember { mutableStateOf<VaultFileRecord?>(null) }
    var renameInput by remember { mutableStateOf("") }
    var deletingFile by remember { mutableStateOf<VaultFileRecord?>(null) }
    var previewRecord by remember { mutableStateOf<VaultFileRecord?>(null) }
    var previewBytes by remember { mutableStateOf<ByteArray?>(null) }

    val dateFormatter = remember { SimpleDateFormat("MM-dd HH:mm", Locale.getDefault()) }

    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        // Header + Contextual Primary Action
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = "加密保险箱",
                style = MaterialTheme.typography.headlineSmall,
                fontWeight = FontWeight.Bold,
            )

            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                if (categoryIndex == 0 && state.records.isNotEmpty()) {
                    IconButton(onClick = { showClearAllDialog = true }) {
                        Icon(
                            imageVector = Icons.Filled.DeleteSweep,
                            contentDescription = "清空全部密码",
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
                Button(
                    onClick = {
                        if (categoryIndex == 0) {
                            addLabelInput = ""
                            addPwdInput = ""
                            addPwdVisible = true
                            showAddPwdDialog = true
                        } else {
                            onPickImportFiles()
                        }
                    },
                    shape = RoundedCornerShape(12.dp),
                ) {
                    Icon(Icons.Filled.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(4.dp))
                    Text(if (categoryIndex == 0) "添加密码" else "存入文件")
                }
            }
        }

        // Category Switcher: 密码 vs 文件
        SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
            SegmentedButton(
                selected = categoryIndex == 0,
                onClick = { categoryIndex = 0 },
                shape = SegmentedButtonDefaults.itemShape(index = 0, count = 2),
                icon = { Icon(Icons.Filled.Key, contentDescription = null, modifier = Modifier.size(16.dp)) },
            ) {
                Text("密码 (${state.records.size})")
            }
            SegmentedButton(
                selected = categoryIndex == 1,
                onClick = { categoryIndex = 1 },
                shape = SegmentedButtonDefaults.itemShape(index = 1, count = 2),
                icon = { Icon(Icons.Filled.FolderZip, contentDescription = null, modifier = Modifier.size(16.dp)) },
            ) {
                Text("文件 (${state.files.size})")
            }
        }

        if (categoryIndex == 0) {
            // === PASSWORDS CATEGORY ===
            if (state.records.isNotEmpty()) {
                OutlinedTextField(
                    value = state.session.searchQuery,
                    onValueChange = onPasswordSearchChange,
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null) },
                    placeholder = { Text("搜索密码备注") },
                    keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                    shape = RoundedCornerShape(14.dp),
                )
            }

            if (state.filteredRecords.isEmpty()) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .weight(1f),
                    verticalArrangement = Arrangement.Center,
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Icon(
                        imageVector = Icons.Filled.Lock,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(40.dp),
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(
                        text = if (state.records.isEmpty()) "暂无密码" else "无匹配项",
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            } else {
                LazyColumn(
                    modifier = Modifier.weight(1f),
                    contentPadding = PaddingValues(bottom = 16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    items(items = state.filteredRecords, key = { it.id }) { record ->
                        val isVisible = revealedMap[record.id] ?: !state.settings.maskPasswordsInHistory

                        Card(
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(16.dp),
                            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                        ) {
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(14.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = record.label.ifBlank { "未命名" },
                                            style = MaterialTheme.typography.titleSmall,
                                            fontWeight = FontWeight.SemiBold,
                                            maxLines = 2,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                        Text(
                                            text = "${dateFormatter.format(Date(record.updatedAtMillis))} · ${record.length}位",
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                    }
                                    Row {
                                        IconButton(onClick = { revealedMap[record.id] = !isVisible }) {
                                            Icon(
                                                imageVector = if (isVisible) Icons.Filled.VisibilityOff else Icons.Filled.Visibility,
                                                contentDescription = null,
                                            )
                                        }
                                        IconButton(
                                            onClick = {
                                                editingRecord = record
                                                editLabelInput = record.label
                                                editPwdInput = record.password
                                                editPwdVisible = false
                                            },
                                        ) {
                                            Icon(Icons.Filled.Edit, contentDescription = null)
                                        }
                                        IconButton(onClick = { onDeleteRecord(record.id) }) {
                                            Icon(
                                                Icons.Filled.Delete,
                                                contentDescription = null,
                                                tint = MaterialTheme.colorScheme.error,
                                            )
                                        }
                                    }
                                }

                                Surface(
                                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f),
                                    shape = RoundedCornerShape(10.dp),
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    ColorCodedPasswordText(
                                        password = record.password,
                                        visible = isVisible,
                                        fontSize = 16.sp,
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .padding(horizontal = 12.dp, vertical = 10.dp),
                                    )
                                }

                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.End,
                                ) {
                                    FilledTonalButton(
                                        onClick = { onCopyPassword(record.password) },
                                        shape = RoundedCornerShape(10.dp),
                                    ) {
                                        Icon(
                                            imageVector = Icons.Filled.ContentCopy,
                                            contentDescription = null,
                                            modifier = Modifier.size(16.dp),
                                        )
                                        Spacer(modifier = Modifier.width(6.dp))
                                        Text("复制")
                                    }
                                }
                            }
                        }
                    }
                }
            }
        } else {
            // === FILES CATEGORY ===
            if (state.files.isNotEmpty()) {
                OutlinedTextField(
                    value = state.session.fileSearchQuery,
                    onValueChange = onFileSearchChange,
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null) },
                    placeholder = { Text("搜索文件") },
                    keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                    shape = RoundedCornerShape(14.dp),
                )
            }

            if (state.filteredFiles.isEmpty()) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .weight(1f),
                    verticalArrangement = Arrangement.Center,
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Icon(
                        imageVector = Icons.Filled.FolderZip,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(40.dp),
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(
                        text = if (state.files.isEmpty()) "暂无加密文件" else "无匹配文件",
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            } else {
                LazyColumn(
                    modifier = Modifier.weight(1f),
                    contentPadding = PaddingValues(bottom = 16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    items(items = state.filteredFiles, key = { it.id }) { file ->
                        val canInlinePreview = isPreviewableImage(file) || isPreviewableText(file)

                        Card(
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(16.dp),
                            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                        ) {
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 14.dp, vertical = 12.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                // Top row: Full-width filename & metadata (no action icons crowding it!)
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    verticalAlignment = Alignment.Top,
                                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                                ) {
                                    Icon(
                                        imageVector = fileIconFor(file),
                                        contentDescription = null,
                                        tint = MaterialTheme.colorScheme.primary,
                                        modifier = Modifier
                                            .padding(top = 2.dp)
                                            .size(28.dp),
                                    )
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = file.name,
                                            style = MaterialTheme.typography.titleSmall,
                                            fontWeight = FontWeight.SemiBold,
                                            maxLines = 2,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                        Spacer(modifier = Modifier.height(2.dp))
                                        Text(
                                            text = "${formatFileSize(file.sizeBytes)} · ${dateFormatter.format(Date(file.updatedAtMillis))}",
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                    }
                                }

                                HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.2f))

                                // Bottom row: Clean action bar
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.End,
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    if (canInlinePreview) {
                                        TextButton(
                                            onClick = {
                                                scope.launch {
                                                    val bytes = onReadFileBytes(file.id)
                                                    if (bytes != null) {
                                                        previewRecord = file
                                                        previewBytes = bytes
                                                    }
                                                }
                                            },
                                        ) {
                                            Icon(Icons.Filled.Visibility, contentDescription = null, modifier = Modifier.size(16.dp))
                                            Spacer(modifier = Modifier.width(4.dp))
                                            Text("预览")
                                        }
                                    }
                                    TextButton(onClick = { onExportFile(file) }) {
                                        Icon(Icons.Filled.Download, contentDescription = null, modifier = Modifier.size(16.dp))
                                        Spacer(modifier = Modifier.width(4.dp))
                                        Text("导出")
                                    }
                                    TextButton(
                                        onClick = {
                                            renamingFile = file
                                            renameInput = file.name
                                        },
                                    ) {
                                        Icon(Icons.Filled.Edit, contentDescription = null, modifier = Modifier.size(16.dp))
                                        Spacer(modifier = Modifier.width(4.dp))
                                        Text("改名")
                                    }
                                    IconButton(onClick = { deletingFile = file }) {
                                        Icon(
                                            Icons.Filled.Delete,
                                            contentDescription = "删除",
                                            tint = MaterialTheme.colorScheme.error,
                                            modifier = Modifier.size(20.dp),
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // === Add Manual Password Dialog ===
    if (showAddPwdDialog) {
        AlertDialog(
            onDismissRequest = { showAddPwdDialog = false },
            title = { Text("添加密码到保险箱") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedTextField(
                        value = addLabelInput,
                        onValueChange = { if (it.length <= 48) addLabelInput = it },
                        singleLine = true,
                        label = { Text("备注 / 名称") },
                        placeholder = { Text("如：Steam、Google 账号") },
                        keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = addPwdInput,
                        onValueChange = { if (it.length <= 128) addPwdInput = it },
                        singleLine = true,
                        label = { Text("密码") },
                        visualTransformation = if (addPwdVisible) {
                            VisualTransformation.None
                        } else {
                            PasswordVisualTransformation()
                        },
                        trailingIcon = {
                            Row {
                                IconButton(onClick = { addPwdVisible = !addPwdVisible }) {
                                    Icon(
                                        imageVector = if (addPwdVisible) Icons.Filled.VisibilityOff else Icons.Filled.Visibility,
                                        contentDescription = null,
                                    )
                                }
                                IconButton(onClick = { addPwdInput = onGenerateQuickPassword(); addPwdVisible = true }) {
                                    Icon(Icons.Filled.Casino, contentDescription = "随机生成")
                                }
                            }
                        },
                        keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
            confirmButton = {
                TextButton(
                    enabled = addPwdInput.isNotEmpty(),
                    onClick = {
                        onAddManualPassword(addLabelInput, addPwdInput)
                        showAddPwdDialog = false
                    },
                ) { Text("存入") }
            },
            dismissButton = {
                TextButton(onClick = { showAddPwdDialog = false }) { Text("取消") }
            },
        )
    }

    // === Edit Password Record Dialog ===
    editingRecord?.let { target ->
        AlertDialog(
            onDismissRequest = { editingRecord = null },
            title = { Text("编辑密码") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedTextField(
                        value = editLabelInput,
                        onValueChange = { if (it.length <= 48) editLabelInput = it },
                        singleLine = true,
                        label = { Text("备注 / 名称") },
                        keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = editPwdInput,
                        onValueChange = { if (it.length <= 128) editPwdInput = it },
                        singleLine = true,
                        label = { Text("密码") },
                        visualTransformation = if (editPwdVisible) {
                            VisualTransformation.None
                        } else {
                            PasswordVisualTransformation()
                        },
                        trailingIcon = {
                            IconButton(onClick = { editPwdVisible = !editPwdVisible }) {
                                Icon(
                                    imageVector = if (editPwdVisible) Icons.Filled.VisibilityOff else Icons.Filled.Visibility,
                                    contentDescription = null,
                                )
                            }
                        },
                        keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
            confirmButton = {
                TextButton(
                    enabled = editPwdInput.isNotEmpty(),
                    onClick = {
                        onUpdateRecord(target.id, editLabelInput, editPwdInput)
                        editingRecord = null
                    },
                ) { Text("保存") }
            },
            dismissButton = {
                TextButton(onClick = { editingRecord = null }) { Text("取消") }
            },
        )
    }

    // === Clear All Passwords Confirmation ===
    if (showClearAllDialog) {
        AlertDialog(
            onDismissRequest = { showClearAllDialog = false },
            title = { Text("清空全部密码？") },
            text = { Text("将删除 ${state.records.size} 条密码，无法恢复。") },
            confirmButton = {
                TextButton(
                    onClick = {
                        onClearAllRecords()
                        showClearAllDialog = false
                    },
                ) { Text("确认清空", color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = {
                TextButton(onClick = { showClearAllDialog = false }) { Text("取消") }
            },
        )
    }

    // === In-memory File Preview Dialog ===
    val currentPreview = previewRecord
    val currentBytes = previewBytes
    if (currentPreview != null && currentBytes != null) {
        AlertDialog(
            onDismissRequest = {
                previewRecord = null
                previewBytes = null
            },
            title = {
                Text(
                    text = currentPreview.name,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            },
            text = {
                if (isPreviewableImage(currentPreview)) {
                    val bitmap = remember(currentBytes) {
                        BitmapFactory.decodeByteArray(currentBytes, 0, currentBytes.size)
                    }
                    if (bitmap != null) {
                        Image(
                            bitmap = bitmap.asImageBitmap(),
                            contentDescription = currentPreview.name,
                            contentScale = ContentScale.Fit,
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(max = 360.dp),
                        )
                    } else {
                        Text("无法解码图片")
                    }
                } else {
                    val textContent = remember(currentBytes) {
                        currentBytes.take(256 * 1024).toByteArray().decodeToString()
                    }
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(max = 360.dp)
                            .verticalScroll(rememberScrollState()),
                    ) {
                        Text(
                            text = textContent,
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        previewRecord = null
                        previewBytes = null
                    },
                ) { Text("关闭") }
            },
        )
    }

    // === Rename File Dialog ===
    renamingFile?.let { target ->
        AlertDialog(
            onDismissRequest = { renamingFile = null },
            title = { Text("重命名") },
            text = {
                OutlinedTextField(
                    value = renameInput,
                    onValueChange = { if (it.length <= 96) renameInput = it },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        onRenameFile(target.id, renameInput)
                        renamingFile = null
                    },
                ) { Text("保存") }
            },
            dismissButton = {
                TextButton(onClick = { renamingFile = null }) { Text("取消") }
            },
        )
    }

    // === Delete File Dialog ===
    deletingFile?.let { target ->
        AlertDialog(
            onDismissRequest = { deletingFile = null },
            title = { Text("删除加密文件？") },
            text = { Text("将永久删除「${target.name}」。") },
            confirmButton = {
                TextButton(
                    onClick = {
                        onDeleteFile(target.id)
                        deletingFile = null
                    },
                ) { Text("删除", color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = {
                TextButton(onClick = { deletingFile = null }) { Text("取消") }
            },
        )
    }
}

private fun fileIconFor(file: VaultFileRecord): ImageVector = when {
    isPreviewableImage(file) -> Icons.Filled.Image
    isPreviewableText(file) -> Icons.Filled.Description
    else -> Icons.AutoMirrored.Filled.InsertDriveFile
}

private fun isPreviewableImage(file: VaultFileRecord): Boolean {
    val mime = file.mimeType.lowercase(Locale.ROOT)
    val name = file.name.lowercase(Locale.ROOT)
    return mime.startsWith("image/") ||
        name.endsWith(".png") || name.endsWith(".jpg") || name.endsWith(".jpeg") || name.endsWith(".webp")
}

private fun isPreviewableText(file: VaultFileRecord): Boolean {
    val mime = file.mimeType.lowercase(Locale.ROOT)
    val name = file.name.lowercase(Locale.ROOT)
    return mime.startsWith("text/") ||
        mime == "application/json" ||
        name.endsWith(".txt") || name.endsWith(".md") || name.endsWith(".json") ||
        name.endsWith(".csv") || name.endsWith(".key") || name.endsWith(".pem") || name.endsWith(".log")
}

private fun formatFileSize(bytes: Long): String = when {
    bytes < 1024L -> "$bytes B"
    bytes < 1024L * 1024L -> String.format(Locale.US, "%.1f KB", bytes / 1024.0)
    else -> String.format(Locale.US, "%.2f MB", bytes / (1024.0 * 1024.0))
}
