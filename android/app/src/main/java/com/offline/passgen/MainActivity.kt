package com.offline.passgen

import android.Manifest
import android.app.assist.AssistContent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.FolderZip
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Sync
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.core.content.ContextCompat
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.offline.passgen.data.LocalEncryptedRepository
import com.offline.passgen.data.VaultFileRecord
import com.offline.passgen.security.PrivacyWindowProtector
import com.offline.passgen.ui.MainViewModel
import com.offline.passgen.ui.components.ClipboardCountdownBanner
import com.offline.passgen.ui.screens.GeneratorScreen
import com.offline.passgen.ui.screens.SecuritySettingsScreen
import com.offline.passgen.ui.screens.VaultScreen
import com.offline.passgen.ui.theme.OfflinePassGenTheme
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {

    private val app: OfflinePassGenApplication
        get() = application as OfflinePassGenApplication

    private lateinit var viewModel: MainViewModel

    private val notificationPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { _ -> }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        PrivacyWindowProtector.apply(this)
        enableEdgeToEdge()

        val factory = MainViewModel.factory(
            repository = app.repository,
            generator = app.passwordGenerator,
            clipboardProtector = app.clipboardManager,
            syncEngine = app.syncEngine,
        )
        viewModel = ViewModelProvider(this, factory)[MainViewModel::class.java]

        setContent {
            OfflinePassGenTheme {
                OfflinePassGenRoot(
                    viewModel = viewModel,
                    onRequestNotificationIfNeeded = { requestNotificationPermissionOnce() },
                    onScreenshotProtectionChanged = { blocked ->
                        PrivacyWindowProtector.setScreenshotBlocked(this@MainActivity, blocked)
                    },
                )
            }
        }
    }

    override fun onResume() {
        super.onResume()
        if (::viewModel.isInitialized) {
            viewModel.verifyClipboardOnResume()
        }
    }

    override fun onProvideAssistData(data: Bundle?) {
        data?.clear()
    }

    override fun onProvideAssistContent(outContent: AssistContent?) {
        outContent?.structuredData = null
    }

    override fun onDestroy() {
        if (isFinishing && app.repository.settings.value.clearClipboardOnExit) {
            app.clipboardManager.clearIfActive()
        }
        super.onDestroy()
    }

    private var askedNotificationPermission = false

    private fun requestNotificationPermissionOnce() {
        if (askedNotificationPermission) return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS,
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                askedNotificationPermission = true
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }
}

@Composable
private fun OfflinePassGenRoot(
    viewModel: MainViewModel,
    onRequestNotificationIfNeeded: () -> Unit,
    onScreenshotProtectionChanged: (Boolean) -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val uiState by viewModel.uiState.collectAsStateWithLifecycle()
    val snackbarHostState = remember { SnackbarHostState() }
    var selectedTab by rememberSaveable { mutableIntStateOf(0) }

    LaunchedEffect(uiState.isInitialized, uiState.settings.preventScreenshots) {
        if (uiState.isInitialized) {
            onScreenshotProtectionChanged(uiState.settings.preventScreenshots)
        }
    }

    val importLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenMultipleDocuments(),
    ) { uris: List<Uri> ->
        if (uris.isEmpty()) return@rememberLauncherForActivityResult
        scope.launch(Dispatchers.IO) {
            for (uri in uris) {
                val (name, size) = queryDisplayNameAndSize(context, uri)
                if (size > LocalEncryptedRepository.MAX_VAULT_FILE_BYTES) {
                    viewModel.notifyMessage("「$name」超过 25 MB 限制")
                    continue
                }
                val mime = context.contentResolver.getType(uri) ?: "application/octet-stream"
                val bytes = runCatching {
                    context.contentResolver.openInputStream(uri)?.use { it.readBytes() }
                }.getOrNull()
                if (bytes != null) {
                    viewModel.importFile(name, mime, bytes)
                }
            }
        }
    }

    var pendingExportFile by remember { mutableStateOf<VaultFileRecord?>(null) }
    val exportLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("*/*"),
    ) { targetUri: Uri? ->
        val fileToExport = pendingExportFile
        pendingExportFile = null
        if (targetUri == null || fileToExport == null) return@rememberLauncherForActivityResult
        scope.launch {
            val plainBytes = viewModel.readVaultFileBytes(fileToExport.id)
            if (plainBytes == null) {
                viewModel.notifyMessage("无法读取加密文件")
                return@launch
            }
            val ok = withContext(Dispatchers.IO) {
                runCatching {
                    context.contentResolver.openOutputStream(targetUri)?.use { out ->
                        out.write(plainBytes)
                        out.flush()
                    }
                    true
                }.getOrDefault(false)
            }
            plainBytes.fill(0)
            viewModel.notifyMessage(if (ok) "已导出：${fileToExport.name}" else "导出失败")
        }
    }

    val snackbarMessage = uiState.session.snackbarMessage
    LaunchedEffect(snackbarMessage) {
        if (snackbarMessage != null) {
            snackbarHostState.showSnackbar(snackbarMessage)
            viewModel.consumeSnackbar()
        }
    }

    val totalVaultItems = uiState.records.size + uiState.files.size

    Scaffold(
        modifier = Modifier.fillMaxSize(),
        snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
        bottomBar = {
            NavigationBar {
                NavigationBarItem(
                    selected = selectedTab == 0,
                    onClick = { selectedTab = 0 },
                    icon = { Icon(Icons.Filled.Key, contentDescription = "生成") },
                    label = { Text("生成") },
                )
                NavigationBarItem(
                    selected = selectedTab == 1,
                    onClick = { selectedTab = 1 },
                    icon = {
                        BadgedBox(
                            badge = {
                                if (totalVaultItems > 0) {
                                    Badge {
                                        Text(if (totalVaultItems > 99) "99+" else totalVaultItems.toString())
                                    }
                                }
                            },
                        ) {
                            Icon(Icons.Filled.FolderZip, contentDescription = "保险箱")
                        }
                    },
                    label = { Text("保险箱") },
                )
                NavigationBarItem(
                    selected = selectedTab == 2,
                    onClick = { selectedTab = 2 },
                    icon = {
                        BadgedBox(
                            badge = {
                                if (uiState.syncStatus.peers.isNotEmpty()) {
                                    Badge { Text(uiState.syncStatus.peers.size.toString()) }
                                }
                            },
                        ) {
                            Icon(Icons.Filled.Sync, contentDescription = "同步")
                        }
                    },
                    label = { Text("同步") },
                )
            }
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding),
        ) {
            ClipboardCountdownBanner(
                remainingSeconds = uiState.clipboardRemainingSeconds,
                onClearNow = viewModel::clearClipboardNow,
            )

            when (selectedTab) {
                0 -> GeneratorScreen(
                    state = uiState,
                    onGenerate = viewModel::generatePassword,
                    onCopyCurrent = { pwd ->
                        onRequestNotificationIfNeeded()
                        viewModel.copyPassword(pwd)
                    },
                    onToggleVisibility = viewModel::toggleCurrentPasswordVisibility,
                    onSaveManually = viewModel::saveCurrentPasswordManually,
                    onRevokeSaved = viewModel::revokeCurrentSavedPassword,
                    onClearScreenPassword = viewModel::destroyEphemeralPassword,
                    onToggleSaveOnGenerate = viewModel::setSaveOnGenerate,
                    onNoteChange = viewModel::updateNoteInput,
                    onLengthChange = viewModel::updateLength,
                    onToggleUppercase = viewModel::toggleUppercase,
                    onToggleLowercase = viewModel::toggleLowercase,
                    onToggleDigits = viewModel::toggleDigits,
                    onToggleSymbols = viewModel::toggleSymbols,
                    onToggleExcludeAmbiguous = viewModel::toggleExcludeAmbiguous,
                    modifier = Modifier.weight(1f),
                )

                1 -> VaultScreen(
                    state = uiState,
                    onPasswordSearchChange = viewModel::updateSearchQuery,
                    onCopyPassword = { pwd ->
                        onRequestNotificationIfNeeded()
                        viewModel.copyPassword(pwd)
                    },
                    onAddManualPassword = viewModel::addManualPassword,
                    onUpdateRecord = viewModel::updateRecord,
                    onGenerateQuickPassword = viewModel::generateQuickPassword,
                    onDeleteRecord = viewModel::deleteRecord,
                    onClearAllRecords = viewModel::clearAllRecords,
                    onFileSearchChange = viewModel::updateFileSearchQuery,
                    onPickImportFiles = { importLauncher.launch(arrayOf("*/*")) },
                    onExportFile = { file ->
                        pendingExportFile = file
                        exportLauncher.launch(file.name)
                    },
                    onReadFileBytes = viewModel::readVaultFileBytes,
                    onRenameFile = viewModel::renameFile,
                    onDeleteFile = viewModel::deleteFile,
                    modifier = Modifier.weight(1f),
                )

                else -> SecuritySettingsScreen(
                    state = uiState,
                    onUpdateSyncConfig = viewModel::updateSyncConfig,
                    onGenerateSyncPassphrase = viewModel::generateRandomSyncPassphrase,
                    onTriggerManualSync = viewModel::triggerManualSync,
                    onUpdateDefaultAutoSave = viewModel::updateDefaultAutoSave,
                    onUpdateClipboardTimeout = viewModel::updateClipboardAutoClearSeconds,
                    onUpdateClearOnExit = viewModel::updateClearClipboardOnExit,
                    onUpdateMaskInHistory = viewModel::updateMaskPasswordsInHistory,
                    onUpdatePreventScreenshots = viewModel::updatePreventScreenshots,
                    modifier = Modifier.weight(1f),
                )
            }
        }
    }
}

private fun queryDisplayNameAndSize(context: android.content.Context, uri: Uri): Pair<String, Long> {
    var name = uri.lastPathSegment?.substringAfterLast('/') ?: "file"
    var size = 0L
    runCatching {
        context.contentResolver.query(uri, null, null, null, null)?.use { cursor ->
            if (cursor.moveToFirst()) {
                val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
                if (nameIdx >= 0 && !cursor.isNull(nameIdx)) {
                    name = cursor.getString(nameIdx)
                }
                if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) {
                    size = cursor.getLong(sizeIdx)
                }
            }
        }
    }
    return name to size
}
