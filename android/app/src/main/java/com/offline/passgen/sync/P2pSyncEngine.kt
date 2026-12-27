package com.offline.passgen.sync

import android.content.Context
import android.net.wifi.WifiManager
import com.offline.passgen.data.LocalEncryptedRepository
import com.offline.passgen.data.PasswordRecord
import com.offline.passgen.data.VaultFileRecord
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.MulticastSocket
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap

/**
 * Pure LAN P2P end-to-end encrypted auto-sync engine (PassVaultSync v1).
 *
 * - Discovers peers on the same Wi-Fi/LAN via UDP broadcast + multicast.
 * - Connects directly over TCP (strictly LAN IPs only) and authenticates every frame
 *   with AES-256-GCM derived from the user's shared Sync Passphrase.
 * - Immediately broadcasts on local changes and automatically pulls/pushes diffs when
 *   any peer advertises a different stateHash.
 */
class P2pSyncEngine(
    private val context: Context?,
    private val repository: LocalEncryptedRepository,
    private val scope: CoroutineScope,
    private val platform: String = "android",
    private val discoveryPort: Int = DEFAULT_DISCOVERY_PORT,
    private val preferredTcpPort: Int = DEFAULT_TCP_PORT,
) {
    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
        coerceInputValues = true
    }

    private val _status = MutableStateFlow(SyncStatusState())
    val status: StateFlow<SyncStatusState> = _status.asStateFlow()

    private val lifecycleMutex = Mutex()
    private val activePeers = ConcurrentHashMap<String, PeerInfo>()
    private val lastSyncAttemptByPeer = ConcurrentHashMap<String, Long>()
    private val syncMutex = Mutex()

    private var syncKey: ByteArray? = null
    private var groupId: String = ""
    private var localDeviceId: String = ""
    private var localDeviceName: String = "Android"

    private var serverSocket: ServerSocket? = null
    private var udpSocket: MulticastSocket? = null
    private var multicastLock: WifiManager.MulticastLock? = null

    private var tcpAcceptJob: Job? = null
    private var udpListenJob: Job? = null
    private var beaconJob: Job? = null
    private var mutationObserverJob: Job? = null

    suspend fun reconfigure(
        enabled: Boolean,
        passphrase: String,
        deviceId: String,
        deviceName: String,
    ) {
        lifecycleMutex.withLock {
            stopInternal()
            val trimmed = passphrase.trim()
            if (!enabled || trimmed.length < 4) {
                _status.value = SyncStatusState(running = false)
                return
            }

            localDeviceId = deviceId
            localDeviceName = deviceName.ifBlank { "Android" }
            val derivedKey = withContext(Dispatchers.Default) {
                SyncCrypto.deriveSyncKey(trimmed)
            }
            syncKey = derivedKey
            groupId = SyncCrypto.computeGroupId(derivedKey)

            startInternal()
        }
    }

    fun triggerImmediateSync() {
        val key = syncKey ?: return
        if (!_status.value.running) return
        scope.launch(Dispatchers.IO) {
            sendBeaconOnce()
            val now = System.currentTimeMillis()
            val snapshotPeers = activePeers.values.filter { now - it.lastSeenMillis < PEER_STALE_MS }
            for (peer in snapshotPeers) {
                syncWithPeer(peer, key)
            }
        }
    }

    /**
     * Direct peer sync helper (also used by unit/integration tests for deterministic loopback sync).
     */
    suspend fun syncWithAddress(host: String, port: Int): Boolean = withContext(Dispatchers.IO) {
        val key = syncKey ?: return@withContext false
        val peer = PeerInfo(
            deviceId = "direct",
            deviceName = host,
            platform = "peer",
            hostAddress = host,
            tcpPort = port,
            stateHash = "",
            lastSeenMillis = System.currentTimeMillis(),
        )
        syncWithPeer(peer, key)
    }

    suspend fun stop() {
        lifecycleMutex.withLock {
            stopInternal()
            _status.value = SyncStatusState(running = false)
        }
    }

    private fun startInternal() {
        acquireMulticastLock()

        val tcpServer = runCatching {
            ServerSocket().apply {
                reuseAddress = true
                bind(InetSocketAddress(preferredTcpPort))
            }
        }.getOrElse {
            ServerSocket(0)
        }
        serverSocket = tcpServer
        val boundPort = tcpServer.localPort

        val mcast = runCatching {
            MulticastSocket(null).apply {
                reuseAddress = true
                broadcast = true
                bind(InetSocketAddress(discoveryPort))
                runCatching {
                    @Suppress("DEPRECATION")
                    joinGroup(InetAddress.getByName(MULTICAST_GROUP))
                }
            }
        }.getOrNull()
        udpSocket = mcast

        _status.value = SyncStatusState(
            running = true,
            localLanIp = LanNetworkGuard.getLocalLanIpv4(),
            listenPort = boundPort,
            groupId = groupId,
            peers = emptyList(),
        )

        tcpAcceptJob = scope.launch(Dispatchers.IO) {
            while (isActive) {
                val client = runCatching { tcpServer.accept() }.getOrNull() ?: break
                launch(Dispatchers.IO) {
                    handleIncomingConnection(client)
                }
            }
        }

        if (mcast != null) {
            udpListenJob = scope.launch(Dispatchers.IO) {
                val buf = ByteArray(4096)
                while (isActive) {
                    val packet = DatagramPacket(buf, buf.size)
                    val ok = runCatching { mcast.receive(packet); true }.getOrDefault(false)
                    if (!ok) break
                    handleBeaconPacket(packet)
                }
            }
        }

        beaconJob = scope.launch(Dispatchers.IO) {
            while (isActive) {
                sendBeaconOnce()
                pruneStalePeers()
                delay(BEACON_INTERVAL_MS)
            }
        }

        mutationObserverJob = scope.launch(Dispatchers.IO) {
            repository.localMutations.collect {
                sendBeaconOnce()
                val key = syncKey ?: return@collect
                val now = System.currentTimeMillis()
                val peers = activePeers.values.filter { now - it.lastSeenMillis < PEER_STALE_MS }
                for (peer in peers) {
                    syncWithPeer(peer, key)
                }
            }
        }
    }

    private suspend fun stopInternal() {
        // Close sockets first so blocking accept()/receive() calls unblock immediately.
        runCatching { serverSocket?.close() }
        runCatching { udpSocket?.close() }
        serverSocket = null
        udpSocket = null

        tcpAcceptJob?.cancelAndJoin()
        udpListenJob?.cancelAndJoin()
        beaconJob?.cancelAndJoin()
        mutationObserverJob?.cancelAndJoin()
        tcpAcceptJob = null
        udpListenJob = null
        beaconJob = null
        mutationObserverJob = null

        activePeers.clear()
        lastSyncAttemptByPeer.clear()
        syncKey?.fill(0)
        syncKey = null
        groupId = ""
        releaseMulticastLock()
    }

    private suspend fun sendBeaconOnce() {
        val port = serverSocket?.localPort ?: return
        if (groupId.isEmpty()) return

        val stateHash = repository.computeStateHash()
        val beacon = LanBeacon(
            proto = 1,
            groupId = groupId,
            deviceId = localDeviceId,
            deviceName = localDeviceName,
            platform = platform,
            tcpPort = port,
            stateHash = stateHash,
            latestUpdate = System.currentTimeMillis(),
        )
        val data = json.encodeToString(beacon).encodeToByteArray()

        runCatching {
            DatagramSocket().use { sender ->
                sender.broadcast = true
                // Send to multicast group
                runCatching {
                    val mcAddr = InetAddress.getByName(MULTICAST_GROUP)
                    sender.send(DatagramPacket(data, data.size, mcAddr, discoveryPort))
                }
                // Send to interface broadcast addresses
                for (bcast in LanNetworkGuard.getBroadcastAddresses()) {
                    runCatching {
                        sender.send(DatagramPacket(data, data.size, bcast, discoveryPort))
                    }
                }
            }
        }
    }

    private suspend fun handleBeaconPacket(packet: DatagramPacket) {
        val remoteAddr = packet.address ?: return
        if (!LanNetworkGuard.isPrivateLanAddress(remoteAddr)) return

        val text = runCatching {
            String(packet.data, packet.offset, packet.length, Charsets.UTF_8)
        }.getOrNull() ?: return

        val beacon = runCatching { json.decodeFromString<LanBeacon>(text) }.getOrNull() ?: return
        if (beacon.proto != 1 || beacon.groupId != groupId || beacon.deviceId == localDeviceId) return

        val now = System.currentTimeMillis()
        val peer = PeerInfo(
            deviceId = beacon.deviceId,
            deviceName = beacon.deviceName,
            platform = beacon.platform,
            hostAddress = remoteAddr.hostAddress ?: return,
            tcpPort = beacon.tcpPort,
            stateHash = beacon.stateHash,
            lastSeenMillis = now,
        )
        activePeers[peer.deviceId] = peer
        publishPeers()

        val localHash = repository.computeStateHash()
        if (beacon.stateHash != localHash) {
            val lastAttempt = lastSyncAttemptByPeer[peer.deviceId] ?: 0L
            if (now - lastAttempt >= MIN_AUTO_SYNC_INTERVAL_MS) {
                lastSyncAttemptByPeer[peer.deviceId] = now
                val key = syncKey ?: return
                scope.launch(Dispatchers.IO) {
                    // Deterministic tie-breaker jitter so both peers don't collide unnecessarily.
                    delay(if (localDeviceId < peer.deviceId) 120L else 550L)
                    if (repository.computeStateHash() != peer.stateHash) {
                        syncWithPeer(peer, key)
                    }
                }
            }
        }
    }

    private suspend fun handleIncomingConnection(socket: Socket) {
        socket.use { sock ->
            val remoteAddr = sock.inetAddress
            if (remoteAddr == null || !LanNetworkGuard.isPrivateLanAddress(remoteAddr)) {
                return
            }
            val key = syncKey ?: return
            sock.soTimeout = SOCKET_TIMEOUT_MS

            val input = DataInputStream(BufferedInputStream(sock.getInputStream()))
            val output = DataOutputStream(BufferedOutputStream(sock.getOutputStream()))

            runCatching {
                // 1. Read encrypted HELLO from client
                val (helloType, helloBytes) = SyncCrypto.readEncryptedFrame(input, key)
                if (helloType != SyncCrypto.FRAME_TYPE_JSON) return
                val hello = json.decodeFromString<SyncEnvelope>(helloBytes.decodeToString())
                if (hello.kind != "HELLO") return

                val localSnapshot = repository.snapshotForSync()
                val diff = computeDiff(localSnapshot.records, localSnapshot.files, hello.passwords, hello.files)

                // Read blobs we need to push
                val blobsToSend = mutableListOf<Pair<String, ByteArray>>()
                for (fileMeta in diff.pushFiles) {
                    if (!fileMeta.deleted && diff.pushFileBlobIds.contains(fileMeta.id)) {
                        val bytes = repository.readFileBytes(fileMeta.id)
                        if (bytes != null) {
                            blobsToSend.add(fileMeta.id to bytes)
                        }
                    }
                }

                // 2. Send DIFF envelope + file blobs
                val diffEnvelope = SyncEnvelope(
                    kind = "DIFF",
                    deviceId = localDeviceId,
                    deviceName = localDeviceName,
                    platform = platform,
                    pushPasswords = diff.pushPasswords,
                    pushFiles = diff.pushFiles,
                    wantPasswordIds = diff.wantPasswordIds,
                    wantFileIds = diff.wantFileIds,
                    wantFileBlobIds = diff.wantFileBlobIds,
                    blobCount = blobsToSend.size,
                )
                SyncCrypto.writeEncryptedFrame(
                    output,
                    key,
                    SyncCrypto.FRAME_TYPE_JSON,
                    json.encodeToString(diffEnvelope).encodeToByteArray(),
                )
                for ((fileId, bytes) in blobsToSend) {
                    SyncCrypto.writeEncryptedFrame(
                        output,
                        key,
                        SyncCrypto.FRAME_TYPE_FILE_BLOB,
                        SyncCrypto.encodeFileBlobBody(fileId, bytes),
                    )
                }

                // 3. Receive PUSH envelope + client file blobs
                val (pushType, pushBytes) = SyncCrypto.readEncryptedFrame(input, key)
                if (pushType != SyncCrypto.FRAME_TYPE_JSON) return
                val push = json.decodeFromString<SyncEnvelope>(pushBytes.decodeToString())
                if (push.kind != "PUSH") return

                val receivedBlobs = mutableMapOf<String, ByteArray>()
                repeat(push.blobCount) {
                    val (blobType, blobBody) = SyncCrypto.readEncryptedFrame(input, key)
                    if (blobType == SyncCrypto.FRAME_TYPE_FILE_BLOB) {
                        val (id, bytes) = SyncCrypto.decodeFileBlobBody(blobBody)
                        receivedBlobs[id] = bytes
                    }
                }

                val merged = repository.mergeFromPeer(
                    incomingRecords = push.pushPasswords,
                    incomingFiles = push.pushFiles,
                    incomingFileBlobs = receivedBlobs,
                )

                // 4. Send DONE ack
                val done = SyncEnvelope(kind = "DONE", ok = true)
                SyncCrypto.writeEncryptedFrame(
                    output,
                    key,
                    SyncCrypto.FRAME_TYPE_JSON,
                    json.encodeToString(done).encodeToByteArray(),
                )

                val summary = if (merged || diff.pushPasswords.isNotEmpty() || diff.pushFiles.isNotEmpty()) {
                    "已与 ${hello.deviceName.ifBlank { remoteAddr.hostAddress }} 自动同步"
                } else {
                    "已与 ${hello.deviceName.ifBlank { remoteAddr.hostAddress }} 校验一致"
                }
                _status.value = _status.value.copy(
                    lastSyncMillis = System.currentTimeMillis(),
                    lastSyncSummary = summary,
                )
                if (merged) {
                    sendBeaconOnce()
                }
            }
        }
    }

    private suspend fun syncWithPeer(peer: PeerInfo, key: ByteArray): Boolean = syncMutex.withLock {
        val targetAddr = runCatching { InetAddress.getByName(peer.hostAddress) }.getOrNull() ?: return false
        if (!LanNetworkGuard.isPrivateLanAddress(targetAddr)) return false

        _status.value = _status.value.copy(syncingNow = true)
        return try {
            Socket().use { sock ->
                sock.connect(InetSocketAddress(targetAddr, peer.tcpPort), CONNECT_TIMEOUT_MS)
                sock.soTimeout = SOCKET_TIMEOUT_MS

                val input = DataInputStream(BufferedInputStream(sock.getInputStream()))
                val output = DataOutputStream(BufferedOutputStream(sock.getOutputStream()))

                val localSnapshot = repository.snapshotForSync()
                val hello = SyncEnvelope(
                    kind = "HELLO",
                    deviceId = localDeviceId,
                    deviceName = localDeviceName,
                    platform = platform,
                    passwords = localSnapshot.records.map {
                        PasswordSummary(it.id, it.updatedAtMillis, it.deleted)
                    },
                    files = localSnapshot.files.map {
                        FileSummary(it.id, it.updatedAtMillis, it.deleted, it.sha256)
                    },
                )
                SyncCrypto.writeEncryptedFrame(
                    output,
                    key,
                    SyncCrypto.FRAME_TYPE_JSON,
                    json.encodeToString(hello).encodeToByteArray(),
                )

                // Receive DIFF + server blobs
                val (diffType, diffBytes) = SyncCrypto.readEncryptedFrame(input, key)
                if (diffType != SyncCrypto.FRAME_TYPE_JSON) return false
                val diff = json.decodeFromString<SyncEnvelope>(diffBytes.decodeToString())
                if (diff.kind != "DIFF") return false

                val serverBlobs = mutableMapOf<String, ByteArray>()
                repeat(diff.blobCount) {
                    val (blobType, blobBody) = SyncCrypto.readEncryptedFrame(input, key)
                    if (blobType == SyncCrypto.FRAME_TYPE_FILE_BLOB) {
                        val (id, bytes) = SyncCrypto.decodeFileBlobBody(blobBody)
                        serverBlobs[id] = bytes
                    }
                }

                // Prepare requested local records & file blobs to push back
                val localRecMap = localSnapshot.records.associateBy { it.id }
                val localFileMap = localSnapshot.files.associateBy { it.id }

                val pushPasswords = diff.wantPasswordIds.mapNotNull { localRecMap[it] }
                val pushFiles = diff.wantFileIds.mapNotNull { localFileMap[it] }
                val wantBlobSet = diff.wantFileBlobIds.toSet()

                val blobsToPush = mutableListOf<Pair<String, ByteArray>>()
                for (fileMeta in pushFiles) {
                    if (!fileMeta.deleted && (wantBlobSet.isEmpty() || wantBlobSet.contains(fileMeta.id))) {
                        val bytes = repository.readFileBytes(fileMeta.id)
                        if (bytes != null) {
                            blobsToPush.add(fileMeta.id to bytes)
                        }
                    }
                }

                val pushEnvelope = SyncEnvelope(
                    kind = "PUSH",
                    pushPasswords = pushPasswords,
                    pushFiles = pushFiles,
                    blobCount = blobsToPush.size,
                )
                SyncCrypto.writeEncryptedFrame(
                    output,
                    key,
                    SyncCrypto.FRAME_TYPE_JSON,
                    json.encodeToString(pushEnvelope).encodeToByteArray(),
                )
                for ((fileId, bytes) in blobsToPush) {
                    SyncCrypto.writeEncryptedFrame(
                        output,
                        key,
                        SyncCrypto.FRAME_TYPE_FILE_BLOB,
                        SyncCrypto.encodeFileBlobBody(fileId, bytes),
                    )
                }

                // Apply server updates locally
                val merged = repository.mergeFromPeer(
                    incomingRecords = diff.pushPasswords,
                    incomingFiles = diff.pushFiles,
                    incomingFileBlobs = serverBlobs,
                )

                // Wait for DONE ack
                val (doneType, doneBytes) = SyncCrypto.readEncryptedFrame(input, key)
                val ackOk = doneType == SyncCrypto.FRAME_TYPE_JSON &&
                    runCatching { json.decodeFromString<SyncEnvelope>(doneBytes.decodeToString()).kind == "DONE" }
                        .getOrDefault(false)

                if (ackOk) {
                    val peerLabel = diff.deviceName.ifBlank { peer.deviceName }
                    _status.value = _status.value.copy(
                        lastSyncMillis = System.currentTimeMillis(),
                        lastSyncSummary = "已与 $peerLabel 同步完成",
                    )
                    if (merged) {
                        sendBeaconOnce()
                    }
                }
                ackOk
            }
        } catch (e: Exception) {
            _status.value = _status.value.copy(
                lastSyncSummary = "同步失败：${e.javaClass.simpleName}",
            )
            false
        } finally {
            _status.value = _status.value.copy(syncingNow = false)
        }
    }

    private data class ComputedDiff(
        val pushPasswords: List<PasswordRecord>,
        val pushFiles: List<VaultFileRecord>,
        val pushFileBlobIds: Set<String>,
        val wantPasswordIds: List<String>,
        val wantFileIds: List<String>,
        val wantFileBlobIds: List<String>,
    )

    private fun computeDiff(
        localPasswords: List<PasswordRecord>,
        localFiles: List<VaultFileRecord>,
        remotePasswords: List<PasswordSummary>,
        remoteFiles: List<FileSummary>,
    ): ComputedDiff {
        val remotePassMap = remotePasswords.associateBy { it.id }
        val localPassMap = localPasswords.associateBy { it.id }

        val pushPasswords = mutableListOf<PasswordRecord>()
        val wantPasswordIds = mutableListOf<String>()

        for (local in localPasswords) {
            val remote = remotePassMap[local.id]
            val localNewer = remote == null ||
                local.updatedAtMillis > remote.updatedAtMillis ||
                (local.updatedAtMillis == remote.updatedAtMillis && local.deleted && !remote.deleted)
            if (localNewer) pushPasswords.add(local)
        }
        for (remote in remotePasswords) {
            val local = localPassMap[remote.id]
            val remoteNewer = local == null ||
                remote.updatedAtMillis > local.updatedAtMillis ||
                (remote.updatedAtMillis == local.updatedAtMillis && remote.deleted && !local.deleted)
            if (remoteNewer) wantPasswordIds.add(remote.id)
        }

        val remoteFileMap = remoteFiles.associateBy { it.id }
        val localFileMap = localFiles.associateBy { it.id }

        val pushFiles = mutableListOf<VaultFileRecord>()
        val pushFileBlobIds = mutableSetOf<String>()
        val wantFileIds = mutableListOf<String>()
        val wantFileBlobIds = mutableListOf<String>()

        for (local in localFiles) {
            val remote = remoteFileMap[local.id]
            val localNewer = remote == null ||
                local.updatedAtMillis > remote.updatedAtMillis ||
                (local.updatedAtMillis == remote.updatedAtMillis && local.deleted && !remote.deleted)
            if (localNewer) {
                pushFiles.add(local)
                if (!local.deleted && (remote == null || remote.deleted || remote.sha256 != local.sha256)) {
                    pushFileBlobIds.add(local.id)
                }
            }
        }
        for (remote in remoteFiles) {
            val local = localFileMap[remote.id]
            val remoteNewer = local == null ||
                remote.updatedAtMillis > local.updatedAtMillis ||
                (remote.updatedAtMillis == local.updatedAtMillis && remote.deleted && !local.deleted)
            if (remoteNewer) {
                wantFileIds.add(remote.id)
                if (!remote.deleted && (local == null || local.deleted || local.sha256 != remote.sha256)) {
                    wantFileBlobIds.add(remote.id)
                }
            }
        }

        return ComputedDiff(
            pushPasswords = pushPasswords,
            pushFiles = pushFiles,
            pushFileBlobIds = pushFileBlobIds,
            wantPasswordIds = wantPasswordIds,
            wantFileIds = wantFileIds,
            wantFileBlobIds = wantFileBlobIds,
        )
    }

    private fun pruneStalePeers() {
        val now = System.currentTimeMillis()
        val removed = activePeers.entries.removeIf { now - it.value.lastSeenMillis > PEER_STALE_MS }
        if (removed || _status.value.localLanIp == null) {
            publishPeers()
        }
    }

    private fun publishPeers() {
        _status.value = _status.value.copy(
            localLanIp = LanNetworkGuard.getLocalLanIpv4(),
            peers = activePeers.values.sortedBy { it.deviceName },
        )
    }

    private fun acquireMulticastLock() {
        val appCtx = context?.applicationContext ?: return
        runCatching {
            val wifi = appCtx.getSystemService(Context.WIFI_SERVICE) as? WifiManager
            multicastLock = wifi?.createMulticastLock("OfflinePassGenP2P")?.apply {
                setReferenceCounted(false)
                acquire()
            }
        }
    }

    private fun releaseMulticastLock() {
        runCatching {
            multicastLock?.let { if (it.isHeld) it.release() }
        }
        multicastLock = null
    }

    companion object {
        const val DEFAULT_DISCOVERY_PORT = 45821
        const val DEFAULT_TCP_PORT = 45822
        const val MULTICAST_GROUP = "239.255.45.82"
        private const val BEACON_INTERVAL_MS = 3_000L
        private const val PEER_STALE_MS = 12_000L
        private const val MIN_AUTO_SYNC_INTERVAL_MS = 1_500L
        private const val CONNECT_TIMEOUT_MS = 5_000
        private const val SOCKET_TIMEOUT_MS = 30_000
    }
}
