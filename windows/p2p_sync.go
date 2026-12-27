package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	defaultDiscoveryPort = 45821
	defaultTCPPort       = 45822
	multicastGroupAddr   = "239.255.45.82"
	beaconInterval       = 3 * time.Second
	peerStaleDuration    = 12 * time.Second
	minAutoSyncInterval  = 1500 * time.Millisecond
)

type LanBeacon struct {
	Proto        int    `json:"proto"`
	GroupID      string `json:"groupId"`
	DeviceID     string `json:"deviceId"`
	DeviceName   string `json:"deviceName"`
	Platform     string `json:"platform"`
	TCPPort      int    `json:"tcpPort"`
	StateHash    string `json:"stateHash"`
	LatestUpdate int64  `json:"latestUpdate"`
}

type PasswordSummary struct {
	ID              string `json:"id"`
	UpdatedAtMillis int64  `json:"updatedAtMillis"`
	Deleted         bool   `json:"deleted"`
}

type FileSummary struct {
	ID              string `json:"id"`
	UpdatedAtMillis int64  `json:"updatedAtMillis"`
	Deleted         bool   `json:"deleted"`
	SHA256          string `json:"sha256"`
}

type SyncEnvelope struct {
	Kind            string            `json:"kind"`
	DeviceID        string            `json:"deviceId,omitempty"`
	DeviceName      string            `json:"deviceName,omitempty"`
	Platform        string            `json:"platform,omitempty"`
	Passwords       []PasswordSummary `json:"passwords,omitempty"`
	Files           []FileSummary     `json:"files,omitempty"`
	PushPasswords   []PasswordRecord  `json:"pushPasswords,omitempty"`
	PushFiles       []VaultFileRecord `json:"pushFiles,omitempty"`
	WantPasswordIDs []string          `json:"wantPasswordIds,omitempty"`
	WantFileIDs     []string          `json:"wantFileIds,omitempty"`
	WantFileBlobIDs []string          `json:"wantFileBlobIds,omitempty"`
	BlobCount       int               `json:"blobCount"`
	OK              bool              `json:"ok"`
}

type PeerInfo struct {
	DeviceID       string `json:"deviceId"`
	DeviceName     string `json:"deviceName"`
	Platform       string `json:"platform"`
	HostAddress    string `json:"hostAddress"`
	TCPPort        int    `json:"tcpPort"`
	StateHash      string `json:"stateHash"`
	LastSeenMillis int64  `json:"lastSeenMillis"`
}

type SyncStatus struct {
	Running         bool       `json:"running"`
	LocalLanIP      string     `json:"localLanIp"`
	ListenPort      int        `json:"listenPort"`
	GroupID         string     `json:"groupId"`
	Peers           []PeerInfo `json:"peers"`
	SyncingNow      bool       `json:"syncingNow"`
	LastSyncMillis  *int64     `json:"lastSyncMillis"`
	LastSyncSummary string     `json:"lastSyncSummary"`
}

func IsPrivateLanIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsPrivate() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		if ip4[0] == 10 {
			return true
		}
		if ip4[0] == 172 && ip4[1] >= 16 && ip4[1] <= 31 {
			return true
		}
		if ip4[0] == 192 && ip4[1] == 168 {
			return true
		}
		if ip4[0] == 169 && ip4[1] == 254 {
			return true
		}
		return false
	}
	return len(ip) == net.IPv6len && (ip[0]&0xfe) == 0xfc
}

func GetLocalLanIPv4() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 != nil && !ip4.IsLoopback() && IsPrivateLanIP(ip4) {
				return ip4.String()
			}
		}
	}
	return ""
}

func getBroadcastIPs() []net.IP {
	seen := map[string]bool{}
	var res []net.IP
	add := func(ip net.IP) {
		if ip == nil {
			return
		}
		s := ip.String()
		if !seen[s] {
			seen[s] = true
			res = append(res, ip)
		}
	}
	ifaces, _ := net.Interfaces()
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagBroadcast == 0 {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 == nil || len(ipNet.Mask) != 4 || !IsPrivateLanIP(ip4) {
				continue
			}
			bcast := make(net.IP, 4)
			for i := 0; i < 4; i++ {
				bcast[i] = ip4[i] | ^ipNet.Mask[i]
			}
			add(bcast)
		}
	}
	add(net.IPv4bcast)
	return res
}

type P2pSyncEngine struct {
	repo          *LocalRepository
	platform      string
	discoveryPort int
	preferredTCP  int

	mu            sync.Mutex
	running       bool
	syncKey       []byte
	groupID       string
	deviceID      string
	deviceName    string
	tcpListener   net.Listener
	udpConn       *net.UDPConn
	mcastConn     *net.UDPConn
	stopCh        chan struct{}
	peers         map[string]PeerInfo
	lastAttempt   map[string]time.Time
	syncingNow    bool
	lastSyncMs    *int64
	lastSummary   string
	syncOpMu      sync.Mutex
}

func NewP2pSyncEngine(repo *LocalRepository, platform string, discoveryPort, preferredTCP int) *P2pSyncEngine {
	return &P2pSyncEngine{
		repo:          repo,
		platform:      platform,
		discoveryPort: discoveryPort,
		preferredTCP:  preferredTCP,
		peers:         make(map[string]PeerInfo),
		lastAttempt:   make(map[string]time.Time),
	}
}

func (e *P2pSyncEngine) Reconfigure(enabled bool, passphrase, deviceID, deviceName string) {
	e.mu.Lock()
	e.stopLocked()

	cleanPass := strings.TrimSpace(passphrase)
	if !enabled || len(cleanPass) < 4 {
		e.mu.Unlock()
		return
	}

	e.deviceID = deviceID
	if strings.TrimSpace(deviceName) == "" {
		e.deviceName = "Windows-PC"
	} else {
		e.deviceName = strings.TrimSpace(deviceName)
	}
	e.syncKey = DeriveSyncKey(cleanPass)
	e.groupID = ComputeGroupID(e.syncKey)
	e.stopCh = make(chan struct{})

	// Bind TCP listener
	ln, err := net.Listen("tcp4", fmt.Sprintf("0.0.0.0:%d", e.preferredTCP))
	if err != nil {
		ln, err = net.Listen("tcp4", "0.0.0.0:0")
	}
	if err != nil {
		e.mu.Unlock()
		return
	}
	e.tcpListener = ln
	e.running = true

	// Bind UDP broadcast listener & multicast listener if discoveryPort > 0
	if e.discoveryPort > 0 {
		if u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: e.discoveryPort}); err == nil {
			e.udpConn = u
			go e.udpReadLoop(u, e.stopCh)
		}
		if mcAddr, err := net.ResolveUDPAddr("udp4", fmt.Sprintf("%s:%d", multicastGroupAddr, e.discoveryPort)); err == nil {
			if mc, err := net.ListenMulticastUDP("udp4", nil, mcAddr); err == nil {
				e.mcastConn = mc
				go e.udpReadLoop(mc, e.stopCh)
			}
		}
		go e.beaconLoop(e.stopCh)
	}

	go e.tcpAcceptLoop(ln, e.stopCh)
	e.mu.Unlock()
}

func (e *P2pSyncEngine) Stop() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.stopLocked()
}

func (e *P2pSyncEngine) stopLocked() {
	if !e.running && e.stopCh == nil {
		return
	}
	e.running = false
	if e.stopCh != nil {
		close(e.stopCh)
		e.stopCh = nil
	}
	if e.tcpListener != nil {
		_ = e.tcpListener.Close()
		e.tcpListener = nil
	}
	if e.udpConn != nil {
		_ = e.udpConn.Close()
		e.udpConn = nil
	}
	if e.mcastConn != nil {
		_ = e.mcastConn.Close()
		e.mcastConn = nil
	}
	for i := range e.syncKey {
		e.syncKey[i] = 0
	}
	e.syncKey = nil
	e.groupID = ""
	e.peers = make(map[string]PeerInfo)
	e.lastAttempt = make(map[string]time.Time)
}

func (e *P2pSyncEngine) Status() SyncStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	var port int
	if e.tcpListener != nil {
		if ta, ok := e.tcpListener.Addr().(*net.TCPAddr); ok {
			port = ta.Port
		}
	}
	peers := make([]PeerInfo, 0, len(e.peers))
	for _, p := range e.peers {
		peers = append(peers, p)
	}
	sort.Slice(peers, func(i, j int) bool { return peers[i].DeviceName < peers[j].DeviceName })
	return SyncStatus{
		Running:         e.running,
		LocalLanIP:      GetLocalLanIPv4(),
		ListenPort:      port,
		GroupID:         e.groupID,
		Peers:           peers,
		SyncingNow:      e.syncingNow,
		LastSyncMillis:  e.lastSyncMs,
		LastSyncSummary: e.lastSummary,
	}
}

func (e *P2pSyncEngine) NotifyLocalChanged() {
	e.mu.Lock()
	if !e.running || len(e.syncKey) == 0 {
		e.mu.Unlock()
		return
	}
	peers := make([]PeerInfo, 0, len(e.peers))
	now := time.Now().UnixMilli()
	for _, p := range e.peers {
		if now-p.LastSeenMillis < peerStaleDuration.Milliseconds() {
			peers = append(peers, p)
		}
	}
	e.mu.Unlock()

	e.sendBeaconOnce()
	for _, p := range peers {
		go e.SyncWithPeer(p)
	}
}

func (e *P2pSyncEngine) TriggerImmediateSync() {
	e.NotifyLocalChanged()
}

func (e *P2pSyncEngine) SyncWithAddress(host string, port int) bool {
	return e.SyncWithPeer(PeerInfo{
		DeviceID:       "direct",
		DeviceName:     host,
		Platform:       "peer",
		HostAddress:    host,
		TCPPort:        port,
		LastSeenMillis: time.Now().UnixMilli(),
	})
}

func (e *P2pSyncEngine) tcpAcceptLoop(ln net.Listener, stopCh chan struct{}) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				return
			}
		}
		go e.handleIncoming(conn)
	}
}

func (e *P2pSyncEngine) beaconLoop(stopCh chan struct{}) {
	ticker := time.NewTicker(beaconInterval)
	defer ticker.Stop()
	e.sendBeaconOnce()
	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			e.sendBeaconOnce()
			e.pruneStalePeers()
		}
	}
}

func (e *P2pSyncEngine) sendBeaconOnce() {
	e.mu.Lock()
	if !e.running || e.tcpListener == nil || e.discoveryPort <= 0 {
		e.mu.Unlock()
		return
	}
	port := e.tcpListener.Addr().(*net.TCPAddr).Port
	beacon := LanBeacon{
		Proto:        1,
		GroupID:      e.groupID,
		DeviceID:     e.deviceID,
		DeviceName:   e.deviceName,
		Platform:     e.platform,
		TCPPort:      port,
		StateHash:    e.repo.ComputeStateHash(),
		LatestUpdate: time.Now().UnixMilli(),
	}
	e.mu.Unlock()

	data, err := json.Marshal(beacon)
	if err != nil {
		return
	}

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return
	}
	defer conn.Close()

	// Send to multicast group
	if mcAddr, err := net.ResolveUDPAddr("udp4", fmt.Sprintf("%s:%d", multicastGroupAddr, e.discoveryPort)); err == nil {
		_, _ = conn.WriteToUDP(data, mcAddr)
	}
	// Send to subnet broadcast addresses
	for _, bcast := range getBroadcastIPs() {
		_, _ = conn.WriteToUDP(data, &net.UDPAddr{IP: bcast, Port: e.discoveryPort})
	}
}

func (e *P2pSyncEngine) udpReadLoop(conn *net.UDPConn, stopCh chan struct{}) {
	buf := make([]byte, 4096)
	for {
		n, remote, err := conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				return
			}
		}
		if remote == nil || !IsPrivateLanIP(remote.IP) {
			continue
		}
		var b LanBeacon
		if json.Unmarshal(buf[:n], &b) != nil {
			continue
		}
		e.handleBeacon(b, remote.IP.String())
	}
}

func (e *P2pSyncEngine) handleBeacon(b LanBeacon, hostIP string) {
	e.mu.Lock()
	if !e.running || b.Proto != 1 || b.GroupID != e.groupID || b.DeviceID == e.deviceID {
		e.mu.Unlock()
		return
	}
	now := time.Now()
	peer := PeerInfo{
		DeviceID:       b.DeviceID,
		DeviceName:     b.DeviceName,
		Platform:       b.Platform,
		HostAddress:    hostIP,
		TCPPort:        b.TCPPort,
		StateHash:      b.StateHash,
		LastSeenMillis: now.UnixMilli(),
	}
	e.peers[peer.DeviceID] = peer
	localDevID := e.deviceID
	lastTry := e.lastAttempt[peer.DeviceID]
	shouldTrigger := b.StateHash != e.repo.ComputeStateHash() && now.Sub(lastTry) >= minAutoSyncInterval
	if shouldTrigger {
		e.lastAttempt[peer.DeviceID] = now
	}
	e.mu.Unlock()

	if shouldTrigger {
		go func() {
			if localDevID < peer.DeviceID {
				time.Sleep(120 * time.Millisecond)
			} else {
				time.Sleep(550 * time.Millisecond)
			}
			if e.repo.ComputeStateHash() != peer.StateHash {
				e.SyncWithPeer(peer)
			}
		}()
	}
}

func (e *P2pSyncEngine) pruneStalePeers() {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now().UnixMilli()
	for id, p := range e.peers {
		if now-p.LastSeenMillis > peerStaleDuration.Milliseconds() {
			delete(e.peers, id)
		}
	}
}

func (e *P2pSyncEngine) handleIncoming(conn net.Conn) {
	defer conn.Close()
	ta, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok || !IsPrivateLanIP(ta.IP) {
		return
	}
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))

	e.mu.Lock()
	if !e.running || len(e.syncKey) == 0 {
		e.mu.Unlock()
		return
	}
	key := make([]byte, len(e.syncKey))
	copy(key, e.syncKey)
	devID := e.deviceID
	devName := e.deviceName
	platform := e.platform
	e.mu.Unlock()

	r := bufio.NewReader(conn)
	w := bufio.NewWriter(conn)

	// 1. Read encrypted HELLO
	ft, body, err := ReadEncryptedFrame(r, key)
	if err != nil || ft != frameTypeJSON {
		return
	}
	var hello SyncEnvelope
	if json.Unmarshal(body, &hello) != nil || hello.Kind != "HELLO" {
		return
	}

	snap := e.repo.SnapshotForSync()
	pushPass, pushFiles, pushBlobSet, wantPassIDs, wantFileIDs, wantBlobIDs :=
		computeSyncDiff(snap.Records, snap.Files, hello.Passwords, hello.Files)

	type fileBlobPair struct {
		id    string
		bytes []byte
	}
	var blobsToSend []fileBlobPair
	for _, fm := range pushFiles {
		if !fm.Deleted && pushBlobSet[fm.ID] {
			if data, _, err := e.repo.ReadFileBytes(fm.ID); err == nil {
				blobsToSend = append(blobsToSend, fileBlobPair{id: fm.ID, bytes: data})
			}
		}
	}

	// 2. Send DIFF + blobs
	diffEnv := SyncEnvelope{
		Kind:            "DIFF",
		DeviceID:        devID,
		DeviceName:      devName,
		Platform:        platform,
		PushPasswords:   nonNilPass(pushPass),
		PushFiles:       nonNilFiles(pushFiles),
		WantPasswordIDs: nonNilStr(wantPassIDs),
		WantFileIDs:     nonNilStr(wantFileIDs),
		WantFileBlobIDs: nonNilStr(wantBlobIDs),
		BlobCount:       len(blobsToSend),
		OK:              true,
	}
	diffJSON, _ := json.Marshal(diffEnv)
	if err := WriteEncryptedFrame(w, key, frameTypeJSON, diffJSON); err != nil {
		return
	}
	for _, b := range blobsToSend {
		if err := WriteEncryptedFrame(w, key, frameTypeFileBlob, EncodeFileBlobBody(b.id, b.bytes)); err != nil {
			return
		}
	}
	if err := w.Flush(); err != nil {
		return
	}

	// 3. Receive PUSH + blobs
	ft, pushBody, err := ReadEncryptedFrame(r, key)
	if err != nil || ft != frameTypeJSON {
		return
	}
	var pushEnv SyncEnvelope
	if json.Unmarshal(pushBody, &pushEnv) != nil || pushEnv.Kind != "PUSH" {
		return
	}
	receivedBlobs := make(map[string][]byte, pushEnv.BlobCount)
	for i := 0; i < pushEnv.BlobCount; i++ {
		bt, bBody, err := ReadEncryptedFrame(r, key)
		if err != nil {
			return
		}
		if bt == frameTypeFileBlob {
			if fid, fbytes, err := DecodeFileBlobBody(bBody); err == nil {
				receivedBlobs[fid] = fbytes
			}
		}
	}

	merged, _ := e.repo.MergeFromPeer(pushEnv.PushPasswords, pushEnv.PushFiles, receivedBlobs)

	// 4. Send DONE
	doneJSON, _ := json.Marshal(SyncEnvelope{Kind: "DONE", OK: true})
	_ = WriteEncryptedFrame(w, key, frameTypeJSON, doneJSON)
	_ = w.Flush()

	peerLabel := hello.DeviceName
	if peerLabel == "" {
		peerLabel = ta.IP.String()
	}
	nowMs := time.Now().UnixMilli()
	e.mu.Lock()
	e.lastSyncMs = &nowMs
	e.lastSummary = "已与 " + peerLabel + " 自动同步"
	e.mu.Unlock()

	if merged {
		go e.sendBeaconOnce()
	}
}

func (e *P2pSyncEngine) SyncWithPeer(peer PeerInfo) bool {
	ip := net.ParseIP(peer.HostAddress)
	if !IsPrivateLanIP(ip) {
		return false
	}
	e.syncOpMu.Lock()
	defer e.syncOpMu.Unlock()

	e.mu.Lock()
	if !e.running || len(e.syncKey) == 0 {
		e.mu.Unlock()
		return false
	}
	key := make([]byte, len(e.syncKey))
	copy(key, e.syncKey)
	devID := e.deviceID
	devName := e.deviceName
	platform := e.platform
	e.syncingNow = true
	e.mu.Unlock()

	defer func() {
		e.mu.Lock()
		e.syncingNow = false
		e.mu.Unlock()
	}()

	recordErr := func(reason string) bool {
		e.mu.Lock()
		e.lastSummary = "同步失败：" + reason
		e.mu.Unlock()
		return false
	}

	conn, err := net.DialTimeout("tcp4", fmt.Sprintf("%s:%d", peer.HostAddress, peer.TCPPort), 5*time.Second)
	if err != nil {
		return recordErr("无法连接对方设备 (" + err.Error() + ")")
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))

	r := bufio.NewReader(conn)
	w := bufio.NewWriter(conn)

	snap := e.repo.SnapshotForSync()
	passSums := make([]PasswordSummary, 0, len(snap.Records))
	for _, rec := range snap.Records {
		passSums = append(passSums, PasswordSummary{
			ID: rec.ID, UpdatedAtMillis: rec.UpdatedAtMillis, Deleted: rec.Deleted,
		})
	}
	fileSums := make([]FileSummary, 0, len(snap.Files))
	for _, f := range snap.Files {
		fileSums = append(fileSums, FileSummary{
			ID: f.ID, UpdatedAtMillis: f.UpdatedAtMillis, Deleted: f.Deleted, SHA256: f.SHA256,
		})
	}

	hello := SyncEnvelope{
		Kind:       "HELLO",
		DeviceID:   devID,
		DeviceName: devName,
		Platform:   platform,
		Passwords:  passSums,
		Files:      fileSums,
		OK:         true,
	}
	helloJSON, _ := json.Marshal(hello)
	if err := WriteEncryptedFrame(w, key, frameTypeJSON, helloJSON); err != nil {
		return recordErr("发送握手失败")
	}
	if err := w.Flush(); err != nil {
		return recordErr("发送握手超时")
	}

	// Receive DIFF + server blobs
	ft, diffBody, err := ReadEncryptedFrame(r, key)
	if err != nil || ft != frameTypeJSON {
		return recordErr("口令不匹配或对方断开连接")
	}
	var diffEnv SyncEnvelope
	if json.Unmarshal(diffBody, &diffEnv) != nil || diffEnv.Kind != "DIFF" {
		return recordErr("协议解析失败")
	}
	serverBlobs := make(map[string][]byte, diffEnv.BlobCount)
	for i := 0; i < diffEnv.BlobCount; i++ {
		bt, bBody, err := ReadEncryptedFrame(r, key)
		if err != nil {
			return recordErr("接收加密文件中断")
		}
		if bt == frameTypeFileBlob {
			if fid, fbytes, err := DecodeFileBlobBody(bBody); err == nil {
				serverBlobs[fid] = fbytes
			}
		}
	}

	// Build PUSH payload
	localRecMap := make(map[string]PasswordRecord, len(snap.Records))
	for _, rec := range snap.Records {
		localRecMap[rec.ID] = rec
	}
	localFileMap := make(map[string]VaultFileRecord, len(snap.Files))
	for _, f := range snap.Files {
		localFileMap[f.ID] = f
	}

	pushPass := make([]PasswordRecord, 0, len(diffEnv.WantPasswordIDs))
	for _, id := range diffEnv.WantPasswordIDs {
		if rec, ok := localRecMap[id]; ok {
			pushPass = append(pushPass, rec)
		}
	}
	wantBlobSet := make(map[string]bool, len(diffEnv.WantFileBlobIDs))
	for _, id := range diffEnv.WantFileBlobIDs {
		wantBlobSet[id] = true
	}
	type fileBlobPair struct {
		id    string
		bytes []byte
	}
	pushFiles := make([]VaultFileRecord, 0, len(diffEnv.WantFileIDs))
	var blobsToPush []fileBlobPair
	for _, id := range diffEnv.WantFileIDs {
		if fm, ok := localFileMap[id]; ok {
			pushFiles = append(pushFiles, fm)
			if !fm.Deleted && (len(wantBlobSet) == 0 || wantBlobSet[fm.ID]) {
				if data, _, err := e.repo.ReadFileBytes(fm.ID); err == nil {
					blobsToPush = append(blobsToPush, fileBlobPair{id: fm.ID, bytes: data})
				}
			}
		}
	}

	pushEnv := SyncEnvelope{
		Kind:          "PUSH",
		PushPasswords: pushPass,
		PushFiles:     pushFiles,
		BlobCount:     len(blobsToPush),
		OK:            true,
	}
	pushJSON, _ := json.Marshal(pushEnv)
	if err := WriteEncryptedFrame(w, key, frameTypeJSON, pushJSON); err != nil {
		return recordErr("推送数据失败")
	}
	for _, b := range blobsToPush {
		if err := WriteEncryptedFrame(w, key, frameTypeFileBlob, EncodeFileBlobBody(b.id, b.bytes)); err != nil {
			return recordErr("推送文件失败")
		}
	}
	if err := w.Flush(); err != nil {
		return recordErr("推送超时")
	}

	merged, _ := e.repo.MergeFromPeer(diffEnv.PushPasswords, diffEnv.PushFiles, serverBlobs)

	ft, doneBody, err := ReadEncryptedFrame(r, key)
	if err != nil || ft != frameTypeJSON {
		return recordErr("等待确认中断")
	}
	var doneEnv SyncEnvelope
	if json.Unmarshal(doneBody, &doneEnv) != nil || doneEnv.Kind != "DONE" {
		return recordErr("确认帧异常")
	}

	label := diffEnv.DeviceName
	if label == "" {
		label = peer.DeviceName
	}
	nowMs := time.Now().UnixMilli()
	e.mu.Lock()
	e.lastSyncMs = &nowMs
	e.lastSummary = "已与 " + label + " 同步完成"
	e.mu.Unlock()

	if merged {
		go e.sendBeaconOnce()
	}
	return true
}

func computeSyncDiff(
	localPass []PasswordRecord,
	localFiles []VaultFileRecord,
	remotePass []PasswordSummary,
	remoteFiles []FileSummary,
) (
	pushPass []PasswordRecord,
	pushFiles []VaultFileRecord,
	pushBlobSet map[string]bool,
	wantPassIDs []string,
	wantFileIDs []string,
	wantBlobIDs []string,
) {
	pushBlobSet = make(map[string]bool)
	rPass := make(map[string]PasswordSummary, len(remotePass))
	for _, p := range remotePass {
		rPass[p.ID] = p
	}
	lPass := make(map[string]PasswordRecord, len(localPass))
	for _, p := range localPass {
		lPass[p.ID] = p
	}
	for _, lp := range localPass {
		rp, ok := rPass[lp.ID]
		if !ok || lp.UpdatedAtMillis > rp.UpdatedAtMillis || (lp.UpdatedAtMillis == rp.UpdatedAtMillis && lp.Deleted && !rp.Deleted) {
			pushPass = append(pushPass, lp)
		}
	}
	for _, rp := range remotePass {
		lp, ok := lPass[rp.ID]
		if !ok || rp.UpdatedAtMillis > lp.UpdatedAtMillis || (rp.UpdatedAtMillis == lp.UpdatedAtMillis && rp.Deleted && !lp.Deleted) {
			wantPassIDs = append(wantPassIDs, rp.ID)
		}
	}

	rFiles := make(map[string]FileSummary, len(remoteFiles))
	for _, f := range remoteFiles {
		rFiles[f.ID] = f
	}
	lFiles := make(map[string]VaultFileRecord, len(localFiles))
	for _, f := range localFiles {
		lFiles[f.ID] = f
	}
	for _, lf := range localFiles {
		rf, ok := rFiles[lf.ID]
		if !ok || lf.UpdatedAtMillis > rf.UpdatedAtMillis || (lf.UpdatedAtMillis == rf.UpdatedAtMillis && lf.Deleted && !rf.Deleted) {
			pushFiles = append(pushFiles, lf)
			if !lf.Deleted && (!ok || rf.Deleted || rf.SHA256 != lf.SHA256) {
				pushBlobSet[lf.ID] = true
			}
		}
	}
	for _, rf := range remoteFiles {
		lf, ok := lFiles[rf.ID]
		if !ok || rf.UpdatedAtMillis > lf.UpdatedAtMillis || (rf.UpdatedAtMillis == lf.UpdatedAtMillis && rf.Deleted && !lf.Deleted) {
			wantFileIDs = append(wantFileIDs, rf.ID)
			if !rf.Deleted && (!ok || lf.Deleted || lf.SHA256 != rf.SHA256) {
				wantBlobIDs = append(wantBlobIDs, rf.ID)
			}
		}
	}
	return
}

func nonNilPass(s []PasswordRecord) []PasswordRecord {
	if s == nil {
		return []PasswordRecord{}
	}
	return s
}

func nonNilFiles(s []VaultFileRecord) []VaultFileRecord {
	if s == nil {
		return []VaultFileRecord{}
	}
	return s
}

func nonNilStr(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
